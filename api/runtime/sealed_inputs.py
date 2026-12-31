"""Lease-scoped encryption for worker-private broker inputs.

The broker control plane may deliver credential or exact-request material only
to the worker that owns a short-lived job lease.  Queue payloads, action plans,
logs, receipts, and public manifests remain secret-free; this module protects
the one in-memory HTTPS response field that carries the private material.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from dataclasses import dataclass
from typing import Any, Mapping

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey,
        X25519PublicKey,
    )
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
except ModuleNotFoundError:  # lightweight host tests may omit image dependencies
    hashes = serialization = X25519PrivateKey = X25519PublicKey = None
    ChaCha20Poly1305 = HKDF = None
    InvalidTag = UnsupportedAlgorithm = ValueError

try:
    from cryptography.hazmat.primitives.asymmetric.mlkem import (
        MLKEM1024PrivateKey, MLKEM1024PublicKey,
    )
except ImportError:  # v1 remains readable on older installations
    MLKEM1024PrivateKey = MLKEM1024PublicKey = None

SEALED_INPUT_SCHEMA = "broker-private-input-envelope/v1"
MLKEM_INPUT_SCHEMA = "broker-private-input-envelope/v2"
MAX_SEALED_INPUT_PLAINTEXT_BYTES = 16 * 1024 * 1024
_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
_HKDF_INFO = b"shakerscan/broker-private-input/v1"
_MLKEM_INFO = b"shakerscan/broker-private-input/v2/ml-kem-1024"


class SealedInputError(ValueError):
    """A private-input key, authority, envelope, or plaintext is invalid."""


@dataclass(frozen=True, repr=False)
class LeasePrivateKeys:
    legacy: str | None
    mlkem: MLKEM1024PrivateKey | None


def require_mlkem() -> bool:
    return os.getenv("SHAKERSCAN_BROKER_REQUIRE_MLKEM", "").strip().lower() not in (
        "", "0", "false", "no", "off",
    )


def _require_crypto() -> None:
    if X25519PrivateKey is None:
        raise SealedInputError(
            "sealed input encryption requires the cryptography runtime dependency"
        )


def _canonical_json(value: Mapping[str, Any]) -> bytes:
    try:
        return json.dumps(
            dict(value), sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise SealedInputError("sealed input is not canonical JSON") from exc


def _b64encode(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _b64decode(value: Any, *, name: str, expected_size: int | None = None) -> bytes:
    text = str(value or "")
    try:
        raw = base64.b64decode(text, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise SealedInputError(f"{name} is invalid base64") from exc
    if expected_size is not None and len(raw) != expected_size:
        raise SealedInputError(f"{name} has the wrong size")
    return raw


def _authority_bytes(authority: Mapping[str, Any]) -> bytes:
    raw = _canonical_json(authority)
    if not raw or len(raw) > 16_384:
        raise SealedInputError("sealed input authority is invalid")
    return raw


def generate_sealed_input_keypair() -> tuple[str, str]:
    """Return a one-use X25519 private/public key pair as base64 raw bytes."""
    _require_crypto()
    private = X25519PrivateKey.generate()
    private_raw = private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_raw = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return _b64encode(private_raw), _b64encode(public_raw)


def generate_lease_keys() -> tuple[LeasePrivateKeys, dict[str, str]]:
    """Advertise v2 to new brokers and a separate v1 key to old brokers."""
    _require_crypto()
    fields = {}
    legacy = mlkem = None
    if MLKEM1024PrivateKey is not None:
        try:
            mlkem = MLKEM1024PrivateKey.generate()
        except UnsupportedAlgorithm:
            pass  # Pre-ML-KEM backend. Strict deployments must fail closed.
    if mlkem is not None:
        fields["private_input_mlkem1024_public_key"] = _b64encode(
            mlkem.public_key().public_bytes_raw()
        )
    if not require_mlkem():
        legacy, fields["private_input_public_key"] = generate_sealed_input_keypair()
    elif mlkem is None:
        raise SealedInputError("ML-KEM-1024 is unavailable")
    return LeasePrivateKeys(legacy, mlkem), fields


def validate_sealed_input_public_key(value: Any, *, mlkem: bool = False) -> str:
    _require_crypto()
    raw = _b64decode(value, name="sealed input public key", expected_size=1568 if mlkem else 32)
    key_class = MLKEM1024PublicKey if mlkem else X25519PublicKey
    if key_class is None:
        raise SealedInputError("ML-KEM-1024 is unavailable")
    try:
        key_class.from_public_bytes(raw)
    except UnsupportedAlgorithm as exc:
        raise SealedInputError("ML-KEM-1024 is unavailable" if mlkem else "sealed input public key is invalid") from exc
    except ValueError as exc:
        raise SealedInputError("sealed input public key is invalid") from exc
    return _b64encode(raw)


def _derive_key(
    shared_secret: bytes, *, salt: bytes, authority_digest: str, mlkem: bool,
) -> bytes:
    _require_crypto()
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=(_MLKEM_INFO if mlkem else _HKDF_INFO) + bytes.fromhex(authority_digest),
    ).derive(shared_secret)


def seal_private_input(
    payload: Mapping[str, Any],
    *,
    recipient_public_key: Any,
    authority: Mapping[str, Any],
) -> dict[str, Any]:
    """Encrypt one canonical JSON object for a lease worker's one-use key."""
    _require_crypto()
    plaintext = _canonical_json(payload)
    if not plaintext or len(plaintext) > MAX_SEALED_INPUT_PLAINTEXT_BYTES:
        raise SealedInputError("sealed input plaintext exceeds its size limit")
    authority_raw = _authority_bytes(authority)
    authority_digest = hashlib.sha256(authority_raw).hexdigest()
    recipient_raw = _b64decode(recipient_public_key, name="sealed input public key")
    mlkem = len(recipient_raw) == 1568
    if not mlkem and require_mlkem():
        raise SealedInputError("ML-KEM-1024 is required")
    if mlkem and MLKEM1024PublicKey is None:
        raise SealedInputError("ML-KEM-1024 is unavailable")
    try:
        if mlkem:
            recipient = MLKEM1024PublicKey.from_public_bytes(recipient_raw)
            shared, encapsulation = recipient.encapsulate()
            exchange = {"kem_ciphertext": _b64encode(encapsulation)}
        else:
            recipient = X25519PublicKey.from_public_bytes(recipient_raw)
            ephemeral = X25519PrivateKey.generate()
            shared = ephemeral.exchange(recipient)
            exchange = {"ephemeral_public_key": _b64encode(ephemeral.public_key().public_bytes(
                encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw,
            ))}
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise SealedInputError("sealed input public key is invalid") from exc
    salt = os.urandom(32)
    nonce = os.urandom(12)
    key = _derive_key(
        shared, mlkem=mlkem,
        salt=salt,
        authority_digest=authority_digest,
    )
    ciphertext = ChaCha20Poly1305(key).encrypt(
        nonce, plaintext, authority_raw,
    )
    return {
        "schema_version": MLKEM_INPUT_SCHEMA if mlkem else SEALED_INPUT_SCHEMA,
        **exchange,
        "salt": _b64encode(salt),
        "nonce": _b64encode(nonce),
        "ciphertext": _b64encode(ciphertext),
        "authority_digest": authority_digest,
        "content_sha256": hashlib.sha256(plaintext).hexdigest(),
        "plaintext_bytes": len(plaintext),
    }


def open_private_input(
    envelope: Mapping[str, Any],
    *,
    recipient_private_key: Any,
    authority: Mapping[str, Any],
) -> dict[str, Any]:
    """Authenticate and decrypt one lease-bound private-input envelope."""
    _require_crypto()
    if not isinstance(envelope, Mapping):
        raise SealedInputError("sealed input envelope shape is invalid")
    mlkem = envelope.get("schema_version") == MLKEM_INPUT_SCHEMA
    if not mlkem and (require_mlkem() or envelope.get("schema_version") != SEALED_INPUT_SCHEMA):
        raise SealedInputError("sealed input envelope schema is invalid")
    exchange_field = "kem_ciphertext" if mlkem else "ephemeral_public_key"
    if set(envelope) != {
        "schema_version", exchange_field, "salt", "nonce",
        "ciphertext", "authority_digest", "content_sha256", "plaintext_bytes",
    }:
        raise SealedInputError("sealed input envelope shape is invalid")
    try:
        plaintext_bytes = int(envelope.get("plaintext_bytes"))
    except (TypeError, ValueError) as exc:
        raise SealedInputError("sealed input plaintext size is invalid") from exc
    if not 1 <= plaintext_bytes <= MAX_SEALED_INPUT_PLAINTEXT_BYTES:
        raise SealedInputError("sealed input plaintext size is invalid")
    authority_raw = _authority_bytes(authority)
    authority_digest = hashlib.sha256(authority_raw).hexdigest()
    if (
        not _HEX_64_RE.fullmatch(str(envelope.get("authority_digest") or ""))
        or envelope.get("authority_digest") != authority_digest
    ):
        raise SealedInputError("sealed input authority does not match")
    content_digest = str(envelope.get("content_sha256") or "")
    if not _HEX_64_RE.fullmatch(content_digest):
        raise SealedInputError("sealed input content digest is invalid")
    if isinstance(recipient_private_key, LeasePrivateKeys):
        recipient_private_key = recipient_private_key.mlkem if mlkem else recipient_private_key.legacy
    exchange_raw = _b64decode(
        envelope[exchange_field], name=exchange_field, expected_size=1568 if mlkem else 32,
    )
    salt = _b64decode(
        envelope.get("salt"), name="sealed input salt", expected_size=32,
    )
    nonce = _b64decode(
        envelope.get("nonce"), name="sealed input nonce", expected_size=12,
    )
    ciphertext = _b64decode(
        envelope.get("ciphertext"), name="sealed input ciphertext",
    )
    if len(ciphertext) != plaintext_bytes + 16:
        raise SealedInputError("sealed input ciphertext size is invalid")
    try:
        if mlkem:
            if MLKEM1024PrivateKey is None or not isinstance(recipient_private_key, MLKEM1024PrivateKey):
                raise SealedInputError("missing ML-KEM-1024 private key")
            shared = recipient_private_key.decapsulate(exchange_raw)
        else:
            private_raw = _b64decode(recipient_private_key, name="sealed input private key", expected_size=32)
            private = X25519PrivateKey.from_private_bytes(private_raw)
            shared = private.exchange(X25519PublicKey.from_public_bytes(exchange_raw))
        key = _derive_key(
            shared, mlkem=mlkem,
            salt=salt,
            authority_digest=authority_digest,
        )
        plaintext = ChaCha20Poly1305(key).decrypt(
            nonce, ciphertext, authority_raw,
        )
    except (InvalidTag, ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise SealedInputError("sealed input authentication failed") from exc
    if (
        len(plaintext) != plaintext_bytes
        or hashlib.sha256(plaintext).hexdigest() != content_digest
    ):
        raise SealedInputError("sealed input digest or size mismatch")
    try:
        payload = json.loads(plaintext)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SealedInputError("sealed input plaintext is invalid JSON") from exc
    if not isinstance(payload, dict) or _canonical_json(payload) != plaintext:
        raise SealedInputError("sealed input plaintext is not canonical JSON")
    return payload


__all__ = [
    "MAX_SEALED_INPUT_PLAINTEXT_BYTES",
    "SEALED_INPUT_SCHEMA",
    "MLKEM_INPUT_SCHEMA",
    "LeasePrivateKeys",
    "SealedInputError",
    "generate_lease_keys",
    "require_mlkem",
    "generate_sealed_input_keypair",
    "open_private_input",
    "seal_private_input",
    "validate_sealed_input_public_key",
]
