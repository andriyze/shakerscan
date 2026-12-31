"""Offline JOSE, DNS and dependency metadata. No keys, claims, URLs or raw names in output."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Mapping

from .crypto_transition import lifecycle

_JOSE = {
    "ES256": "P-256",
    "ES256K": "secp256k1",
    "ES384": "P-384",
    "ES512": "P-521",
    "Ed25519": "Ed25519",
    "Ed448": "Ed448",
    "EdDSA": "EdDSA (curve unknown)",
}
_CURVES = {"P-256", "P-384", "P-521", "secp256k1", "Ed25519", "Ed448", "X25519", "X448"}
_DNS = {"3": "DSA", "6": "DSA", "13": "P-256", "14": "P-384", "15": "Ed25519", "16": "Ed448"}
# Match specific component identifiers. A dependency is evidence for review, never proof of use.
_PAIRINGS = {
    "BLS": {
        "blst",
        "blspy",
        "bls-signatures",
        "bls12-381",
        "ark-bls12-381",
        "milagro-bls-binding",
        "bls-eth-wasm",
        "blst-java",
        "bls-signatures-py",
        "bls12-381-plus",
    },
    "BN254": {"bn254", "ark-bn254", "bn128", "alt-bn128", "bn256", "rustbn.js", "rustbn-wasm"},
    "KZG": {"c-kzg", "c-kzg-4844", "ckzg", "kzg", "kzg4844", "go-kzg-4844", "rust-kzg"},
    "Pairing library": {"py-ecc", "mcl-wasm", "pairing", "ark-groth16", "snarkjs", "libsnark"},
}


def _today() -> str:
    return datetime.now(timezone.utc).date().isoformat()


def jose(metadata: Mapping, role: str) -> dict | None:
    algorithm = _JOSE.get(str(metadata.get("alg") or ""))
    curve = str(metadata.get("crv") or "")
    if role == "jwks" and curve in _CURVES:
        algorithm = curve
    if not algorithm:
        return None
    entry = lifecycle(algorithm, role, _today())
    entry["basis_of_observation"] = "published_key" if role == "jwks" else "declared_algorithm"
    if algorithm == _JOSE["EdDSA"]:
        entry.update(status="review", action="Identify Ed25519 or Ed448 from the matching public key.")
    return entry


def dns_inventory(records: Mapping, *, today: str = "2026-12-30") -> list[dict]:
    entries = []
    for label in ("host_dnskey", "root_ds"):
        for row in (records.get(label) or [])[:100]:
            name = _DNS.get(str(row.get("algorithm"))) if isinstance(row, Mapping) else None
            if name:
                entry = lifecycle(name, label, today)
                if entry not in entries:
                    entries.append(entry)
    for label, values in records.items():
        if not re.fullmatch(r"dkim_(?:default|google|selector[12]|k1|mail)", str(label)):
            continue
        for value in (values or [])[:20]:
            tags = {
                k.strip().lower(): v.strip()
                for tag in str(value).split(";")
                for k, sep, v in [tag.partition("=")]
                if sep
            }
            if tags.get("k", "").lower() == "ed25519" and tags.get("p"):
                entries.append(lifecycle("Ed25519", label, today))
                break
    return entries


def document_inventory(body: bytes) -> list[dict]:
    if len(body) > 16 * 1024 * 1024 or not body.lstrip().startswith(b"{"):
        return []
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        return []
    if not isinstance(data, dict):
        return []
    rows = []
    if isinstance(data.get("keys"), list):
        for key in data["keys"][:512]:
            if isinstance(key, dict) and key.get("kty") in ("EC", "OKP"):
                if entry := jose(key, "jwks"):
                    rows.append(entry)
    advertised = data.get("id_token_signing_alg_values_supported")
    if isinstance(advertised, list):
        for alg in advertised[:64]:
            if entry := jose({"alg": alg}, "oidc"):
                rows.append(entry)
    if data.get("bomFormat") == "CycloneDX":
        components = data.get("components")
    elif str(data.get("spdxVersion", "")).startswith("SPDX-"):
        components = data.get("packages")
    else:
        return rows
    if isinstance(components, list):
        for i, component in enumerate(components[:25000]):
            if not isinstance(component, dict):
                continue
            name = str(component.get("name", "")).rsplit("/", 1)[-1].lower().replace("_", "-")
            for family, names in _PAIRINGS.items():
                if name in names:
                    rows.append(
                        {
                            "role": "dependency",
                            "algorithm": family,
                            "component": name,
                            "component_index": i,
                            "status": "review",
                            "basis": "USG pairing guidance",
                            "action": "Confirm use and prioritize replacement of affected pairing schemes.",
                        }
                    )
    return rows


if __name__ == "__main__":
    import sys

    payload = sys.stdin.buffer.read(16 * 1024 * 1024 + 1)
    if len(payload) > 16 * 1024 * 1024:
        raise SystemExit("Document exceeds 16 MiB.")
    print(
        json.dumps(
            {
                "observations": document_inventory(payload),
                "scope": "Metadata only. Empty results do not establish absence.",
            },
            indent=2,
        )
    )
