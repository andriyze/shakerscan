"""Role-aware inventory for the 2026-12-30 USG/NIST transition guidance.

Statuses describe new use only. Never infer key identity from the key size,
a certificate's issuer signature, or a record protection cipher.
"""

from __future__ import annotations

from datetime import date
import re
from typing import Mapping

from .tls_metadata import GROUPS

_CURVES = {
    "secp256r1": "P-256",
    "prime256v1": "P-256",
    "secp224r1": "P-224",
    "secp384r1": "P-384",
    "secp521r1": "P-521",
    "secp256k1": "secp256k1",
    **{
        f"sect{bits}{suffix}": f"{letter}-{bits}"
        for bits in (233, 283)
        for suffix, letter in (("k1", "K"), ("r1", "B"))
    },
}
_PQC = {name: kind for name, kind in GROUPS.values() if kind.startswith("pqc_")}
_DH = {"dh_1024_160", "dh_2048_224", "dh_2048_256"}
_LEGACY_DISALLOWED = _DH | {"DSA"}
_SAFE = {prefix + size for prefix in ("ffdhe", "modp_") for size in ("2048", "3072", "4096", "6144", "8192")}
_MIGRATE = {"Ed25519", "P-224", "P-256", "B-233", "B-283", "K-233", "K-283"}
_INTERIM = {"P-384", "P-521", "Ed448", "RSA ≥2048"} | _SAFE
_URGENT = {"deprecated", "disallowed", "accelerate", "draft"}
_PREFIX = "2.16.840.1.101.3.4.3."
_OIDS = {
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.2.840.10040.4.1": "DSA",
    **{_PREFIX + str(i): f"ML-DSA-{level}" for i, level in enumerate((44, 65, 87), 17)},
    **{_PREFIX + str(i): "SLH-DSA" for i in range(20, 32)},
}


def _check_slug(algorithm: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", algorithm.lower()).strip("_")
    if "≥" in algorithm or ">=" in algorithm:
        slug = f"{slug}_plus"
    return slug or "unknown"


def key_name(key: Mapping) -> str:
    oid = str(key.get("public_key_oid") or "")
    if oid in _OIDS:
        return _OIDS[oid]
    kind = str(key.get("public_key_type") or "").lower().lstrip("_")
    curve = str(key.get("public_key_curve") or "").lower()
    if curve:
        return _CURVES.get(curve, "unknown")
    for prefix, algorithm in (
        ("ed25519", "Ed25519"),
        ("ed448", "Ed448"),
        ("dsa", "DSA"),
        ("mldsa", "ML-DSA"),
        ("slhdsa", "SLH-DSA"),
    ):
        if kind.startswith(prefix):
            return algorithm
    if kind.startswith("rsa") and isinstance(key.get("public_key_bits"), int):
        return "RSA ≥2048" if key["public_key_bits"] >= 2048 else "RSA <2048"
    return "unknown"


def lifecycle(algorithm: str, role: str, today: str) -> dict:
    """Dates from csrc.nist.gov/projects/crypto-transitions/timelines."""
    algorithm = _CURVES.get(algorithm.lower(), algorithm)
    row = {"role": role, "algorithm": algorithm, "status": "unclassified"}
    if algorithm in _DH or algorithm == "DSA":
        row.update(status="disallowed", basis="NIST", disallow_on="2026-12-30")
    elif algorithm in _MIGRATE or algorithm in _INTERIM:
        early = algorithm in _MIGRATE
        start, stop = ("2026-12-30", "2028-01-01") if early else ("2029-01-01", "2033-01-01")
        row.update(
            status="disallowed" if today >= stop else "deprecated" if today >= start else "interim",
            basis="NIST",
            deprecate_on=start,
            disallow_on=stop,
        )
    elif algorithm in {"X25519", "X448", "secp256k1"}:
        row.update(status="accelerate", basis="USG prime-field guidance")
    elif algorithm in _PQC:
        row["status"] = "draft" if _PQC[algorithm] == "pqc_draft" else _PQC[algorithm]
    elif algorithm.startswith(("ML-DSA", "SLH-DSA")):
        row["status"] = "pqc_signature"
    if role == "ca" and algorithm == "P-256":
        row["public_ca_review_by"] = "2027-03-15"
    return row


def observation_date(item: Mapping) -> str:
    """Deterministic replay. Historical rows without a timestamp use the policy issue date."""
    try:
        return date.fromisoformat(str(item.get("crypto_observed_on"))).isoformat()
    except ValueError:
        return "2026-12-30"


def inventory(item: Mapping, *, today: str | None = None) -> dict:
    today = today or observation_date(item)
    entries = []
    leaf = key_name(
        {k.removeprefix("certificate_"): v for k, v in item.items() if k.startswith("certificate_")}
    )
    entries.append(lifecycle(leaf, "leaf", today))
    seen = set()
    for attempt in (item.get("protocol_attempts") or [])[:16]:
        if isinstance(attempt, Mapping) and attempt.get("supported") is True:
            alt = attempt.get("certificate_key")
            if isinstance(alt, Mapping) and key_name(alt) != leaf:
                entries.append(
                    {
                        **lifecycle(key_name(alt), "leaf", today),
                        "protocol": attempt.get("protocol"),
                        "sha256": attempt.get("certificate_sha256"),
                    }
                )
    for source in ("certificate_verified_chain_details", "certificate_chain_details"):
        for idx, ca in enumerate((item.get(source) or [])[1:12], 1):
            if not isinstance(ca, Mapping) or ca.get("is_ca") is not True:
                continue
            digest = ca.get("sha256")
            if digest and digest in seen:
                continue
            if digest:
                seen.add(digest)
            entries.append(
                {
                    **lifecycle(key_name(ca), "ca", today),
                    "sha256": digest,
                    "path": "local_verified" if "verified" in source else "presented",
                    "depth": idx,
                }
            )
    for section in (
        "protocol_attempts",
        "cipher_posture_probes",
        "legacy_protocol_probes",
        "weak_cipher_probes",
    ):
        attempts = (item.get(section) or [])[:24]
        if (
            section == "protocol_attempts"
            and not attempts
            and (item.get("handshake_group") or item.get("handshake_signature"))
        ):
            attempts = [{**item, "supported": True}]
        for attempt in attempts:
            if not isinstance(attempt, Mapping) or attempt.get("supported") is not True:
                continue
            role = "exchange" if section == "protocol_attempts" else "server_offer"
            for field in ("handshake_group", "handshake_signature"):
                value = str(attempt.get(field) or "")[:64]
                if not value:
                    continue
                alg = "DSA" if value.startswith("dsa_") else value
                if field == "handshake_signature" and value.startswith("ecdsa_secp"):
                    alg = value.split("_")[1]
                entry = lifecycle(alg, role if field == "handshake_group" else "signature", today)
                entry.update(
                    protocol=attempt.get("negotiated_protocol") or attempt.get("protocol"),
                    observed=value,
                    source=section,
                )
                if entry not in entries:
                    entries.append(entry)
    selected = item.get("key_exchange_group")
    if selected:
        entries.append(lifecycle(str(selected)[:64], "selection", today))
    signature = str(item.get("handshake_signature") or "")
    auth = "unmeasured"
    if signature.startswith("ML-DSA-") and leaf == signature:
        auth = "pqc_signature_observed"
    elif signature.lower().startswith(("ecdsa_", "dsa_", "ed25519", "ed448", "rsa_")):
        auth = "classical_signature_observed"
    exchange = str(item.get("handshake_group") or "unmeasured")
    category = next((kind for name, kind in GROUPS.values() if name == exchange), "unmeasured")
    if exchange in _SAFE or exchange in _DH:
        category = "classical"
    return {
        "exchange_status": category,
        "policy": "USG-NIST-2026-12-30",
        "as_of": today,
        "entries": entries,
        "authentication": auth,
        "key_exchange": item.get("handshake_group") or "unmeasured",
        "certificate_signature": _OIDS.get(str(item.get("certificate_signature_algorithm") or "")),
        "verified_path_observed": bool(item.get("certificate_verified_chain_details")),
    }


def issues(report: Mapping) -> dict:
    """Stable finding identities. Repeated observations retain their provenance in the inventory."""
    results = {}
    for entry in report["entries"]:
        role, alg, status = entry["role"], entry["algorithm"], entry["status"]
        if status not in _URGENT or status == "draft":
            continue
        if role == "signature" and any(
            e["role"] == "leaf" and e["algorithm"] == alg for e in report["entries"]
        ):
            continue
        label = {
            "leaf": "certificate key",
            "ca": "CA key (review public trust path)",
            "signature": "server signature",
            "server_offer": "server key exchange offer",
            "exchange": "negotiated key exchange",
            "selection": "key exchange probe selection",
        }[role]
        family = "exchange" if role in ("server_offer", "selection") else role
        check = f"tls_transition_{family}_{_check_slug(alg)}"
        severity = "high" if alg in _LEGACY_DISALLOWED else "info"
        results.setdefault(
            check,
            (
                f"TLS cryptography transition — {alg} {label}",
                severity,
                entry,
            ),
        )
    return results
