"""Classify observed SSH and IKE metadata. Never infer a selection from a preference list."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

try:
    from capabilities.crypto_transition import lifecycle
except ModuleNotFoundError:
    try:
        from api.capabilities.crypto_transition import lifecycle
    except ModuleNotFoundError as exc:
        if exc.name not in {"api", "api.capabilities", "api.capabilities.crypto_transition"}:
            raise

        # Standalone protocol decoders can run without the API policy module.
        # Preserve observed identities and make the missing policy explicit.
        def lifecycle(algorithm: str, role: str, today: str) -> dict[str, str]:
            return {"algorithm": algorithm, "role": role, "status": "policy_unavailable"}


_SSH_KEYS = {
    "ssh-ed25519": "Ed25519", "ssh-dss": "DSA",
    "ecdsa-sha2-nistp256": "P-256", "ecdsa-sha2-nistp384": "P-384", "ecdsa-sha2-nistp521": "P-521",
}
_SSH_KEX = {
    "curve25519-sha256": "X25519", "curve25519-sha256@libssh.org": "X25519",
    "ecdh-sha2-nistp256": "P-256", "ecdh-sha2-nistp384": "P-384", "ecdh-sha2-nistp521": "P-521",
    "diffie-hellman-group14-sha256": "modp_2048", "diffie-hellman-group15-sha512": "modp_3072",
    "diffie-hellman-group16-sha512": "modp_4096", "diffie-hellman-group17-sha512": "modp_6144",
    "diffie-hellman-group18-sha512": "modp_8192",
}
_SSH_HYBRIDS = {
    "mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384",
    "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
}


def ssh_transition(negotiated: dict[str, Any], *, today: str | None = None) -> dict[str, Any]:
    today = today or datetime.now(timezone.utc).date().isoformat()
    key = str(negotiated.get("host_key") or "")[:100]
    kex = str(negotiated.get("kex") or "")[:100]
    entries = []
    if key:
        key_type = key.removesuffix("-cert-v01@openssh.com")
        entries.append({**lifecycle(_SSH_KEYS.get(key_type, "unknown"), "host_key", today), "observed": key})
    if kex in _SSH_HYBRIDS:
        entries.append({"role": "exchange", "algorithm": kex, "observed": kex, "status": "pqc_hybrid"})
    elif kex:
        entries.append({**lifecycle(_SSH_KEX.get(kex, "unknown"), "exchange", today), "observed": kex})
    return {"policy": "USG-NIST-2026-12-30", "as_of": today, "entries": entries, "key_exchange": kex or "unmeasured"}


def ssh_advisories(host: str, port: int, result: dict[str, Any]) -> list[dict[str, Any]]:
    advisories = []
    for entry in (result.get("crypto_transition") or {}).get("entries", []):
        if entry["status"] not in {"deprecated", "disallowed", "accelerate"} or entry["algorithm"] == "DSA":
            # The legacy classifier already reports ssh-dss at high severity.
            continue
        identity = entry["role"] == "host_key"
        role = "host key" if identity else "key exchange"
        recommendation = (
            "Stage a supported replacement host key such as P-384 for interim use, verify its fingerprint independently "
            "and update client pins before retiring the old key."
            if identity else
            "Enable a supported hybrid SSH key exchange such as mlkem768x25519-sha256 and verify the negotiated result."
        )
        advisories.append({
            "title": f"SSH {role} migration — {entry['algorithm']}",
            "severity": "info",
            "description": (
                f"The SSH session on {host}:{port} used {entry['observed']} for {role}. "
                f"Transition status under {entry['basis']} is {entry['status']}. "
                "This observation covers one session and does not establish compromise."
            ),
            "recommendation": recommendation,
            "evidence": {
                "host": host, "port": port, "host_key": result["host_key"],
                "negotiated_algorithms": result["negotiated_algorithms"],
                "crypto_transition": entry, "recommendation": recommendation,
            },
        })
    return advisories


_IKE_GROUPS = {
    14: "modp_2048", 15: "modp_3072", 16: "modp_4096", 17: "modp_6144", 18: "modp_8192",
    19: "P-256", 20: "P-384", 21: "P-521", 22: "dh_1024_160", 23: "dh_2048_224", 24: "dh_2048_256",
    31: "X25519",
}


def _u16(data: bytes, pos: int) -> int:
    return int.from_bytes(data[pos:pos + 2], "big")


def _ikev1_selection(sa: bytes) -> int | None:
    """Cleartext IPsec DOI Main Mode selection with one ISAKMP transform."""
    if len(sa) < 28 or sa[4:12] != bytes.fromhex("0000000100000001"):
        return None
    proposal = sa[12:]
    if (proposal[0] or _u16(proposal, 2) != len(proposal)
            or proposal[5:8] != b"\x01\x00\x01"):
        return None
    transform = proposal[8:]
    if transform[0] or _u16(transform, 2) != len(transform) or transform[5] != 1:
        return None
    pos, group = 8, None
    while pos < len(transform):
        if pos + 4 > len(transform):
            return None
        kind, value = _u16(transform, pos), _u16(transform, pos + 2)
        pos += 4
        if kind & 0x8000:
            if kind == 0x8004:  # Basic Group Description attribute
                if group is not None:
                    return None
                group = value
        elif kind == 4 or pos + value > len(transform):
            return None
        else:
            pos += value
    return group


def _ikev2_selection(sa: bytes) -> int | None:
    """One IKE proposal with one KE method transform (RFC 7296 §3.3)."""
    proposal = sa[4:]
    if (len(proposal) < 16 or proposal[0] or _u16(proposal, 2) != len(proposal)
            or proposal[5:7] != b"\x01\x00"):
        return None
    pos, group = 8, None
    selected = set()
    count = proposal[7]
    for idx in range(count):
        if pos + 8 > len(proposal) or proposal[pos] != (3 if idx + 1 < count else 0):
            return None
        size = _u16(proposal, pos + 2)
        if size < 8 or pos + size > len(proposal):
            return None
        transform_type = proposal[pos + 4]
        if transform_type in selected:
            return None
        selected.add(transform_type)
        if transform_type == 4:
            group = _u16(proposal, pos + 6)
        pos += size
    return group if pos == len(proposal) and {1, 2, 4} <= selected else None


def ike_transition(data: bytes, offered_groups: tuple[int, ...]) -> dict[str, Any]:
    """Classify a correlated reply only. A proposal selection is not an authenticated VPN session."""
    if len(data) < 32 or len(data) > 16384 or int.from_bytes(data[24:28], "big") != len(data):
        return {}
    if any(data[20:24]):  # Only the initial exchange
        return {}
    kind, version, exchange, flags = data[16:20]
    v1 = version == 0x10 and exchange == 2 and flags == 0
    v2 = version == 0x20 and exchange == 34 and flags & 0x28 == 0x20
    if not (v1 or v2):
        return {}
    # Bound work and reject malformed, truncated or ambiguous chains.
    pos, payloads, errors, count = 28, {}, [], 0
    while kind:
        count += 1
        if pos + 4 > len(data) or count > 32:
            return {}
        size = _u16(data, pos + 2)
        if size < 4 or pos + size > len(data):
            return {}
        payload = data[pos:pos + size]
        if v2 and kind == 41:
            # Several non-error notifications (e.g. NAT detection) can coexist.
            if size < 8 or 8 + payload[5] > size:
                return {}
            if _u16(payload, 6) < 16384:
                errors.append(payload)
        elif kind != (43 if v2 else 13):  # Vendor IDs can repeat.
            if kind in payloads:
                return {}
            payloads[kind] = payload
        kind, pos = data[pos], pos + size
    if pos != len(data):
        return {}
    suggested = False
    if v2 and len(errors) == 1 and not payloads:
        notify = errors[0]
        if len(notify) != 10 or notify[4:8] != b"\x00\x00\x00\x11":
            return {}
        # INVALID_KE_PAYLOAD requests a different group. No SA was accepted.
        group, suggested = _u16(notify, 8), True
    elif not any(data[8:16]):
        return {}
    elif v1 and 1 in payloads and 11 not in payloads:
        group = _ikev1_selection(payloads[1])
    elif v2 and 33 in payloads and not errors:
        group = _ikev2_selection(payloads[33])
        ke = payloads.get(34, b"")
        if len(ke) <= 8 or _u16(ke, 4) != group or len(payloads.get(40, b"")) < 20:
            return {}
    else:
        return {}
    if not group:
        return {}
    evidence = "suggested" if suggested else "accepted" if group in offered_groups else "unconfirmed_selection"
    row = lifecycle(_IKE_GROUPS.get(group, "unknown"), "exchange", datetime.now(timezone.utc).date().isoformat())
    details = {
        "dh_group": group, "dh_group_name": row["algorithm"], "dh_group_evidence": evidence,
        "dh_group_status": row["status"], "dh_group_accepted": evidence == "accepted",
    }
    if evidence == "accepted" and row["status"] in {"deprecated", "disallowed"}:
        details["crypto_transition"] = "replace_immediately" if row["status"] == "disallowed" else "migrate"
        details["dh_group_disallow_on"] = row["disallow_on"]
    return details
