"""TLS 1.3 key-exchange and Post-Quantum Cryptography (PQC) hybrid readiness probes.

Probes negotiated TLS 1.3 NamedGroups using pure-Python raw ClientHello messages (RFC 8446 §4.2.8
empty ``key_share`` → ``HelloRetryRequest.selected_group``) so the worker detects NIST FIPS 203 /
RFC 10024 hybrid post-quantum key exchange (``X25519MLKEM768``, ``SecP256r1MLKEM768``,
``SecP384r1MLKEM1024``) and deprecated pre-FIPS Kyber drafts (``X25519Kyber768Draft00``)
independently of the container's OpenSSL version.

Nothing here completes a handshake or sends application data: at most ``PQC_PROBE_COUNT`` bounded
TCP connections to the caller's frozen target address, reading at most ``_MAX_RESPONSE_BYTES``.
"""

from __future__ import annotations

import asyncio
import os
import struct
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Mapping, Sequence

try:
    from capabilities.tls_legacy_probe import _extension, _sni_host
except ModuleNotFoundError:  # package import in host-side tests
    from .tls_legacy_probe import _extension, _sni_host

TLS12 = 0x0303
TLS13 = 0x0304

# RFC 8446 §4.1.3 SHA-256("HelloRetryRequest") magic ServerHello.random value.
HRR_MAGIC = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

TLS13_CIPHERS: Mapping[int, tuple[str, int]] = {
    0x1301: ("TLS_AES_128_GCM_SHA256", 128),
    0x1302: ("TLS_AES_256_GCM_SHA384", 256),
    0x1303: ("TLS_CHACHA20_POLY1305_SHA256", 256),
}

# IANA TLS Supported Groups -> (canonical name, category).
# Categories:
# - pqc_hybrid: NIST FIPS 203 ML-KEM + classical ECDHE hybrid (RFC 10024)
# - pqc_standalone: pure NIST FIPS 203 ML-KEM
# - pqc_draft: deprecated pre-FIPS Kyber draft hybrid (upgrade to RFC 10024 ML-KEM)
# - classical: classical ECDHE / FFDHE only (vulnerable to HNDL / CRQC)
GROUPS: Mapping[int, tuple[str, str]] = {
    0x11EC: ("X25519MLKEM768", "pqc_hybrid"),
    0x11EB: ("SecP256r1MLKEM768", "pqc_hybrid"),
    0x11ED: ("SecP384r1MLKEM1024", "pqc_hybrid"),
    0x0201: ("MLKEM768", "pqc_standalone"),
    0x0202: ("MLKEM1024", "pqc_standalone"),
    0x0200: ("MLKEM512", "pqc_standalone"),
    0x6399: ("X25519Kyber768Draft00", "pqc_draft"),
    0x639A: ("SecP256r1Kyber768Draft00", "pqc_draft"),
    0x001D: ("X25519", "classical"),
    0x0017: ("secp256r1", "classical"),
    0x0018: ("secp384r1", "classical"),
    0x0019: ("secp521r1", "classical"),
    0x001E: ("X448", "classical"),
    0x0100: ("ffdhe2048", "classical"),
    0x0101: ("ffdhe3072", "classical"),
    0x0102: ("ffdhe4096", "classical"),
}

STANDARD_PQC_GROUPS: tuple[int, ...] = (0x11EC, 0x11EB, 0x11ED, 0x0201, 0x0202, 0x0200)
DRAFT_PQC_GROUPS: tuple[int, ...] = (0x6399, 0x639A)
CLASSICAL_GROUPS: tuple[int, ...] = (0x001D, 0x0017, 0x0018, 0x0019, 0x001E)
ALL_OFFERED_GROUPS: tuple[int, ...] = STANDARD_PQC_GROUPS + DRAFT_PQC_GROUPS + CLASSICAL_GROUPS
PQC_ONLY_GROUPS: tuple[int, ...] = STANDARD_PQC_GROUPS + DRAFT_PQC_GROUPS

# Maximum connections per origin/address pair:
# 1) preferred_group (PQC + classical with empty key_share)
# 2) pqc_only after a classical pick, or pqc_standard_only after a draft pick
# 3) pqc_standard_only, only when probe 2 (pqc_only) selects a Kyber draft group
PQC_PROBE_COUNT = 3
PQC_STANDARD_LABEL = "NIST FIPS 203 / RFC 10024"

_MAX_RESPONSE_BYTES = 16 * 1024
_HANDSHAKE, _ALERT = 0x16, 0x15
_SERVER_HELLO = 2
_EXT_SNI = 0x0000
_EXT_SUPPORTED_GROUPS = 0x000A
_EXT_SIGNATURE_ALGORITHMS = 0x000D
_EXT_SUPPORTED_VERSIONS = 0x002B
_EXT_PSK_MODES = 0x002D
_EXT_KEY_SHARE = 0x0033

_SIGNATURE_ALGORITHMS: tuple[int, ...] = (
    0x0403, 0x0503, 0x0603,  # ecdsa_secp256r1/384/521_sha256/384/512
    0x0804, 0x0805, 0x0806,  # rsa_pss_rsae_sha256/384/512
    0x0807,                  # ed25519
    0x0401, 0x0501, 0x0601,  # rsa_pkcs1_sha256/384/512
)

Connector = Callable[[str, int], Awaitable[tuple[Any, Any]]]


def tls13_client_hello(
    groups: Sequence[int],
    server_name: str | None,
    *,
    random: bytes | None = None,
    session_id: bytes | None = None,
) -> bytes:
    """Build a TLS 1.3 ClientHello with empty ``key_share`` offering ``groups``."""
    rand = random if random is not None and len(random) == 32 else os.urandom(32)
    sid = session_id if session_id is not None and len(session_id) == 32 else os.urandom(32)
    cipher_bytes = b"".join(struct.pack("!H", code) for code in TLS13_CIPHERS)
    body = struct.pack("!H", TLS12) + rand + bytes([len(sid)]) + sid
    body += struct.pack("!H", len(cipher_bytes)) + cipher_bytes + b"\x01\x00"

    extensions = b""
    host = _sni_host(server_name)
    if host is not None:
        entry = b"\x00" + struct.pack("!H", len(host)) + host
        extensions += _extension(_EXT_SNI, struct.pack("!H", len(entry)) + entry)
    group_bytes = b"".join(struct.pack("!H", code) for code in groups)
    extensions += _extension(_EXT_SUPPORTED_GROUPS, struct.pack("!H", len(group_bytes)) + group_bytes)
    sig_bytes = b"".join(struct.pack("!H", code) for code in _SIGNATURE_ALGORITHMS)
    extensions += _extension(_EXT_SIGNATURE_ALGORITHMS, struct.pack("!H", len(sig_bytes)) + sig_bytes)
    # TLS 1.3 only so the server cannot silently downgrade to TLS 1.2.
    extensions += _extension(_EXT_SUPPORTED_VERSIONS, b"\x02\x03\x04")
    extensions += _extension(_EXT_PSK_MODES, b"\x01\x01")
    # Empty key_share vector (RFC 8446 §4.2.8): server answers with HelloRetryRequest naming its
    # selected_group, or an alert if none of the offered groups are supported.
    extensions += _extension(_EXT_KEY_SHARE, b"\x00\x00")

    body += struct.pack("!H", len(extensions)) + extensions
    handshake = bytes([1]) + len(body).to_bytes(3, "big") + body
    return bytes([_HANDSHAKE]) + struct.pack("!HH", 0x0301, len(handshake)) + handshake


@dataclass
class Tls13GroupFlight:
    """Result of one TLS 1.3 empty-key_share group negotiation probe."""

    outcome: str = "no_answer"  # accepted | refused | downgraded | no_answer | invalid
    selected_group: int | None = None
    is_hrr: bool = False
    cipher: int | None = None
    alert: int | None = None
    complete: bool = False


def parse_tls13_response(data: bytes, *, offered_groups: Sequence[int]) -> Tls13GroupFlight:
    """Parse a ServerHello / HelloRetryRequest or Alert from ``data``."""
    flight = Tls13GroupFlight()
    handshake = bytearray()
    offset = 0
    saw_record = False
    offered_set = set(offered_groups)
    while offset + 5 <= len(data):
        record_type = data[offset]
        record_version = struct.unpack("!H", data[offset + 1:offset + 3])[0]
        length = struct.unpack("!H", data[offset + 3:offset + 5])[0]
        if record_type not in {_HANDSHAKE, _ALERT, 0x14, 0x17} or record_version >> 8 != 3 or length > 18_432:
            if not saw_record:
                flight.outcome = "invalid"
            break
        saw_record = True
        payload = data[offset + 5:offset + 5 + length]
        offset += 5 + length
        if len(payload) < length:
            break
        if record_type == _ALERT:
            if len(payload) >= 2:
                flight.outcome, flight.alert, flight.complete = "refused", payload[1], True
            break
        if record_type != _HANDSHAKE:
            continue
        handshake.extend(payload)
        if _consume_tls13_server_hello(handshake, flight, offered_set):
            break
    if flight.outcome == "no_answer" and saw_record:
        flight.outcome = "invalid"
    return flight


def _consume_tls13_server_hello(
    buffer: bytearray, flight: Tls13GroupFlight, offered_groups: set[int],
) -> bool:
    while len(buffer) >= 4:
        kind = buffer[0]
        length = int.from_bytes(buffer[1:4], "big")
        if len(buffer) < 4 + length:
            return False
        body = bytes(buffer[4:4 + length])
        del buffer[:4 + length]
        if kind != _SERVER_HELLO:
            continue
        if len(body) < 38:
            flight.outcome, flight.complete = "invalid", True
            return True
        server_random = body[2:34]
        session_length = body[34]
        cursor = 35 + session_length
        if len(body) < cursor + 3:
            flight.outcome, flight.complete = "invalid", True
            return True
        suite = struct.unpack("!H", body[cursor:cursor + 2])[0]
        cursor += 3  # cipher_suite (2) + compression_method (1)
        flight.cipher = suite
        flight.is_hrr = server_random == HRR_MAGIC
        if len(body) < cursor + 2:
            flight.outcome, flight.complete = "downgraded", True
            return True
        ext_len = struct.unpack("!H", body[cursor:cursor + 2])[0]
        cursor += 2
        ext_end = min(len(body), cursor + ext_len)
        selected_version: int | None = None
        selected_group: int | None = None
        while cursor + 4 <= ext_end:
            ext_type, item_len = struct.unpack("!HH", body[cursor:cursor + 4])
            cursor += 4
            ext_body = body[cursor:cursor + item_len]
            cursor += item_len
            if len(ext_body) < item_len:
                break
            if ext_type == _EXT_SUPPORTED_VERSIONS and len(ext_body) == 2:
                selected_version = struct.unpack("!H", ext_body)[0]
            elif ext_type == _EXT_KEY_SHARE and len(ext_body) >= 2:
                selected_group = struct.unpack("!H", ext_body[:2])[0]
        if selected_version != TLS13:
            flight.outcome, flight.complete = "downgraded", True
            return True
        if selected_group is not None and selected_group in offered_groups:
            flight.selected_group = selected_group
            flight.outcome, flight.complete = "accepted", True
        else:
            flight.outcome, flight.complete = "invalid", True
        return True
    return False


async def send_tls13_probe(
    address: str,
    port: int,
    hello: bytes,
    *,
    offered_groups: Sequence[int],
    timeout: float,
    connect: Connector,
) -> Tls13GroupFlight:
    """One TCP connection, one TLS 1.3 ClientHello, read until ServerHello/HRR or Alert."""
    writer = None
    data = bytearray()
    try:
        async def exchange() -> None:
            nonlocal writer
            reader, writer = await connect(address, port)
            writer.write(hello)
            await writer.drain()
            while len(data) < _MAX_RESPONSE_BYTES:
                chunk = await reader.read(min(8_192, _MAX_RESPONSE_BYTES - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
                flight = parse_tls13_response(bytes(data), offered_groups=offered_groups)
                if flight.complete:
                    break
        await asyncio.wait_for(exchange(), timeout=timeout)
    except asyncio.CancelledError:
        raise
    except Exception:  # noqa: BLE001 - network errors never fail the parent TLS inspection
        pass
    finally:
        if writer is not None:
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
            except Exception:  # noqa: BLE001
                pass
    if not data:
        return Tls13GroupFlight(outcome="no_answer")
    return parse_tls13_response(bytes(data), offered_groups=offered_groups)


def _group_info(code: int | None) -> tuple[str | None, str | None]:
    if code is None:
        return None, None
    return GROUPS.get(code, (f"0x{code:04x}", "unknown"))


def _probe_row(name: str, flight: Tls13GroupFlight) -> dict[str, Any]:
    group_name, category = _group_info(flight.selected_group)
    row: dict[str, Any] = {"probe": name, "result": flight.outcome}
    if flight.outcome == "accepted" and flight.selected_group is not None:
        row.update({
            "selected_group": group_name,
            "selected_group_code": f"0x{flight.selected_group:04x}",
            "category": category,
            "hrr": flight.is_hrr,
        })
        if flight.cipher in TLS13_CIPHERS:
            row["cipher"] = TLS13_CIPHERS[flight.cipher][0]
    if flight.alert is not None:
        row["alert"] = flight.alert
    return row


async def probe_tls13_key_exchange(
    address: str,
    port: int,
    server_name: str | None,
    *,
    timeout: float,
    connect: Connector,
    tls13_supported: bool,
) -> dict[str, Any]:
    """Determine TLS 1.3 preferred key-exchange group and NIST FIPS 203 PQC readiness."""
    if not tls13_supported:
        return {
            "status": "tls13_required",
            "pqc_supported": False,
            "preferred_group": None,
            "preferred_group_code": None,
            "preferred_group_category": None,
            "pqc_groups_supported": [],
            "draft_pqc_groups_supported": [],
            "standard": PQC_STANDARD_LABEL,
            "probes": [],
            "probe_connections": 0,
        }

    probes: list[dict[str, Any]] = []
    connections = 1
    first = await send_tls13_probe(
        address, port,
        tls13_client_hello(ALL_OFFERED_GROUPS, server_name),
        offered_groups=ALL_OFFERED_GROUPS,
        timeout=timeout,
        connect=connect,
    )
    probes.append(_probe_row("preferred_group", first))

    preferred_name, preferred_category = _group_info(first.selected_group)
    preferred_code = f"0x{first.selected_group:04x}" if first.selected_group is not None else None
    pqc_groups: list[str] = []
    draft_groups: list[str] = []
    status = "inconclusive"
    pqc_supported: bool | None = None

    if first.outcome == "accepted" and preferred_name is not None:
        if preferred_category in {"pqc_hybrid", "pqc_standalone"}:
            status = "negotiated"
            pqc_supported = True
            pqc_groups.append(preferred_name)
        else:
            # After a classical pick, offer every PQC group (FIPS 203 first, then the Kyber
            # draft) so a server that accepts only the draft is still seen as draft_only. After
            # a draft pick, offer the FIPS 203 groups alone: a server preferring the draft may
            # support both.
            if preferred_category == "pqc_draft":
                draft_groups.append(preferred_name)
                second_groups, second_label = STANDARD_PQC_GROUPS, "pqc_standard_only"
            else:
                second_groups, second_label = PQC_ONLY_GROUPS, "pqc_only"
            for _round in range(2):
                connections += 1
                second = await send_tls13_probe(
                    address, port,
                    tls13_client_hello(second_groups, server_name),
                    offered_groups=second_groups,
                    timeout=timeout,
                    connect=connect,
                )
                probes.append(_probe_row(second_label, second))
                sec_name, sec_cat = _group_info(second.selected_group)
                if second.outcome == "accepted" and sec_name and sec_cat in {"pqc_hybrid", "pqc_standalone"}:
                    status = "supported_not_preferred"
                    pqc_supported = True
                    pqc_groups.append(sec_name)
                elif second.outcome == "accepted" and sec_name and sec_cat == "pqc_draft":
                    if sec_name not in draft_groups:
                        draft_groups.append(sec_name)
                    status = "draft_only"
                    pqc_supported = False
                    if second_groups is PQC_ONLY_GROUPS:
                        # A server ranking the draft above ML-KEM picks it from the full PQC
                        # list; one more probe offering FIPS 203 alone tells whether it also
                        # supports the standard.
                        second_groups, second_label = STANDARD_PQC_GROUPS, "pqc_standard_only"
                        continue
                elif second.outcome in {"refused", "downgraded"}:
                    status = "draft_only" if draft_groups else "not_supported"
                    pqc_supported = False
                else:
                    # No answer: whether FIPS 203 is supported stays unknown, so no claim
                    # (not even draft_only, which says ML-KEM is absent).
                    status = "inconclusive"
                    pqc_supported = None
                break
    elif first.outcome in {"refused", "downgraded"}:
        status = "inconclusive"
        pqc_supported = None

    return {
        "status": status,
        "pqc_supported": pqc_supported,
        "preferred_group": preferred_name,
        "preferred_group_code": preferred_code,
        "preferred_group_category": preferred_category,
        "pqc_groups_supported": pqc_groups,
        "draft_pqc_groups_supported": draft_groups,
        "standard": PQC_STANDARD_LABEL,
        "probes": probes,
        "probe_connections": connections,
    }


__all__ = [
    "ALL_OFFERED_GROUPS",
    "CLASSICAL_GROUPS",
    "DRAFT_PQC_GROUPS",
    "GROUPS",
    "HRR_MAGIC",
    "PQC_ONLY_GROUPS",
    "PQC_PROBE_COUNT",
    "PQC_STANDARD_LABEL",
    "STANDARD_PQC_GROUPS",
    "TLS13",
    "TLS13_CIPHERS",
    "Tls13GroupFlight",
    "parse_tls13_response",
    "probe_tls13_key_exchange",
    "send_tls13_probe",
    "tls13_client_hello",
]
