"""Tests for TLS 1.3 PQC hybrid key-exchange probes, deep weak-crypto checks, findings, and details."""

from __future__ import annotations

import asyncio
import struct
from typing import Any

from api.capabilities.tls_legacy_probe import (
    POSTURE_CIPHER_PROBES,
    PROBE_COUNT as LEGACY_PROBE_COUNT,
    TLS12,
    client_hello,
    parse_server_flight,
    probe_legacy_tls,
)
from api.capabilities.tls_pqc_probe import (
    ALL_OFFERED_GROUPS,
    HRR_MAGIC,
    PQC_PROBE_COUNT,
    STANDARD_PQC_GROUPS,
    TLS13,
    parse_tls13_response,
    probe_tls13_key_exchange,
    tls13_client_hello,
)
from api.finding_detail.tls import build as build_tls_detail
from api.scan.capability_execution import TLS_CONNECTIONS_PER_PAIR
from api.scan.finding_evidence import tls_finding_evidence
from api.scan.severity_calibration import calibrate_finding
from scanner.scanner_tools.remediation_kb_tls import TLS_REMEDIATIONS


def _tls_record(record_type: int, payload: bytes, version: int = 0x0303) -> bytes:
    return bytes([record_type]) + struct.pack("!HH", version, len(payload)) + payload


def _handshake(kind: int, body: bytes) -> bytes:
    return bytes([kind]) + len(body).to_bytes(3, "big") + body


def _tls13_hrr(selected_group: int, cipher: int = 0x1301) -> bytes:
    ext_ver = struct.pack("!HHH", 0x002B, 2, TLS13)
    ext_ks = struct.pack("!HHH", 0x0033, 2, selected_group)
    exts = ext_ver + ext_ks
    body = (
        struct.pack("!H", TLS12)
        + HRR_MAGIC
        + b"\x00"
        + struct.pack("!H", cipher)
        + b"\x00"
        + struct.pack("!H", len(exts))
        + exts
    )
    return _tls_record(0x16, _handshake(2, body))


def _alert(description: int = 40) -> bytes:
    return _tls_record(0x15, bytes([2, description]))


def _tls12_dhe_flight(suite: int, dh_bits: int) -> bytes:
    sh_body = struct.pack("!H", TLS12) + (b"\x11" * 32) + b"\x00" + struct.pack("!H", suite) + b"\x00"
    prime_bytes = (1 << (dh_bits - 1) | 1).to_bytes((dh_bits + 7) // 8, "big")
    ske_body = struct.pack("!H", len(prime_bytes)) + prime_bytes + struct.pack("!H", 1) + b"\x02" + struct.pack("!H", 1) + b"\x03"
    payload = _handshake(2, sh_body) + _handshake(12, ske_body) + _handshake(14, b"")
    return _tls_record(0x16, payload)


def _tls12_accept(suite: int) -> bytes:
    sh_body = struct.pack("!H", TLS12) + (b"\x22" * 32) + b"\x00" + struct.pack("!H", suite) + b"\x00"
    return _tls_record(0x16, _handshake(2, sh_body) + _handshake(14, b""))


class _FakeStream:
    def __init__(self, responder):
        self._responder = responder
        self._sent = bytearray()
        self._reply: bytes | None = None
        self._pos = 0

    def write(self, data: bytes) -> None:
        self._sent.extend(data)

    async def drain(self) -> None:
        self._reply = self._responder(bytes(self._sent))

    async def read(self, n: int) -> bytes:
        assert self._reply is not None
        chunk = self._reply[self._pos:self._pos + n]
        self._pos += len(chunk)
        return chunk

    def close(self) -> None:
        pass

    async def wait_closed(self) -> None:
        pass


def _extract_offered_groups(hello: bytes) -> list[int]:
    # Record(5) + Handshake(4) + version(2) + random(32)
    body = hello[9:]
    sid_len = body[34]
    idx = 35 + sid_len
    cs_len = struct.unpack("!H", body[idx:idx + 2])[0]
    idx += 2 + cs_len
    comp_len = body[idx]
    idx += 1 + comp_len
    ext_len = struct.unpack("!H", body[idx:idx + 2])[0]
    idx += 2
    end = idx + ext_len
    while idx + 4 <= end:
        ext_type, item_len = struct.unpack("!HH", body[idx:idx + 4])
        idx += 4
        ext_body = body[idx:idx + item_len]
        idx += item_len
        if ext_type == 0x000A and len(ext_body) >= 2:
            glen = struct.unpack("!H", ext_body[:2])[0]
            return [struct.unpack("!H", ext_body[2 + i:4 + i])[0] for i in range(0, glen, 2)]
    return []


def _extract_offered_suites(hello: bytes) -> list[int]:
    body = hello[9:]
    sid_len = body[34]
    idx = 35 + sid_len
    cs_len = struct.unpack("!H", body[idx:idx + 2])[0]
    return [struct.unpack("!H", body[idx + 2 + i:idx + 4 + i])[0] for i in range(0, cs_len, 2)]


def test_tls13_client_hello_and_hrr_parsing():
    hello = tls13_client_hello(ALL_OFFERED_GROUPS, "example.test")
    assert b"example.test" in hello
    assert _extract_offered_groups(hello) == list(ALL_OFFERED_GROUPS)

    ip_hello = tls13_client_hello(ALL_OFFERED_GROUPS, "192.0.2.10")
    assert b"192.0.2.10" not in ip_hello  # RFC 6066 forbids IP literal in SNI

    flight = parse_tls13_response(_tls13_hrr(0x11EC), offered_groups=ALL_OFFERED_GROUPS)
    assert flight.outcome == "accepted"
    assert flight.is_hrr is True
    assert flight.selected_group == 0x11EC
    assert flight.cipher == 0x1301


def test_pqc_probe_classifications():
    def run_with_server_groups(server_groups: list[int], tls13_supported: bool = True) -> dict[str, Any]:
        async def connect(_addr: str, _port: int):
            def respond(hello: bytes) -> bytes:
                offered = _extract_offered_groups(hello)
                for group in server_groups:
                    if group in offered:
                        return _tls13_hrr(group)
                return _alert(40)
            stream = _FakeStream(respond)
            return stream, stream
        return asyncio.run(probe_tls13_key_exchange(
            "192.0.2.10", 443, "example.test", timeout=2.0, connect=connect, tls13_supported=tls13_supported,
        ))

    # 1. Server prefers standardized NIST FIPS 203 hybrid X25519MLKEM768 (1 probe!)
    neg = run_with_server_groups([0x11EC, 0x001D])
    assert neg["status"] == "negotiated"
    assert neg["pqc_supported"] is True
    assert neg["preferred_group"] == "X25519MLKEM768"
    assert neg["pqc_groups_supported"] == ["X25519MLKEM768"]
    assert neg["probe_connections"] == 1

    # 2. Server prefers classical X25519 but supports SecP256r1MLKEM768 (2 probes)
    not_pref = run_with_server_groups([0x001D, 0x11EB])
    assert not_pref["status"] == "supported_not_preferred"
    assert not_pref["pqc_supported"] is True
    assert not_pref["preferred_group"] == "X25519"
    assert not_pref["pqc_groups_supported"] == ["SecP256r1MLKEM768"]
    assert not_pref["probe_connections"] == 2

    # 3. Server only supports classical X25519/P-256 -> not_supported
    classical = run_with_server_groups([0x001D, 0x0017])
    assert classical["status"] == "not_supported"
    assert classical["pqc_supported"] is False
    assert classical["preferred_group"] == "X25519"
    assert classical["probe_connections"] == 2

    # 4. Server prefers classical X25519 and also accepts only the deprecated pre-FIPS Kyber
    #    draft 0x6399 -> draft_only (the second probe still offers the draft group)
    draft = run_with_server_groups([0x001D, 0x6399])
    assert draft["status"] == "draft_only"
    assert draft["pqc_supported"] is False
    assert draft["preferred_group"] == "X25519"
    assert draft["pqc_groups_supported"] == []
    assert draft["draft_pqc_groups_supported"] == ["X25519Kyber768Draft00"]
    # The third probe (FIPS 203 alone) is refused, proving ML-KEM absent.
    assert draft["probe_connections"] == 3

    # 4b. Server prefers the draft and supports nothing standardized -> draft_only
    draft_preferred = run_with_server_groups([0x6399, 0x001D])
    assert draft_preferred["status"] == "draft_only"
    assert draft_preferred["pqc_supported"] is False
    assert draft_preferred["draft_pqc_groups_supported"] == ["X25519Kyber768Draft00"]
    assert draft_preferred["probe_connections"] == 2

    # 4c. Server prefers the draft but also supports FIPS 203 ML-KEM: the second probe offers the
    #     standardized groups alone, so the draft preference does not hide them.
    mixed = run_with_server_groups([0x6399, 0x001D, 0x11EC])
    assert mixed["status"] == "supported_not_preferred"
    assert mixed["pqc_supported"] is True
    assert mixed["pqc_groups_supported"] == ["X25519MLKEM768"]
    assert mixed["draft_pqc_groups_supported"] == ["X25519Kyber768Draft00"]
    assert mixed["probe_connections"] == 2

    # 4e. Classical preferred, the draft ranked above ML-KEM: the full PQC probe picks the draft,
    #     so a third probe offers FIPS 203 alone and finds ML-KEM -> supported_not_preferred
    classical_draft_mlkem = run_with_server_groups([0x001D, 0x6399, 0x11EC])
    assert classical_draft_mlkem["status"] == "supported_not_preferred"
    assert classical_draft_mlkem["pqc_supported"] is True
    assert classical_draft_mlkem["preferred_group"] == "X25519"
    assert classical_draft_mlkem["pqc_groups_supported"] == ["X25519MLKEM768"]
    assert classical_draft_mlkem["draft_pqc_groups_supported"] == ["X25519Kyber768Draft00"]
    assert classical_draft_mlkem["probe_connections"] == 3
    assert [row["probe"] for row in classical_draft_mlkem["probes"]] == [
        "preferred_group", "pqc_only", "pqc_standard_only",
    ]

    # 4f. Same server, but the FIPS 203-only probe gets no answer: ML-KEM support is unknown,
    #     so neither draft_only nor not_supported is claimed.
    async def silent_on_standard_only(_addr: str, _port: int):
        def respond(hello: bytes) -> bytes:
            offered = _extract_offered_groups(hello)
            if offered == list(STANDARD_PQC_GROUPS):
                return b""
            for group in (0x001D, 0x6399, 0x11EC):
                if group in offered:
                    return _tls13_hrr(group)
            return _alert(40)
        stream = _FakeStream(respond)
        return stream, stream
    unknown = asyncio.run(probe_tls13_key_exchange(
        "192.0.2.10", 443, "example.test", timeout=2.0, connect=silent_on_standard_only,
        tls13_supported=True,
    ))
    assert unknown["status"] == "inconclusive"
    assert unknown["pqc_supported"] is None
    assert unknown["draft_pqc_groups_supported"] == ["X25519Kyber768Draft00"]
    assert unknown["probe_connections"] == 3

    # 4d. Classical preferred, FIPS 203 accepted ahead of the draft -> supported_not_preferred
    classical_mixed = run_with_server_groups([0x001D, 0x11EC, 0x6399])
    assert classical_mixed["status"] == "supported_not_preferred"
    assert classical_mixed["pqc_groups_supported"] == ["X25519MLKEM768"]
    assert classical_mixed["probe_connections"] == 2

    # 5. Server does not support TLS 1.3 -> tls13_required with 0 connections
    no_13 = run_with_server_groups([0x001D], tls13_supported=False)
    assert no_13["status"] == "tls13_required"
    assert no_13["pqc_supported"] is False
    assert no_13["probe_connections"] == 0


def test_legacy_probe_detects_static_rsa_cbc_and_weak_dh_params():
    dhe_flight = parse_server_flight(_tls12_dhe_flight(0x009E, 1024), offered_version=TLS12, offered_suites=(0x009E,))
    assert dhe_flight.outcome == "accepted"
    assert dhe_flight.dh_param_bits == 1024

    async def connect(_addr: str, _port: int):
        def respond(hello: bytes) -> bytes:
            suites = _extract_offered_suites(hello)
            if 0x009C in suites and 0xC02F not in suites:  # rsa_no_pfs probe
                return _tls12_accept(0x009C)
            if 0xC013 in suites and 0xC02F not in suites:  # cbc_sha1 probe
                return _tls12_accept(0xC013)
            if 0x009E in suites and 0xC02F not in suites:  # dhe_params probe
                return _tls12_dhe_flight(0x009E, 1024)
            return _alert(40)
        stream = _FakeStream(respond)
        return stream, stream

    result = asyncio.run(probe_legacy_tls("192.0.2.10", 443, "example.test", timeout=2.0, connect=connect))
    assert result["probe_connections"] == LEGACY_PROBE_COUNT
    assert result["no_pfs_ciphers_supported"] == ["AES128-GCM-SHA256"]
    assert result["cbc_ciphers_supported"] == ["ECDHE-RSA-AES128-SHA"]
    assert result["dh_param_bits"] == 1024
    assert result["weak_dh_params"] is True
    assert result["weak_ciphers_supported"] == []  # broken ciphers stay separate
    assert len(result["cipher_posture_probes"]) == len(POSTURE_CIPHER_PROBES)
    assert TLS_CONNECTIONS_PER_PAIR == 4 + LEGACY_PROBE_COUNT + PQC_PROBE_COUNT


def test_tls_finalizer_severity_evidence_detail_and_remediation():
    obs = {
        "kind": "tls_protocol",
        "origin": "https://example.test",
        "server_hostname": "example.test",
        "pinned_address": "192.0.2.10",
        "port": 443,
        "status": "success",
        "protocol": "TLSv1.3",
        "supported_protocols": ["TLSv1.2", "TLSv1.3"],
        "tls_13_supported": True,
        "cipher": "TLS_AES_128_GCM_SHA256",
        "cipher_bits": 128,
        "weak_cipher": False,
        "no_forward_secrecy_supported": True,
        "no_pfs_ciphers_supported": ["AES128-GCM-SHA256"],
        "cbc_cipher_supported": True,
        "cbc_ciphers_supported": ["ECDHE-RSA-AES128-SHA"],
        "dh_param_bits": 768,
        "weak_dh_params": True,
        "key_exchange_group": "X25519",
        "post_quantum": {
            "status": "not_supported",
            "pqc_supported": False,
            "preferred_group": "X25519",
            "preferred_group_code": "0x001d",
            "preferred_group_category": "classical",
            "pqc_groups_supported": [],
            "draft_pqc_groups_supported": [],
            "standard": "NIST FIPS 203 / RFC 10024",
            "probes": [{"probe": "preferred_group", "result": "accepted", "selected_group": "X25519"}],
        },
        "certificate_sha256": "a" * 64,
        "certificate_trust": "trusted",
    }

    for check, expected_sev in (
        ("tls_no_forward_secrecy", "medium"),
        ("tls_weak_dh_params", "high"),  # 768-bit < 1024 escalates to high
        ("tls_cbc_cipher", "low"),
        ("tls_pqc_not_supported", "info"),
    ):
        ev = {
            "check": check,
            "origin": obs["origin"],
            "pinned_address": obs["pinned_address"],
            "port": 443,
            "protocol": "TLSv1.3",
            "cipher": obs["cipher"],
            **tls_finding_evidence(obs, [obs], check=check),
        }
        finding = calibrate_finding({
            "tool": "tls.inspect",
            "title": check,
            "severity": "medium",
            "url": obs["origin"],
            "evidence": ev,
        })
        assert finding["severity"] == expected_sev
        detail = build_tls_detail(finding, ev)
        assert detail["summary"] and detail["fix"] and detail["reproduce"] and detail["verify"]
        assert check in TLS_REMEDIATIONS

    # Also verify 1024-bit DHE calibrates to medium, and tls_13_not_supported calibrates to low
    dh_1024 = calibrate_finding({
        "tool": "tls.inspect",
        "title": "Weak DH",
        "severity": "medium",
        "url": obs["origin"],
        "evidence": {"check": "tls_weak_dh_params", "dh_param_bits": 1024},
    })
    assert dh_1024["severity"] == "medium"

    no_13_ev = {"check": "tls_13_not_supported", "supported_protocols": ["TLSv1.2"]}
    no_13 = calibrate_finding({
        "tool": "tls.inspect",
        "title": "TLS 1.3 is not supported",
        "severity": "low",
        "url": obs["origin"],
        "evidence": no_13_ev,
    })
    assert no_13["severity"] == "low"
    assert build_tls_detail(no_13, no_13_ev)["fix"]
    assert "tls_13_not_supported" in TLS_REMEDIATIONS


def test_probe_legacy_tls_collects_weak_dh_bits_from_any_accepting_probe(monkeypatch) -> None:
    """If the dedicated dhe_params probe gets no_answer (rate-limited/dropped) while cbc_sha1 or a
    protocol probe observes 1024-bit DHE, probe_legacy_tls still surfaces dh_param_bits=1024."""
    from api.capabilities import tls_legacy_probe

    async def fake_send_probe(address, port, hello, *, offered_version, offered_suites, timeout, connect):
        if offered_version == tls_legacy_probe.TLS10:
            return tls_legacy_probe.ServerFlight(
                outcome="accepted",
                version=tls_legacy_probe.TLS10,
                suite=0x0033,  # DHE-RSA-AES128-SHA
                dh_param_bits=1024,
                complete=True,
            )
        if 0xC013 in offered_suites and 0x0033 in offered_suites:  # cbc_sha1 probe
            return tls_legacy_probe.ServerFlight(
                outcome="accepted",
                version=tls_legacy_probe.TLS12,
                suite=0x0033,
                dh_param_bits=1024,
                complete=True,
            )
        return tls_legacy_probe.ServerFlight(outcome="no_answer")

    monkeypatch.setattr(tls_legacy_probe, "send_probe", fake_send_probe)

    async def unused_connect(address: str, port: int):  # pragma: no cover
        raise AssertionError("fake_send_probe should not call connect")

    result = asyncio.run(
        tls_legacy_probe.probe_legacy_tls(
            "198.51.100.10", 443, "dh1024.example.test", timeout=2.0, connect=unused_connect,
        )
    )
    assert result["dh_param_bits"] == 1024
    assert result["weak_dh_params"] is True
    assert result["cbc_ciphers_supported"] == ["DHE-RSA-AES128-SHA"]
    assert result["best"]["protocol"] == "TLSv1.2"


def test_cleartext_http_finding_is_scope_aware_and_skips_https_redirects() -> None:
    """Public http:// 2xx origins emit verified medium CWE-319; private/loopback emit info;
    redirects (301 -> https://) and https:// origins emit nothing."""
    from api.finding_detail import build_finding_detail
    from api.scan.finalizer import _baseline_cleartext_http_finding
    from api.scan.severity_calibration import calibrate_finding

    public_finding = _baseline_cleartext_http_finding(
        {"origin": "http://http.badssl.com", "pinned_address": "104.154.89.105"},
        {"status": 200, "final_url": "http://http.badssl.com/"},
        observed_response={"status": 200},
        receipt={"capability": "http.request"},
        capability_name="http.request",
        kind="http_observation",
    )
    assert public_finding is not None
    calibrate_finding(public_finding)
    assert public_finding["severity"] == "medium"
    assert public_finding["cwe"] == "CWE-319"
    assert public_finding["proof_state"] == "verified"
    assert public_finding["evidence"]["network_scope"] == "public"
    detail = build_finding_detail(public_finding)
    assert detail["class"] == "transport.cleartext_http"
    assert detail["fix"] and detail["reproduce"] and detail["verify"]

    private_finding = _baseline_cleartext_http_finding(
        {"origin": "http://127.0.0.1:3000", "pinned_address": "127.0.0.1"},
        {"status": 200, "final_url": "http://127.0.0.1:3000/"},
        observed_response={"status": 200},
        receipt={"capability": "http.request"},
        capability_name="http.request",
        kind="http_observation",
    )
    assert private_finding is not None
    calibrate_finding(private_finding)
    assert private_finding["severity"] == "info"
    assert private_finding["evidence"]["network_scope"] == "private_or_local"

    # Redirects to HTTPS or HTTPS origins must never emit tls_cleartext_http.
    assert _baseline_cleartext_http_finding(
        {"origin": "http://example.com", "pinned_address": "93.184.216.34"},
        {"status": 301, "final_url": "https://example.com/"},
        observed_response={"status": 301},
        receipt={},
        capability_name="http.request",
        kind="http_observation",
    ) is None
    assert _baseline_cleartext_http_finding(
        {"origin": "https://example.com", "pinned_address": "93.184.216.34"},
        {"status": 200, "final_url": "https://example.com/"},
        observed_response={"status": 200},
        receipt={},
        capability_name="http.request",
        kind="http_observation",
    ) is None


