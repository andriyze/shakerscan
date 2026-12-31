from __future__ import annotations

import asyncio
import errno
import ipaddress
import socket
import ssl

import pytest

from api.capabilities import tls as tls_capability
from api.capabilities.tls import inspect_tls_binding, inspect_tls_origin
from api.capabilities.tls_legacy_probe import PROBE_COUNT as LEGACY_PROBES
from api.runtime.models import TargetBinding

# Legacy probes plus the primary FIPS 203 PQC hybrid probe (the optional fallback probe only runs
# when the server rejects or asks for HelloRetryRequest on the first probe).
RAW_PROBES = LEGACY_PROBES + 1


def _target(*, origin: str = "https://app.example.test") -> TargetBinding:
    return TargetBinding(
        target_id="target-1",
        target_kind="web",
        canonical_host="app.example.test",
        allowed_origins=(origin,),
        allowed_addresses=("192.0.2.10",),
        allowed_root_domains=("example.test",),
    )


class _TlsObject:
    def version(self):
        return "TLSv1.3"

    def cipher(self):
        return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

    def selected_alpn_protocol(self):
        return "h2"

    def getpeercert(self, *, binary_form=False):
        return b"certificate" if binary_form else {}


class _Writer:
    def __init__(self):
        self.closed = False

    def get_extra_info(self, name):
        return _TlsObject() if name == "ssl_object" else None

    def close(self):
        self.closed = True

    async def wait_closed(self):
        return None


class _ClosedSensitiveTlsObject(_TlsObject):
    def __init__(self):
        self.closed = False

    def version(self):
        return None if self.closed else super().version()

    def cipher(self):
        return None if self.closed else super().cipher()

    def selected_alpn_protocol(self):
        return None if self.closed else super().selected_alpn_protocol()


class _ClosedSensitiveWriter(_Writer):
    def __init__(self):
        super().__init__()
        self.tls_object = _ClosedSensitiveTlsObject()

    def get_extra_info(self, name):
        return self.tls_object if name == "ssl_object" else None

    def close(self):
        self.closed = True
        self.tls_object.closed = True


def test_shared_tls_capability_runs_typed_protocol_and_trust_handshakes(monkeypatch):
    calls = []
    writer = _Writer()

    async def fake_open_connection(**kwargs):
        calls.append(kwargs)
        return object(), writer

    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)
    result = asyncio.run(inspect_tls_origin(
        "https://app.example.test",
        target=_target(),
        timeout_seconds=15,
    ))

    # Three stdlib handshakes (TLS 1.2, TLS 1.3, trust) plus the raw legacy and PQC probes, which
    # open plain TCP connections to the same frozen address.
    handshakes = [call for call in calls if "ssl" in call]
    assert len(handshakes) == 3
    assert len(calls) == 3 + RAW_PROBES
    assert {call["host"] for call in calls} == {"192.0.2.10"}
    assert {call["server_hostname"] for call in handshakes} == {"app.example.test"}
    assert result["status"] == "success"
    assert result["observation"]["protocol"] == "TLSv1.3"
    assert result["observation"]["supported_protocols"] == [
        "TLSv1.2", "TLSv1.3",
    ]
    assert result["observation"]["certificate_trust"] == "trusted"
    assert result["observation"]["certificate_sha256"]
    assert result["observation"]["attempted_addresses"] == ["192.0.2.10"]
    assert result["observation"]["connected_addresses"] == ["192.0.2.10"]
    assert result["observation"]["address_policy"]["no_runtime_resolution"] is True
    assert result["budget_consumed"] == {
        "tcp_ports_attempted": 3 + RAW_PROBES,
        "tool_wall_seconds": 1,
    }
    assert writer.closed is True


def test_tls_evidence_is_snapshotted_before_the_connection_closes(monkeypatch):
    writers = []

    async def fake_open_connection(**_kwargs):
        writer = _ClosedSensitiveWriter()
        writers.append(writer)
        return object(), writer

    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)
    result = asyncio.run(inspect_tls_origin(
        "https://app.example.test",
        target=_target(),
        timeout_seconds=15,
    ))

    observation = result["observation"]
    assert all(writer.closed for writer in writers)
    assert observation["protocol"] == "TLSv1.3"
    assert observation["cipher"] == "TLS_AES_256_GCM_SHA384"
    assert observation["legacy_protocol_negotiated"] is False


def test_tls_default_address_is_stable_not_resolver_order(monkeypatch):
    calls = []

    async def fake_open_connection(**kwargs):
        calls.append(kwargs)
        return object(), _Writer()

    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)
    target = TargetBinding(
        target_id="target-1",
        target_kind="web",
        canonical_host="app.example.test",
        allowed_origins=("https://app.example.test",),
        allowed_addresses=("2001:db8::20", "192.0.2.20", "192.0.2.10"),
        allowed_root_domains=("example.test",),
    )

    result = asyncio.run(inspect_tls_origin(
        "https://app.example.test", target=target, timeout_seconds=15,
    ))

    assert result["status"] == "success"
    assert {call["host"] for call in calls} == {"192.0.2.10"}
    assert result["observation"]["pinned_address"] == "192.0.2.10"


def test_tls_binding_inspects_every_frozen_origin_and_address(monkeypatch):
    calls = []

    async def fake_open_connection(**kwargs):
        calls.append(kwargs)
        return object(), _Writer()

    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)
    target = TargetBinding(
        target_id="target-1",
        target_kind="web",
        canonical_host="app.example.test",
        allowed_origins=(
            "https://app.example.test",
            "https://app.example.test:8443",
        ),
        allowed_addresses=("192.0.2.10", "192.0.2.11"),
        allowed_root_domains=("example.test",),
    )

    result = asyncio.run(inspect_tls_binding(target=target))

    assert result["status"] == "success"
    assert len(result["observations"]) == 4
    assert {
        (item["origin"], item["pinned_address"])
        for item in result["observations"]
    } == {
        (origin, address)
        for origin in target.allowed_origins
        for address in target.allowed_addresses
    }
    assert len(calls) == 4 * (3 + RAW_PROBES)
    assert result["budget_consumed"]["tcp_ports_attempted"] == 4 * (3 + RAW_PROBES)


def test_shared_tls_capability_blocks_origin_outside_binding(monkeypatch):
    async def unexpected_connection(**_kwargs):
        raise AssertionError("TLS traffic started outside its frozen binding")

    monkeypatch.setattr(asyncio, "open_connection", unexpected_connection)
    result = asyncio.run(inspect_tls_origin(
        "https://other.example.test",
        target=_target(),
    ))

    assert result["status"] == "blocked"
    assert result["budget_consumed"] == {
        "tcp_ports_attempted": 0,
        "tool_wall_seconds": 0,
    }


def _cdn_target() -> TargetBinding:
    # A CDN name: several A records plus AAAA records, all frozen at submission.
    return TargetBinding(
        target_id="target-1",
        target_kind="web",
        canonical_host="app.example.test",
        allowed_origins=("https://app.example.test",),
        allowed_addresses=(
            "192.0.2.10", "192.0.2.11", "2001:db8::10", "2001:db8::11",
        ),
        allowed_root_domains=("example.test",),
    )


def _ipv6_unreachable_connection(calls):
    async def fake_open_connection(**kwargs):
        calls.append(kwargs["host"])
        if ipaddress.ip_address(kwargs["host"]).version == 6:
            raise OSError(errno.ENETUNREACH, "Network is unreachable")
        return object(), _Writer()

    return fake_open_connection


def _worker_without_ipv6_route(address, _port=443):
    if ipaddress.ip_address(address).version == 6:
        return {
            "reason": "worker_route_unavailable",
            "address_family": "ipv6",
            "errno": "ENETUNREACH",
        }
    return None


def test_addresses_the_worker_cannot_route_do_not_make_a_cdn_target_partial(
    monkeypatch,
):
    calls = []
    monkeypatch.setattr(asyncio, "open_connection", _ipv6_unreachable_connection(calls))
    monkeypatch.setattr(
        tls_capability, "worker_route_gap", _worker_without_ipv6_route, raising=False,
    )

    result = asyncio.run(inspect_tls_binding(target=_cdn_target()))

    assert result["status"] == "success"
    assert result["partial"] is False
    assert result["ok"] is True
    assert result["error"] is None
    assert result["errors"] == []
    by_address = {item["pinned_address"]: item for item in result["observations"]}
    # Every frozen address stays in the record; the unroutable ones say why.
    assert set(by_address) == set(_cdn_target().allowed_addresses)
    for address in ("192.0.2.10", "192.0.2.11"):
        assert by_address[address]["status"] == "success"
    for address in ("2001:db8::10", "2001:db8::11"):
        observation = by_address[address]
        assert observation["status"] == "not_examined"
        assert observation["connected_addresses"] == []
        assert observation["examination_gap"] == {
            "reason": "worker_route_unavailable",
            "address_family": "ipv6",
            "errno": "ENETUNREACH",
        }
        # A connect the worker could not route proves nothing about the server's versions.
        assert observation["protocol_attempts"] == [{
            "protocol": "TLSv1.2",
            "supported": None,
            "error_type": "OSError",
            "error_errno": "ENETUNREACH",
        }]
        assert "certificate_sha256" not in observation
    # A locally refused connect is not retried per protocol profile.
    assert calls.count("2001:db8::10") == 1
    assert calls.count("2001:db8::11") == 1
    # The locally unroutable addresses get no legacy or PQC probes either.
    assert result["budget_consumed"]["tcp_ports_attempted"] == 2 * (3 + RAW_PROBES) + 1 + 1


def test_a_remote_unreachable_answer_stays_a_partial_failure(monkeypatch):
    calls = []
    monkeypatch.setattr(asyncio, "open_connection", _ipv6_unreachable_connection(calls))
    # The worker has an IPv6 route, so ENETUNREACH came from the target path.
    monkeypatch.setattr(
        tls_capability, "worker_route_gap", lambda *_args: None, raising=False,
    )

    result = asyncio.run(inspect_tls_binding(target=_cdn_target()))

    assert result["status"] == "partial"
    assert result["partial"] is True
    assert result["errors"] == [
        "tls_handshake:no_supported_protocol",
        "tls_handshake:no_supported_protocol",
    ]
    failed = [
        item for item in result["observations"] if item["status"] == "failed"
    ]
    assert {item["pinned_address"] for item in failed} == {
        "2001:db8::10", "2001:db8::11",
    }
    assert all(
        attempt["error_errno"] == "ENETUNREACH"
        for item in failed for attempt in item["protocol_attempts"]
    )
    # The target path refused every handshake; the legacy probes still ask once each.
    assert calls.count("2001:db8::10") == 3 + LEGACY_PROBES


def test_a_binding_with_no_routable_address_fails_rather_than_passing(monkeypatch):
    calls = []
    monkeypatch.setattr(asyncio, "open_connection", _ipv6_unreachable_connection(calls))
    monkeypatch.setattr(
        tls_capability, "worker_route_gap", _worker_without_ipv6_route, raising=False,
    )
    target = TargetBinding(
        target_id="target-1",
        target_kind="web",
        canonical_host="app.example.test",
        allowed_origins=("https://app.example.test",),
        allowed_addresses=("2001:db8::10",),
        allowed_root_domains=("example.test",),
    )

    result = asyncio.run(inspect_tls_binding(target=target))

    assert result["ok"] is False
    assert result["status"] == "failed"
    assert result["error"] == "tls_route_unavailable:worker_route_unavailable"
    assert result["observations"][0]["status"] == "not_examined"


def test_hunt_tls_on_an_unroutable_address_is_an_explicit_failure(monkeypatch):
    calls = []
    monkeypatch.setattr(asyncio, "open_connection", _ipv6_unreachable_connection(calls))
    monkeypatch.setattr(
        tls_capability, "worker_route_gap", _worker_without_ipv6_route, raising=False,
    )

    result = asyncio.run(inspect_tls_origin(
        "https://app.example.test",
        target=_cdn_target(),
        pinned_address="2001:db8::10",
    ))

    assert result["ok"] is False
    assert result["status"] == "not_examined"
    assert result["error"] == "tls_route_unavailable:worker_route_unavailable"
    assert result["budget_consumed"]["tcp_ports_attempted"] == 1


_IF_INET6_LOOPBACK_ONLY = "00000000000000000000000000000001 01 80 10 80       lo\n"
_IF_INET6_GLOBAL = _IF_INET6_LOOPBACK_ONLY + (
    "20010db8000000000000000000000002 02 40 00 00     eth0\n"
    "fe800000000000000000000000000002 02 40 20 80     eth0\n"
)
_ROUTE_WITH_DEFAULT = (
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n"
    "eth0\t00000000\t010013AC\t0003\t0\t0\t0\t00000000\n"
)


def _kernel_tables(monkeypatch, tmp_path, *, if_inet6, route=_ROUTE_WITH_DEFAULT):
    inet6 = tmp_path / "if_inet6"
    inet6.write_text(if_inet6)
    routes = tmp_path / "route"
    routes.write_text(route)
    monkeypatch.setattr(tls_capability, "_PROC_IF_INET6", str(inet6))
    monkeypatch.setattr(tls_capability, "_PROC_ROUTE", str(routes))


def test_worker_route_gap_reads_the_kernel_tables_without_opening_a_socket(monkeypatch, tmp_path):
    def no_socket(*_args, **_kwargs):
        raise AssertionError("the route check must not open a socket")

    monkeypatch.setattr(socket, "socket", no_socket)
    _kernel_tables(monkeypatch, tmp_path, if_inet6=_IF_INET6_LOOPBACK_ONLY)
    assert tls_capability.worker_route_gap("2001:db8::10", errno.ENETUNREACH) == {
        "reason": "worker_route_unavailable",
        "address_family": "ipv6",
        "errno": "ENETUNREACH",
    }
    # IPv4 still has its default route, so an unreachable answer is the target path's.
    assert tls_capability.worker_route_gap("192.0.2.10", errno.ENETUNREACH) is None

    # A worker with a global IPv6 address keeps an IPv6 unreachable answer as a failure.
    _kernel_tables(monkeypatch, tmp_path, if_inet6=_IF_INET6_GLOBAL)
    assert tls_capability.worker_route_gap("2001:db8::10", errno.ENETUNREACH) is None

    # Unreadable tables (not Linux) never convert a failure into an examination gap.
    monkeypatch.setattr(tls_capability, "_PROC_IF_INET6", str(tmp_path / "missing"))
    assert tls_capability.worker_route_gap("2001:db8::10", errno.ENETUNREACH) is None
    assert tls_capability.worker_route_gap("2001:db8::10", errno.EAFNOSUPPORT) == {
        "reason": "worker_address_family_unavailable",
        "address_family": "ipv6",
        "errno": "EAFNOSUPPORT",
    }


def _ssl_error(reason: str | None, cls: type[ssl.SSLError] = ssl.SSLError) -> ssl.SSLError:
    exc = cls(1, f"[SSL: {reason}] handshake failed")
    exc.reason = reason
    return exc


@pytest.mark.parametrize("reason", [
    "TLSV1_ALERT_PROTOCOL_VERSION",
    # Legacy stacks answer a TLS 1.3-only hello with a TLS 1.2 ServerHello.
    "UNSUPPORTED_PROTOCOL",
    "WRONG_VERSION_NUMBER",
    "VERSION_TOO_LOW",
    # ... or with a handshake_failure alert.
    "SSLV3_ALERT_HANDSHAKE_FAILURE",
    "TLSV1_ALERT_HANDSHAKE_FAILURE",
    "TLSV1_ALERT_INSUFFICIENT_SECURITY",
    "TLSV1_ALERT_DECODE_ERROR",
    "SSLV3_ALERT_ILLEGAL_PARAMETER",
    "NO_SHARED_CIPHER",
    # Any other alert the peer sent is a TLS-layer refusal too.
    "TLSV1_ALERT_INTERNAL_ERROR",
])
def test_a_tls_layer_refusal_proves_the_version_is_not_supported(reason):
    assert tls_capability._protocol_refused(_ssl_error(reason)) is False


@pytest.mark.parametrize("exc", [
    asyncio.TimeoutError(),
    ConnectionResetError(errno.ECONNRESET, "reset"),
    ConnectionRefusedError(errno.ECONNREFUSED, "refused"),
    socket.gaierror(socket.EAI_NONAME, "no name"),
    _ssl_error("UNEXPECTED_EOF_WHILE_READING", ssl.SSLEOFError),
    _ssl_error("CERTIFICATE_VERIFY_FAILED", ssl.SSLCertVerificationError),
    _ssl_error(None),
    ssl.SSLError("TLS handshake produced no SSL object"),
])
def test_a_network_or_unrelated_failure_leaves_support_unknown(exc):
    assert tls_capability._protocol_refused(exc) is None


class _Tls12Object(_TlsObject):
    def version(self):
        return "TLSv1.2"

    def cipher(self):
        return ("ECDHE-RSA-AES256-GCM-SHA384", "TLSv1.2", 256)


class _Tls12Writer(_Writer):
    def get_extra_info(self, name):
        return _Tls12Object() if name == "ssl_object" else None


def _tls13_failing_with(monkeypatch, exc: BaseException) -> dict:
    """A TLS 1.2-only server: every handshake negotiates TLS 1.2; the pinned TLS 1.3 one fails."""
    async def fake_open_connection(**kwargs):
        context = kwargs.get("ssl")
        if context is not None and context.minimum_version == ssl.TLSVersion.TLSv1_3:
            raise exc
        return object(), _Tls12Writer()

    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)
    result = asyncio.run(inspect_tls_origin(
        "https://app.example.test", target=_target(), timeout_seconds=15,
    ))
    assert result["status"] == "success"
    return result["observation"]


@pytest.mark.parametrize("reason", [
    "TLSV1_ALERT_PROTOCOL_VERSION",
    "UNSUPPORTED_PROTOCOL",
    "WRONG_VERSION_NUMBER",
    "SSLV3_ALERT_HANDSHAKE_FAILURE",
])
def test_a_legacy_server_refusing_tls13_is_reported_as_not_supported(monkeypatch, reason):
    observation = _tls13_failing_with(monkeypatch, _ssl_error(reason))
    assert observation["tls_13_supported"] is False
    row = next(r for r in observation["protocol_attempts"] if r["protocol"] == "TLSv1.3")
    assert row["supported"] is False


def test_a_peer_closing_only_the_tls13_hello_is_a_refusal(monkeypatch):
    observation = _tls13_failing_with(
        monkeypatch, _ssl_error("UNEXPECTED_EOF_WHILE_READING", ssl.SSLEOFError),
    )
    assert observation["tls_13_supported"] is False
    row = next(r for r in observation["protocol_attempts"] if r["protocol"] == "TLSv1.3")
    assert row["refusal"] == "closed_after_peer_accepted_other_version"


def _ssl_syscall_reset() -> ssl.SSLSyscallError:
    exc = ssl.SSLSyscallError(errno.ECONNRESET, "Connection reset by peer")
    exc.reason = None
    return exc


@pytest.mark.parametrize("exc", [
    ConnectionResetError(errno.ECONNRESET, "reset"),
    OSError(errno.ECONNRESET, "reset"),
    _ssl_syscall_reset(),
])
def test_a_peer_resetting_only_the_tls13_hello_is_a_refusal(monkeypatch, exc):
    observation = _tls13_failing_with(monkeypatch, exc)
    assert observation["tls_13_supported"] is False
    row = next(r for r in observation["protocol_attempts"] if r["protocol"] == "TLSv1.3")
    assert row["supported"] is False
    assert row["refusal"] == "reset_after_peer_accepted_other_version"


@pytest.mark.parametrize("exc", [
    ConnectionResetError(errno.ECONNRESET, "reset"),
    _ssl_syscall_reset(),
    _ssl_error("UNEXPECTED_EOF_WHILE_READING", ssl.SSLEOFError),
])
def test_a_drop_when_no_version_succeeded_stays_unknown(monkeypatch, exc):
    async def fake_open_connection(**kwargs):
        if kwargs.get("ssl") is not None:
            raise exc
        return object(), _Tls12Writer()

    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)
    result = asyncio.run(inspect_tls_origin(
        "https://app.example.test", target=_target(), timeout_seconds=15,
    ))
    rows = [
        row for row in result["observation"]["protocol_attempts"]
        if row["protocol"] in {"TLSv1.2", "TLSv1.3"}
    ]
    assert [row["protocol"] for row in rows] == ["TLSv1.2", "TLSv1.3"]
    assert all(row["supported"] is None and "refusal" not in row for row in rows)


@pytest.mark.parametrize("exc", [
    asyncio.TimeoutError(),
    ConnectionRefusedError(errno.ECONNREFUSED, "refused"),
])
def test_a_tls13_network_failure_does_not_claim_tls13_is_unsupported(monkeypatch, exc):
    observation = _tls13_failing_with(monkeypatch, exc)
    assert observation["supported_protocols"] == ["TLSv1.2"]
    assert observation["tls_13_supported"] is None


def _tls13_dropped_once_then(monkeypatch, first: BaseException, second: BaseException | None) -> dict:
    """A server whose first pinned TLS 1.3 handshake is dropped; ``second`` is the repeat's outcome
    (``None``: it completes with TLS 1.3). Every other handshake negotiates TLS 1.2."""
    outcomes: list[BaseException | None] = [first, second]

    async def fake_open_connection(**kwargs):
        context = kwargs.get("ssl")
        if context is not None and context.minimum_version == ssl.TLSVersion.TLSv1_3:
            outcome = outcomes.pop(0)
            if outcome is not None:
                raise outcome
            return object(), _Writer()
        return object(), _Tls12Writer()

    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)
    result = asyncio.run(inspect_tls_origin(
        "https://app.example.test", target=_target(), timeout_seconds=15,
    ))
    assert result["status"] == "success"
    assert outcomes == [], "the dropped TLS 1.3 handshake is repeated exactly once"
    return result["observation"]


@pytest.mark.parametrize("drop", [
    ConnectionResetError(errno.ECONNRESET, "reset"),
    _ssl_syscall_reset(),
    _ssl_error("UNEXPECTED_EOF_WHILE_READING", ssl.SSLEOFError),
])
def test_one_dropped_tls13_handshake_is_not_a_refusal_when_the_repeat_completes(monkeypatch, drop):
    observation = _tls13_dropped_once_then(monkeypatch, drop, None)
    assert observation["tls_13_supported"] is True
    assert "TLSv1.3" in observation["supported_protocols"]
    row = next(r for r in observation["protocol_attempts"] if r["protocol"] == "TLSv1.3")
    assert row["supported"] is True and row["accepted_on_repeat"] is True
    assert "refusal" not in row


def test_a_dropped_tls13_handshake_whose_repeat_times_out_stays_unknown(monkeypatch):
    observation = _tls13_dropped_once_then(
        monkeypatch, ConnectionResetError(errno.ECONNRESET, "reset"), asyncio.TimeoutError(),
    )
    assert observation["tls_13_supported"] is None
    row = next(r for r in observation["protocol_attempts"] if r["protocol"] == "TLSv1.3")
    assert row["supported"] is None and "refusal" not in row
    assert row["repeat_error_type"] == "TimeoutError"


def test_a_dropped_tls13_handshake_refused_on_the_repeat_is_a_refusal(monkeypatch):
    observation = _tls13_dropped_once_then(
        monkeypatch, ConnectionResetError(errno.ECONNRESET, "reset"),
        _ssl_error("TLSV1_ALERT_PROTOCOL_VERSION"),
    )
    assert observation["tls_13_supported"] is False
    row = next(r for r in observation["protocol_attempts"] if r["protocol"] == "TLSv1.3")
    assert row["supported"] is False
    assert row["refusal"] == "reset_after_peer_accepted_other_version"


def test_the_handshake_allowance_matches_what_a_scan_reserves_per_pair():
    from api.scan.capability_execution import TLS_HANDSHAKE_CONNECTIONS_PER_PAIR

    assert tls_capability.TLS_HANDSHAKES_PER_PAIR == TLS_HANDSHAKE_CONNECTIONS_PER_PAIR


def test_dropped_handshakes_are_not_repeated_past_the_pairs_handshake_allowance(monkeypatch):
    """Both pinned handshakes dropped and the default negotiation completing: TLS 1.2, TLS 1.3,
    the default negotiation and the trust check use the pair's four handshakes, so neither drop is
    repeated (a fifth and sixth connection would overrun what the Scan reserved)."""
    monkeypatch.setattr(tls_capability, "capture_handshake", lambda context: {
        "handshake_group": "X25519", "handshake_signature": "rsa_pss_rsae_sha256",
    })
    library_handshakes = 0

    async def fake_open_connection(**kwargs):
        nonlocal library_handshakes
        context = kwargs.get("ssl")
        if context is not None:
            library_handshakes += 1
            if context.maximum_version != ssl.TLSVersion.MAXIMUM_SUPPORTED:
                raise ConnectionResetError(errno.ECONNRESET, "reset")
        return object(), _Tls12Writer()

    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)
    result = asyncio.run(inspect_tls_origin(
        "https://app.example.test", target=_target(), timeout_seconds=15, legacy_probes=False,
    ))
    assert library_handshakes == tls_capability.TLS_HANDSHAKES_PER_PAIR
    assert result["budget_consumed"]["tcp_ports_attempted"] == tls_capability.TLS_HANDSHAKES_PER_PAIR
    rows = [
        row for row in result["observation"]["protocol_attempts"]
        if row["protocol"] in {"TLSv1.2", "TLSv1.3"}
    ]
    assert all("accepted_on_repeat" not in row and "repeat_error_type" not in row for row in rows)
    tls12_row = next(row for row in rows if row["protocol"] == "TLSv1.2")
    assert "TLSv1.2" in result["observation"]["supported_protocols"]
    assert tls12_row["supported"] is not False
    # Only the default negotiation succeeded. Its identifiers must reach the
    # transition inventory even when the extended group probe was skipped.
    observation = result["observation"]
    fallback = next(p for p in observation["protocol_attempts"] if p["protocol"] == "default_negotiation")
    assert fallback["handshake_group"] == "X25519"
    assert fallback["handshake_signature"] == "rsa_pss_rsae_sha256"
    assert observation["post_quantum"]["status"] == "not_measured"
    assert {(e["role"], e["observed"], e["protocol"]) for e in observation["crypto_transition"]["entries"]
            if "observed" in e} == {
        ("exchange", "X25519", "TLSv1.2"),
        ("signature", "rsa_pss_rsae_sha256", "TLSv1.2"),
    }
