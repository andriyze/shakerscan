"""Shared target-bound TLS inspection used by Scan and Hunt."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import errno
import hashlib
import ipaddress
import math
import ssl
import time
from typing import Any, Mapping
import urllib.parse

from .crypto_transition import inventory
from .tls_metadata import capture_handshake

try:
    from cryptography import x509
    from cryptography.exceptions import UnsupportedAlgorithm
except ModuleNotFoundError:  # minimal host-side test environments
    x509 = None
    UnsupportedAlgorithm = ValueError

try:
    from runtime.models import TargetBinding
    from runtime.target_bound_socket import FrozenTargetSocketFactory
except ModuleNotFoundError:  # package imports in host-side tests
    from ..runtime.models import TargetBinding
    from ..runtime.target_bound_socket import FrozenTargetSocketFactory

try:
    from capabilities.tls_legacy_probe import PROBE_COUNT as LEGACY_PROBE_COUNT, probe_legacy_tls
    from capabilities.tls_pqc_probe import (
        PQC_PROBE_COUNT, PQC_STANDARD_LABEL, probe_tls13_key_exchange,
    )
except ModuleNotFoundError:  # package imports in host-side tests
    from .tls_legacy_probe import PROBE_COUNT as LEGACY_PROBE_COUNT, probe_legacy_tls
    from .tls_pqc_probe import (
        PQC_PROBE_COUNT, PQC_STANDARD_LABEL, probe_tls13_key_exchange,
    )

# Library handshakes one origin/address pair may open: TLS 1.2, TLS 1.3, the trust check, and one of
# the default negotiation, the weak-key chain check or a repeat of a dropped pinned handshake. The
# Scan reserves exactly this many (scan/capability_execution.TLS_HANDSHAKE_CONNECTIONS_PER_PAIR).
TLS_HANDSHAKES_PER_PAIR = 4

_PROTOCOL_PREFERENCE: Mapping[str, int] = {
    "SSLv3": 1, "TLSv1": 2, "TLSv1.0": 2, "TLSv1.1": 3, "TLSv1.2": 4, "TLSv1.3": 5,
}


def _cipher_lacks_pfs(cipher_name: str | None, protocol: str | None) -> bool:
    """True when a negotiated pre-TLS-1.3 suite uses static RSA / non-ephemeral key exchange."""
    if not cipher_name or str(protocol or "") == "TLSv1.3":
        return False
    upper = str(cipher_name).upper()
    if upper.startswith(("TLS_", "ECDHE-", "DHE-", "EDH-", "AECDH-", "ADH-")):
        return False
    return True


def _origin(value: str) -> str | None:
    try:
        parsed = urllib.parse.urlsplit(str(value or "").strip())
        _ = parsed.port
    except ValueError:
        return None
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
    ):
        return None
    return urllib.parse.urlunsplit((
        parsed.scheme.lower(), parsed.netloc.lower(), "", "", "",
    ))


def _origin_key(value: str):
    parsed = urllib.parse.urlsplit(value)
    return parsed.scheme.lower(), parsed.hostname.lower().rstrip("."), parsed.port or (443 if parsed.scheme == "https" else 80)


# A TCP connect failing with one of these is either this host's kernel refusing an
# address it has no route to (nothing is sent) or a remote router's ICMP answer. Only
# the first is a limit of the worker rather than an observation of the target.
_ROUTE_FAILURE_ERRNOS = frozenset({
    errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT,
})


# OpenSSL reasons with which a peer that speaks TLS refuses the one protocol version a
# version-pinned ClientHello offers. Legacy stacks (OpenSSL 1.0.x, old Java, Schannel) answer a
# TLS 1.3-only hello with a TLS 1.2 ServerHello (UNSUPPORTED_PROTOCOL / WRONG_VERSION_NUMBER) or a
# handshake_failure alert rather than a protocol_version alert; each is a definite "no".
_PROTOCOL_REFUSAL_REASONS = frozenset({
    "TLSV1_ALERT_PROTOCOL_VERSION",
    "UNSUPPORTED_PROTOCOL",
    "WRONG_VERSION_NUMBER",
    "SSLV3_ALERT_HANDSHAKE_FAILURE",
    "TLSV1_ALERT_HANDSHAKE_FAILURE",
    "TLSV13_ALERT_HANDSHAKE_FAILURE",
    "TLSV1_ALERT_INSUFFICIENT_SECURITY",
    "TLSV1_ALERT_INAPPROPRIATE_FALLBACK",
    "VERSION_TOO_LOW",
    "VERSION_TOO_HIGH",
    "UNKNOWN_PROTOCOL",
    "UNSUPPORTED_SSL_VERSION",
    "TLSV1_ALERT_DECODE_ERROR",
    "SSLV3_ALERT_ILLEGAL_PARAMETER",
    "TLSV1_ALERT_ILLEGAL_PARAMETER",
    "NO_SHARED_CIPHER",
    "NO_SUITABLE_KEY_SHARE",
})


def _protocol_refused(exc: BaseException) -> bool | None:
    """Whether a failed version-pinned handshake proves the peer refuses that version.

    ``False`` (refused) when the peer answered at the TLS layer with a version, handshake or
    parameter refusal; ``None`` when the outcome says nothing about the version: timeouts,
    TCP-level failures (reset, refused, unreachable), a peer that closed without a TLS answer,
    and certificate verification.
    """
    if not isinstance(exc, ssl.SSLError) or isinstance(
        exc, (ssl.SSLCertVerificationError, ssl.SSLEOFError, ssl.SSLZeroReturnError, ssl.SSLSyscallError),
    ):
        return None
    reason = str(getattr(exc, "reason", None) or "").upper()
    if not reason:
        return None
    if reason in _PROTOCOL_REFUSAL_REASONS:
        return False
    # Any other TLS alert the peer sent in answer to the pinned hello is still a TLS-layer
    # refusal of what was offered; local and transport conditions carry no alert.
    if "ALERT" in reason and "CERTIFICATE" not in reason and "UNEXPECTED_EOF" not in reason:
        return False
    return None


def _socket_errno(exc: BaseException) -> int | None:
    if isinstance(exc, ssl.SSLError) or not isinstance(exc, OSError):
        return None
    return exc.errno if isinstance(exc.errno, int) else None


_PROC_IF_INET6 = "/proc/net/if_inet6"
_PROC_ROUTE = "/proc/net/route"


def _worker_has_family_egress(version: int) -> bool | None:
    """Whether this worker has a usable address/route in the IP family, from the kernel's own
    tables. None when they cannot be read (not Linux), so the caller keeps the failure."""
    try:
        if version == 6:
            with open(_PROC_IF_INET6, encoding="ascii") as handle:
                rows = [line.split() for line in handle if line.strip()]
            # address, ifindex, prefix length, scope, flags, interface; scope 00 is global.
            return any(len(row) >= 6 and row[5] != "lo" and int(row[3], 16) == 0 for row in rows)
        with open(_PROC_ROUTE, encoding="ascii") as handle:
            rows = [line.split() for line in handle][1:]
        return any(len(row) >= 2 and row[0] != "lo" for row in rows)
    except (OSError, ValueError):
        return None


def worker_route_gap(address: str, observed_errno: int | None = None) -> dict[str, Any] | None:
    """Return why this worker cannot originate traffic to ``address``, else None.

    Called after a connect failed with a route errno. A Docker bridge without IPv6 egress
    answers every frozen AAAA address with ENETUNREACH locally; a remote router can return the
    same errno for a target path that does exist. Only the first is a limit of the worker, and
    the kernel's interface and route tables tell them apart without opening a socket.
    """
    try:
        parsed = ipaddress.ip_address(str(address).strip())
    except ValueError:
        return None
    family_label = f"ipv{parsed.version}"
    errno_name = (
        errno.errorcode.get(observed_errno, str(observed_errno))
        if observed_errno is not None else None
    )
    if observed_errno == errno.EAFNOSUPPORT:
        return {
            "reason": "worker_address_family_unavailable",
            "address_family": family_label,
            "errno": errno_name,
        }
    if _worker_has_family_egress(parsed.version) is not False:
        return None
    return {
        "reason": "worker_route_unavailable",
        "address_family": family_label,
        "errno": errno_name,
    }


async def inspect_tls_origin(
    origin: str,
    *,
    target: TargetBinding,
    timeout_seconds: int = 10,
    pinned_address: str | None = None,
    legacy_probes: bool = True,
) -> dict[str, Any]:
    """Inspect modern protocols, leaf certificate, and trust on one frozen address.

    ``legacy_probes=False`` (a TCP budget too small for them) skips the raw legacy-protocol and
    weak-suite probes; the observation records ``legacy_probes_skipped``.
    """
    normalized_origin = _origin(origin)
    parsed = urllib.parse.urlsplit(normalized_origin or "")
    if normalized_origin is None or parsed.scheme != "https" or not parsed.hostname:
        return {
            "ok": False,
            "status": "not_applicable",
            "error": "tls inspection requires an HTTPS target origin",
            "budget_consumed": {
                "tcp_ports_attempted": 0,
                "tool_wall_seconds": 0,
            },
        }
    if (
        target.target_kind not in {"web", "api", "network", "device"}
        or parsed.hostname.lower().rstrip(".") != target.canonical_host
        or _origin_key(normalized_origin) not in {_origin_key(o) for o in target.allowed_origins}
    ):
        return {
            "ok": False,
            "status": "blocked",
            "error": "scope:TLS origin is outside the frozen target binding",
            "budget_consumed": {
                "tcp_ports_attempted": 0,
                "tool_wall_seconds": 0,
            },
        }
    if not target.allowed_addresses:
        return {
            "ok": False,
            "status": "blocked",
            "error": "scope:TLS target has no frozen address",
            "budget_consumed": {
                "tcp_ports_attempted": 0,
                "tool_wall_seconds": 0,
            },
        }

    port = parsed.port or 443
    try:
        socket_factory = FrozenTargetSocketFactory(
            hostname=parsed.hostname,
            port=port,
            frozen_addresses=target.allowed_addresses,
        )
    except ValueError as exc:
        return {
            "ok": False,
            "status": "blocked",
            "error": f"scope:TLS target address policy is invalid: {exc}",
            "budget_consumed": {
                "tcp_ports_attempted": 0,
                "tool_wall_seconds": 0,
            },
        }
    selected_address = str(
        pinned_address or socket_factory.primary_address
    ).strip()
    if selected_address not in target.allowed_addresses:
        return {
            "ok": False,
            "status": "blocked",
            "error": "scope:TLS address is outside the frozen target binding",
            "budget_consumed": {
                "tcp_ports_attempted": 0,
                "tool_wall_seconds": 0,
            },
        }
    timeout = max(4, min(15, int(timeout_seconds)))
    attempt_timeout = max(1, timeout // 4)
    started = time.perf_counter()
    attempts = 0
    handshakes = 0

    async def handshake(context: ssl.SSLContext) -> tuple[dict[str, Any], bytes]:
        nonlocal attempts, handshakes
        attempts += 1
        handshakes += 1
        identifiers = capture_handshake(context)
        writer: asyncio.StreamWriter | None = None
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    host=selected_address,
                    port=port,
                    ssl=context,
                    server_hostname=parsed.hostname,
                ),
                timeout=attempt_timeout,
            )
            tls_object = writer.get_extra_info("ssl_object")
            if tls_object is None:
                raise ssl.SSLError("TLS handshake produced no SSL object")
            certificate = tls_object.getpeercert(binary_form=True) or b""
            chain, chain_captured = _certificate_chain(tls_object, certificate)
            # SSLObject access after StreamWriter.wait_closed() is backend- and
            # timing-dependent. Snapshot every proof-bearing value while the
            # connection is live; a closed object has returned None in production
            # and was then misclassified as a verified legacy protocol.
            return {
                **identifiers,
                "verified_path": (
                    _certificate_chain(tls_object, certificate, verified=True)
                    if context.verify_mode == ssl.CERT_REQUIRED else ((), False)
                ),
                "protocol": tls_object.version(),
                "cipher": tls_object.cipher(),
                "alpn_protocol": tls_object.selected_alpn_protocol(),
                "certificate_chain": chain,
                "certificate_chain_captured": chain_captured,
            }, certificate
        finally:
            if writer is not None:
                writer.close()
                try:
                    await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
                except (OSError, ssl.SSLError, asyncio.TimeoutError):
                    pass

    protocol_results: list[dict[str, Any]] = []
    successful: list[tuple[dict[str, Any], bytes, dict[str, Any] | None]] = []
    route_gap: dict[str, Any] | None = None

    # Pinned-version rows that ended with the peer dropping the connection mid-handshake, by
    # how: a clean close without a TLS answer, or a TCP reset (also inside an SSL syscall error).
    dropped_rows: dict[int, str] = {}
    pinned_versions: dict[str, ssl.TLSVersion] = {}
    repeated_rows: set[int] = set()

    def drop_kind(exc: BaseException) -> str | None:
        if isinstance(exc, ssl.SSLEOFError):
            return "closed_after_peer_accepted_other_version"
        if isinstance(exc, ConnectionResetError) or (
            isinstance(exc, OSError) and getattr(exc, "errno", None) == errno.ECONNRESET
        ):
            return "reset_after_peer_accepted_other_version"
        return None

    def pinned_context(version: ssl.TLSVersion) -> ssl.SSLContext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.minimum_version = version
        context.maximum_version = version
        context.set_alpn_protocols(["h2", "http/1.1"])
        return context

    def accepted_row(label: str, snapshot: Mapping[str, Any]) -> dict[str, Any]:
        cipher = snapshot.get("cipher")
        return {
            "protocol": label,
            **{k: snapshot[k] for k in ("handshake_signature", "handshake_group") if k in snapshot},
            "supported": True,
            "negotiated_protocol": snapshot.get("protocol"),
            "cipher": cipher[0] if cipher else None,
            "cipher_bits": cipher[2] if cipher else None,
            "alpn_protocol": snapshot.get("alpn_protocol"),
        }

    async def repeat_dropped_rows(*, held_back: int) -> None:
        """Repeat each dropped pinned handshake once before the drop is read as a refusal.

        One closed or reset connection is also what a transient network fault looks like, and
        ``supported: False`` becomes a reported weakness. The drop counts as a refusal only when
        the repeat is dropped or refused as well; a repeat that completes shows the version is
        supported, and any other outcome leaves the row unknown. A repeat is made only while the
        pair's handshake allowance still covers it and the ``held_back`` handshakes that follow;
        a drop left unrepeated is read as before.
        """
        nonlocal legacy_only
        if not successful or route_gap is not None:
            return
        for index in sorted(dropped_rows):
            row = protocol_results[index]
            if index in repeated_rows or row.get("supported") is not None:
                continue
            if handshakes + held_back >= TLS_HANDSHAKES_PER_PAIR:
                return
            repeated_rows.add(index)
            label = str(row.get("protocol"))
            try:
                snapshot, certificate = await handshake(pinned_context(pinned_versions[label]))
            except (OSError, ssl.SSLError, asyncio.TimeoutError) as exc:
                if drop_kind(exc) is None and _protocol_refused(exc) is not False:
                    del dropped_rows[index]
                    row["repeat_error_type"] = type(exc).__name__
            else:
                del dropped_rows[index]
                repeated_row = {**accepted_row(label, snapshot), "accepted_on_repeat": True}
                protocol_results[index] = repeated_row
                successful.append((snapshot, certificate, repeated_row))
                legacy_only = False

    def record_failure(label: str, exc: BaseException) -> None:
        nonlocal route_gap
        code = _socket_errno(exc)
        if label != "default_negotiation":
            kind = drop_kind(exc)
            if kind is not None:
                dropped_rows[len(protocol_results)] = kind
        protocol_results.append({
            "protocol": label,
            "supported": _protocol_refused(exc),
            "error_type": type(exc).__name__,
            **(
                {"error_errno": errno.errorcode.get(code, str(code))}
                if code is not None else {}
            ),
        })
        if code in _ROUTE_FAILURE_ERRNOS and route_gap is None:
            route_gap = worker_route_gap(selected_address, code)

    for label, version in (
        ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
        ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
    ):
        if route_gap is not None:
            break
        pinned_versions[label] = version
        try:
            snapshot, certificate = await handshake(pinned_context(version))
        except (OSError, ssl.SSLError, asyncio.TimeoutError) as exc:
            record_failure(label, exc)
        else:
            row = accepted_row(label, snapshot)
            protocol_results.append(row)
            successful.append((snapshot, certificate, row))
    # Before the legacy probes, so a TLS 1.3 handshake accepted on the repeat is still probed for
    # its key exchange. The trust handshake that follows is held back.
    await repeat_dropped_rows(held_back=1)

    # If the two supported modern profiles both fail, one default negotiation
    # distinguishes a reachable legacy-only endpoint from a non-TLS service.
    if not successful and route_gap is None:
        fallback = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        fallback.check_hostname = False
        fallback.verify_mode = ssl.CERT_NONE
        fallback.set_alpn_protocols(["h2", "http/1.1"])
        try:
            snapshot, certificate = await handshake(fallback)
        except (OSError, ssl.SSLError, asyncio.TimeoutError) as exc:
            record_failure("default_negotiation", exc)
        else:
            cipher = snapshot.get("cipher")
            fallback_row = {
                "protocol": "default_negotiation",
                "supported": True,
                "negotiated_protocol": snapshot.get("protocol"),
                "cipher": cipher[0] if cipher else None,
                "cipher_bits": cipher[2] if cipher else None,
                "alpn_protocol": snapshot.get("alpn_protocol"),
            }
            protocol_results.append(fallback_row)
            successful.append((snapshot, certificate, fallback_row))

    # Legacy protocols and weak suites the worker's own TLS library cannot offer, probed with raw
    # ClientHello messages (capabilities/tls_legacy_probe.py). A server that accepts only such
    # suites is still examined from the certificate its first flight carries.
    legacy: dict[str, Any] = {}
    post_quantum: dict[str, Any] = {}
    legacy_only = False
    if route_gap is None and legacy_probes:
        attempts += LEGACY_PROBE_COUNT
        async def plain_connection(address: str, probe_port: int) -> tuple[Any, Any]:
            # Plain TCP to the same frozen address the handshakes use; no TLS library.
            return await asyncio.open_connection(host=address, port=probe_port)

        tls13_ok = any(
            item.get("protocol") == "TLSv1.3" and item.get("supported") is True
            for item in protocol_results
        )
        legacy, post_quantum = await asyncio.gather(
            probe_legacy_tls(
                selected_address, port, parsed.hostname, timeout=float(attempt_timeout),
                connect=plain_connection,
            ),
            probe_tls13_key_exchange(
                selected_address, port, parsed.hostname, timeout=float(attempt_timeout),
                connect=plain_connection, tls13_supported=tls13_ok,
            ),
        )
        attempts += int(post_quantum.get("probe_connections") or 0)
        best = legacy.get("best")
        if not successful and isinstance(best, Mapping) and legacy.get("certificates"):
            chain = tuple(legacy["certificates"])
            successful.append(({
                "protocol": best.get("protocol"),
                "cipher": (best.get("cipher"), best.get("protocol"), best.get("cipher_bits")),
                "alpn_protocol": None,
                "certificate_chain": chain,
                "certificate_chain_captured": True,
            }, chain[0], None))
            legacy_only = True

    # A peer that completed any TLS handshake (modern, default, or legacy) and closed or reset a
    # pinned handshake is a TLS-intolerant implementation dropping a version it does not speak, not
    # a network gap: the same address answered moments earlier. With no version accepted it stays
    # unknown. The drop is repeated once first (again here for a legacy-only peer, whose first
    # completed handshake is the raw probe above); an unrepeated drop stays unknown rather than
    # promoting a verified refusal from one transient disconnect, unless another pinned version's
    # repeat was dropped or refused again: that shows the peer's drops are not transient, and the
    # pair's handshake allowance (not the peer) is why this one was not repeated.
    tls13_before_repeat = any(
        item.get("protocol") == "TLSv1.3" and item.get("supported") is True
        for item in protocol_results
    )
    await repeat_dropped_rows(held_back=0 if legacy_only else 1)
    if (
        route_gap is None
        and legacy_probes
        and not tls13_before_repeat
        and any(item.get("protocol") == "TLSv1.3" and item.get("supported") is True for item in protocol_results)
    ):
        post_quantum = await probe_tls13_key_exchange(
            selected_address, port, parsed.hostname, timeout=float(attempt_timeout),
            connect=plain_connection, tls13_supported=True,
        )
        attempts += int(post_quantum.get("probe_connections") or 0)
    if successful:
        accepted_protocols = {
            str(snap.get("protocol") or "") for snap, _, _ in successful if snap.get("protocol")
        }
        drops_confirmed = any(index in repeated_rows for index in dropped_rows)
        for index, refusal in dropped_rows.items():
            row = protocol_results[index]
            if (
                (index in repeated_rows or drops_confirmed)
                and row.get("supported") is None
                and str(row.get("protocol") or "") not in accepted_protocols
            ):
                row["supported"] = False
                row["refusal"] = refusal

    trusted_snapshot, trusted_leaf = {}, None
    trust = "not_evaluated"
    trust_error_type: str | None = None
    trust_error: dict[str, Any] = {}
    if successful and not legacy_only and handshakes < TLS_HANDSHAKES_PER_PAIR:
        # Chain trust only. The name check is the separate hostname-match evidence: with it on,
        # a publicly trusted certificate issued for another name was also reported as an
        # untrusted chain, one defect counted twice under two titles.
        verified_context = ssl.create_default_context()
        verified_context.check_hostname = False
        verified_context.verify_mode = ssl.CERT_REQUIRED
        verified_context.set_alpn_protocols(["h2", "http/1.1"])
        try:
            trusted_snapshot, trusted_leaf = await handshake(verified_context)
        except ssl.SSLCertVerificationError as exc:
            trust = "untrusted"
            trust_error_type = type(exc).__name__
            trust_error = _trust_error(exc)
        except (OSError, ssl.SSLError, asyncio.TimeoutError) as exc:
            trust_error_type = type(exc).__name__
        else:
            trust = "trusted"
        if trust_error.get("certificate_trust_error_code") == _EE_KEY_TOO_WEAK:
            # The verifier refuses a weak server key before it builds the chain, so whether the
            # chain reaches a trusted root is not known from that refusal. One more handshake at
            # security level 0 (every strength check off) judges whether the chain reaches a
            # trusted root. It stays within the pair's four handshakes: it is skipped when the
            # default negotiation or a repeated handshake already used the fourth.
            trust_error.update(
                {"certificate_chain_trust": "not_evaluated"} if handshakes >= TLS_HANDSHAKES_PER_PAIR
                else await _chain_trust(handshake)
            )

    elapsed = min(
        timeout,
        max(1, math.ceil(time.perf_counter() - started)),
    )
    if route_gap is not None and not successful:
        # The kernel refused the connect locally: nothing reached the target, so this
        # is a limit of the worker, not TLS evidence about the address. Say so instead
        # of reporting a handshake failure the target never had a chance to cause.
        return {
            "ok": False,
            "status": "not_examined",
            "error": f"tls_route_unavailable:{route_gap['reason']}",
            "observation": {
                "kind": "tls_protocol",
                "origin": normalized_origin,
                "server_hostname": parsed.hostname,
                "pinned_address": selected_address,
                "attempted_addresses": [selected_address],
                "connected_addresses": [],
                "address_policy": socket_factory.policy_receipt,
                "port": port,
                "status": "not_examined",
                "examination_gap": dict(route_gap),
                "protocol_attempts": protocol_results,
                "certificate_trust": "not_evaluated",
            },
            "budget_consumed": {
                "tcp_ports_attempted": attempts,
                "tool_wall_seconds": elapsed,
            },
        }
    if not successful:
        return {
            "ok": False,
            "status": "failed",
            "error": "tls_handshake:no_supported_protocol",
            "observation": {
                "kind": "tls_protocol",
                "origin": normalized_origin,
                "server_hostname": parsed.hostname,
                "pinned_address": selected_address,
                "attempted_addresses": [selected_address],
                "connected_addresses": [],
                "address_policy": socket_factory.policy_receipt,
                "port": port,
                "status": "failed",
                "protocol_attempts": protocol_results,
                "certificate_trust": "not_evaluated",
                # A server that speaks only legacy protocols is examined by those probes.
                **({} if legacy_probes else {"legacy_probes_skipped": "insufficient_tcp_budget"}),
            },
            "budget_consumed": {
                "tcp_ports_attempted": attempts,
                "tool_wall_seconds": elapsed,
            },
        }

    # Prefer the highest negotiated protocol (TLSv1.3 over TLSv1.2) so a modern server
    # supporting both reports TLSv1.3 as its headline protocol instead of TLSv1.2.
    snapshot, certificate, _primary_row = max(
        successful,
        key=lambda item: _PROTOCOL_PREFERENCE.get(str(item[0].get("protocol") or ""), 0),
    )
    cipher = snapshot.get("cipher")
    certificate_details = _certificate_details(
        certificate,
        hostname=str(parsed.hostname),
        chain_certificates=tuple(snapshot.get("certificate_chain") or ()),
        chain_captured=snapshot.get("certificate_chain_captured") is True,
    )
    path, captured = trusted_snapshot.get("verified_path", ((), False))
    if trusted_leaf == certificate and captured and path and path[0] == certificate:
        certificate_details["certificate_verified_chain_details"] = _chain_details(path)
    # A server may select another leaf by protocol version or signature scheme.
    for _other, other_der, row in successful:
        if row is None or not other_der or other_der == certificate:
            continue
        details = _chain_details((other_der,))
        if details:
            row["certificate_key"] = {k: v for k, v in details[0].items() if k.startswith("public_key_")}
            row["certificate_sha256"] = details[0].get("sha256")
    supported_protocols: list[str] = []
    for proto_name in (
        *(str(name) for name in legacy.get("legacy_protocols_supported") or ()),
        *(
            str(item["protocol"]) for item in protocol_results
            if item.get("supported") is True
            and item.get("protocol") != "default_negotiation"
        ),
        *(
            [str(snapshot["protocol"])]
            if snapshot.get("protocol")
            else []
        ),
    ):
        if proto_name and proto_name not in supported_protocols:
            supported_protocols.append(proto_name)
    supported_protocols.sort(key=lambda name: _PROTOCOL_PREFERENCE.get(name, 99))
    no_pfs_ciphers = list(legacy.get("no_pfs_ciphers_supported") or ())
    if cipher and _cipher_lacks_pfs(cipher[0], snapshot.get("protocol")) and cipher[0] not in no_pfs_ciphers:
        no_pfs_ciphers.append(str(cipher[0]))
    cbc_ciphers = list(legacy.get("cbc_ciphers_supported") or ())
    dh_param_bits = legacy.get("dh_param_bits")
    pqc_summary = (
        {k: v for k, v in post_quantum.items() if k != "probe_connections"}
        if legacy_probes and post_quantum
        else {
            "status": "not_measured",
            "pqc_supported": None,
            "preferred_group": None,
            "preferred_group_code": None,
            "preferred_group_category": None,
            "pqc_groups_supported": [],
            "draft_pqc_groups_supported": [],
            "standard": PQC_STANDARD_LABEL,
            "probes": [],
        }
    )
    observation = {
        "kind": "tls_protocol",
        "origin": normalized_origin,
        "server_hostname": parsed.hostname,
        "pinned_address": selected_address,
        "attempted_addresses": [selected_address],
        "connected_addresses": [selected_address],
        "address_policy": socket_factory.policy_receipt,
        "port": port,
        "status": "success",
        "protocol": snapshot.get("protocol"),
        # Every version the server accepted, oldest first: the raw probes' legacy versions and the
        # stdlib handshakes' modern ones. Listing only the latter showed a server that accepts
        # TLS 1.0 as offering TLS 1.2 alone, next to a finding that says it accepts TLS 1.0.
        "supported_protocols": supported_protocols,
        "tls_13_supported": (
            True if "TLSv1.3" in supported_protocols else next(
                (row["supported"] for row in protocol_results if row["protocol"] == "TLSv1.3"),
                None,
            )
        ),
        "protocol_attempts": protocol_results,
        "cipher": cipher[0] if cipher else None,
        "cipher_protocol": cipher[1] if cipher else None,
        "cipher_bits": cipher[2] if cipher else None,
        "weak_cipher": bool(
            cipher and (
                int(cipher[2] or 0) < 128
                or any(marker in str(cipher[0]).upper() for marker in (
                    "NULL", "RC4", "3DES", "DES-CBC", "EXPORT", "EXP-", "ADH-", "AECDH-",
                ))
            )
        ) or bool(legacy.get("weak_ciphers_supported")),
        "legacy_protocol_negotiated": (
            str(snapshot.get("protocol") or "")
            not in {"TLSv1.2", "TLSv1.3"}
        ) or bool(legacy.get("legacy_protocols_supported")),
        "legacy_protocol_probes": list(legacy.get("legacy_protocol_probes") or ()),
        "weak_cipher_probes": list(legacy.get("weak_cipher_probes") or ()),
        "cipher_posture_probes": list(legacy.get("cipher_posture_probes") or ()),
        "legacy_protocols_supported": list(legacy.get("legacy_protocols_supported") or ()),
        "weak_ciphers_supported": list(legacy.get("weak_ciphers_supported") or ()),
        "no_forward_secrecy_supported": bool(no_pfs_ciphers),
        "no_pfs_ciphers_supported": no_pfs_ciphers,
        "cbc_cipher_supported": bool(cbc_ciphers),
        "cbc_ciphers_supported": cbc_ciphers,
        "dh_param_bits": dh_param_bits,
        "weak_dh_params": bool(legacy.get("weak_dh_params")),
        **{k: snapshot[k] for k in ("handshake_signature", "handshake_group") if k in snapshot},
        "key_exchange_group": pqc_summary.get("preferred_group"),
        "post_quantum": pqc_summary,
        **({"examined_by": "raw_client_hello"} if legacy_only else {}),
        **({} if legacy_probes else {"legacy_probes_skipped": "insufficient_tcp_budget"}),
        "alpn_protocol": snapshot.get("alpn_protocol"),
        "certificate_sha256": (
            hashlib.sha256(certificate).hexdigest() if certificate else None
        ),
        "certificate_bytes": len(certificate),
        "certificate_trust": trust,
        "certificate_trust_error_type": (
            "legacy_handshake_only" if legacy_only else trust_error_type
        ),
        **trust_error,
        **certificate_details,
    }
    observation["crypto_observed_on"] = datetime.now(timezone.utc).date().isoformat()
    observation["crypto_transition"] = inventory(observation)
    return {
        "ok": True,
        "status": "success",
        "observation": observation,
        "budget_consumed": {
            "tcp_ports_attempted": attempts,
            "tool_wall_seconds": elapsed,
        },
    }


def _peer_chain_loader(tls_object: Any, *, verified: bool = False) -> Any:
    """The connection's ``get_unverified_chain``, or None when this runtime cannot read the chain.

    It is public on ``SSLObject`` from Python 3.13. Python 3.10-3.12 (the worker image runs 3.12)
    have the same method only on the wrapped ``_sslobj``; without that fallback every chain was
    recorded as the leaf alone, so a server sending its full chain read as ``leaf_only``.
    """
    for owner in (tls_object, getattr(tls_object, "_sslobj", None)):
        loader = getattr(owner, "get_verified_chain" if verified else "get_unverified_chain", None)
        if callable(loader):
            return loader
    return None


def _certificate_chain(tls_object: Any, leaf: bytes, *, verified: bool = False) -> tuple[tuple[bytes, ...], bool]:
    """The certificates the peer sent (leaf first) and whether they were read from the connection.

    False means only the leaf is known: the observation then does not claim how many certificates
    the server sent.
    """
    certificates: list[bytes] = []
    loader = _peer_chain_loader(tls_object, verified=verified)
    chain: Any = None
    if loader is not None:
        try:
            chain = loader()
        except (OSError, ssl.SSLError, ValueError):
            chain = None
        for item in chain or ():
            try:
                raw = item.public_bytes() if hasattr(item, "public_bytes") else item
            except (TypeError, ValueError):
                continue
            if isinstance(raw, str):
                try:
                    raw = ssl.PEM_cert_to_DER_cert(raw)
                except ValueError:
                    continue
            elif isinstance(raw, bytes) and raw.startswith(b"-----BEGIN"):
                try:
                    raw = ssl.PEM_cert_to_DER_cert(raw.decode("ascii"))
                except (UnicodeDecodeError, ValueError):
                    continue
            if isinstance(raw, bytes) and raw and raw not in certificates:
                certificates.append(raw)
    captured = bool(certificates)
    if leaf and leaf not in certificates and not verified:
        certificates.insert(0, leaf)
    return tuple(certificates), captured


# OpenSSL X509_V_ERR codes, named for what an operator does about them.
_TRUST_FAILURE_KINDS: Mapping[int, str] = {
    2: "issuer_not_found",          # unable to get issuer certificate
    9: "not_yet_valid",
    10: "expired",
    18: "self_signed",              # depth-0 self-signed certificate
    19: "untrusted_root",           # self-signed certificate in chain (a private CA)
    20: "issuer_not_found",         # unable to get local issuer certificate
    21: "issuer_not_found",         # unable to verify the first certificate
    23: "revoked",
    24: "issuer_public_key_missing",
    79: "invalid_ca",
    26: "invalid_purpose",
    27: "untrusted_root",           # certificate not trusted
    28: "rejected",
    # The verifier's security level refuses an algorithm. 66 is the server's own key, checked
    # before the chain is built; 67 is an issuer's key; 68 is the first certificate (leaf first)
    # whose signature digest is too weak, below the trust anchor.
    66: "weak_key",                 # EE certificate key too weak
    67: "weak_key",                 # CA certificate key too weak
    68: "weak_signature",           # CA signature digest algorithm too weak
}


# OpenSSL X509_V_ERR_EE_KEY_TOO_SMALL: the server's own key is below the security level.
_EE_KEY_TOO_WEAK = 66


async def _chain_trust(handshake: Any) -> dict[str, Any]:
    """Whether the chain is trusted with every strength check turned off (``@SECLEVEL=0``: the
    key size and signature digest of every certificate in it, not only the server's): ``trusted``,
    ``untrusted`` with the verifier's own reason, or ``not_evaluated``. A weak issuing
    certificate is judged from the chain the server sent (``certificate_chain_details``), not
    from this answer."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_REQUIRED
    context.set_alpn_protocols(["h2", "http/1.1"])
    try:
        context.set_ciphers("DEFAULT:@SECLEVEL=0")
        await handshake(context)
    except ssl.SSLCertVerificationError as exc:
        reason = _trust_error(exc)
        return {
            "certificate_chain_trust": "untrusted",
            **{key.replace("certificate_trust_", "certificate_chain_trust_"): value
               for key, value in reason.items()},
        }
    except (OSError, ssl.SSLError, asyncio.TimeoutError):
        return {"certificate_chain_trust": "not_evaluated"}
    return {"certificate_chain_trust": "trusted"}


def _trust_error(exc: ssl.SSLCertVerificationError) -> dict[str, Any]:
    """The verifier's own reason for refusing the chain: OpenSSL's code and message."""
    code = getattr(exc, "verify_code", None)
    message = getattr(exc, "verify_message", None)
    out: dict[str, Any] = {}
    if isinstance(code, int):
        out["certificate_trust_error_code"] = code
        out["certificate_trust_failure"] = _TRUST_FAILURE_KINDS.get(code, "other")
    if isinstance(message, str) and message.strip():
        out["certificate_trust_error"] = message.strip()[:200]
    return out


_MAX_CHAIN_DETAILS = 6


def _name_attribute(name: Any, oid: Any) -> str | None:
    try:
        values = name.get_attributes_for_oid(oid)
    except (AttributeError, ValueError):
        return None
    for value in values or ():
        text = str(getattr(value, "value", "") or "").strip()
        if text:
            return text[:200]
    return None


def _chain_details(certificates: tuple[bytes, ...]) -> list[dict[str, Any]]:
    """Subject, issuer, validity and CA flag of each certificate the server presented.

    Public certificate metadata only (no key material); bounded to the first few certificates.
    """
    if x509 is None:
        return []
    details: list[dict[str, Any]] = []
    now = datetime.now(timezone.utc)
    for raw in certificates[:_MAX_CHAIN_DETAILS]:
        try:
            parsed = x509.load_der_x509_certificate(raw)
        except (TypeError, ValueError):
            details.append({"sha256": hashlib.sha256(raw).hexdigest(), "parse_status": "failed"})
            continue
        not_after = getattr(parsed, "not_valid_after_utc", None) or parsed.not_valid_after.replace(
            tzinfo=timezone.utc,
        )
        not_before = getattr(parsed, "not_valid_before_utc", None) or parsed.not_valid_before.replace(
            tzinfo=timezone.utc,
        )
        try:
            is_ca = bool(parsed.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
        except x509.ExtensionNotFound:
            is_ca = False
        try:
            # Key size and signature digest name which certificate a verifier refused as too
            # weak (codes 67/68 do not say which one).
            strength = _key_and_signature(parsed.public_key(), parsed)
        except (TypeError, ValueError, UnsupportedAlgorithm):
            strength = {"public_key_oid": getattr(getattr(parsed, "public_key_algorithm_oid", None), "dotted_string", None)}
        details.append({
            "subject": parsed.subject.rfc4514_string()[:400],
            "subject_cn": _name_attribute(parsed.subject, x509.NameOID.COMMON_NAME),
            "issuer": parsed.issuer.rfc4514_string()[:400],
            "issuer_cn": _name_attribute(parsed.issuer, x509.NameOID.COMMON_NAME),
            "not_before": not_before.isoformat(),
            "not_after": not_after.isoformat(),
            "expired": now > not_after,
            "self_signed": parsed.subject == parsed.issuer,
            "is_ca": is_ca,
            **strength,
            "sha256": hashlib.sha256(raw).hexdigest(),
        })
    return details


def _signature_hash(parsed: Any) -> str | None:
    try:
        return parsed.signature_hash_algorithm.name
    except (AttributeError, ValueError, TypeError, UnsupportedAlgorithm):
        return None


def _key_and_signature(public_key: Any, parsed: Any) -> dict[str, Any]:
    """Public key type and size, signature digest, and whether either is below what verifiers accept."""
    key_type = type(public_key).__name__ if public_key is not None else "unknown"
    curve = getattr(getattr(public_key, "curve", None), "name", None)
    oid = getattr(getattr(parsed, "public_key_algorithm_oid", None), "dotted_string", None)
    bits = getattr(public_key, "key_size", None)
    signature_hash = _signature_hash(parsed)
    return {
        "public_key_type": key_type,
        "public_key_oid": oid,
        "public_key_curve": curve,
        "public_key_bits": bits,
        "signature_hash": signature_hash,
        "weak_signature": signature_hash in {"md5", "sha1"},
        "weak_public_key": bool(
            bits
            and (
                ("RSA" in key_type.upper() and int(bits) < 2_048)
                or ((curve or "ELLIPTIC" in key_type.upper()) and int(bits) < 224)
            )
        ),
    }


def _authority_access(parsed: Any) -> dict[str, list[str]]:
    """AIA URLs: where a client may fetch a missing intermediate (CA Issuers) and check status."""
    out: dict[str, list[str]] = {"ca_issuers": [], "ocsp": []}
    try:
        descriptions = parsed.extensions.get_extension_for_class(
            x509.AuthorityInformationAccess,
        ).value
    except (x509.ExtensionNotFound, ValueError):
        return out
    for item in descriptions:
        location = getattr(getattr(item, "access_location", None), "value", None)
        if not isinstance(location, str) or not location.lower().startswith(("http://", "https://")):
            continue
        if item.access_method == x509.AuthorityInformationAccessOID.CA_ISSUERS:
            out["ca_issuers"].append(location[:300])
        elif item.access_method == x509.AuthorityInformationAccessOID.OCSP:
            out["ocsp"].append(location[:300])
    return {key: value[:3] for key, value in out.items()}


def _certificate_details(
    certificate: bytes,
    *,
    hostname: str,
    chain_certificates: tuple[bytes, ...] = (),
    chain_captured: bool = True,
) -> dict[str, Any]:
    """Decode content-free certificate posture when the release dependency exists."""
    if not certificate or x509 is None:
        return {
            "certificate_parse_status": "unavailable",
            **_certificate_chain_summary(chain_certificates or (certificate,), captured=chain_captured),
        }
    try:
        parsed = x509.load_der_x509_certificate(certificate)
    except (TypeError, ValueError):
        return {
            "certificate_parse_status": "failed",
            **_certificate_chain_summary(chain_certificates or (certificate,), captured=chain_captured),
        }
    parse_status = "parsed"
    try:
        dns_names = tuple(parsed.extensions.get_extension_for_class(
            x509.SubjectAlternativeName,
        ).value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        dns_names = ()
    except (ValueError, x509.DuplicateExtension):
        dns_names, parse_status = (), "partial"
    try:
        ip_names = tuple(str(item) for item in parsed.extensions.get_extension_for_class(
            x509.SubjectAlternativeName,
        ).value.get_values_for_type(x509.IPAddress))
    except x509.ExtensionNotFound:
        ip_names = ()
    except (ValueError, x509.DuplicateExtension):
        ip_names, parse_status = (), "partial"
    not_before = getattr(parsed, "not_valid_before_utc", None)
    not_after = getattr(parsed, "not_valid_after_utc", None)
    if not_before is None:
        not_before = parsed.not_valid_before.replace(tzinfo=timezone.utc)
    if not_after is None:
        not_after = parsed.not_valid_after.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    try:
        strength = _key_and_signature(parsed.public_key(), parsed)
    except (TypeError, ValueError, UnsupportedAlgorithm):  # as _chain_details guards it
        strength = {"public_key_oid": getattr(getattr(parsed, "public_key_algorithm_oid", None), "dotted_string", None)}
    return {
        "certificate_parse_status": parse_status,
        "certificate_subject": parsed.subject.rfc4514_string(),
        "certificate_issuer": parsed.issuer.rfc4514_string(),
        "certificate_serial_hex": format(parsed.serial_number, "x"),
        "certificate_not_before": not_before.isoformat(),
        "certificate_not_after": not_after.isoformat(),
        "certificate_expired": now > not_after,
        "certificate_not_yet_valid": now < not_before,
        "certificate_days_remaining": math.floor(
            (not_after - now).total_seconds() / 86_400
        ),
        "certificate_expiring_within_30_days": (
            0 <= (not_after - now).total_seconds() <= 30 * 86_400
        ),
        "certificate_dns_names": list(dns_names[:100]),
        "certificate_dns_name_count": len(dns_names),
        "certificate_ip_addresses": list(ip_names[:20]),
        "certificate_subject_cn": _name_attribute(parsed.subject, x509.NameOID.COMMON_NAME),
        "certificate_issuer_cn": _name_attribute(parsed.issuer, x509.NameOID.COMMON_NAME),
        "certificate_hostname_matches": _hostname_matches(
            hostname, dns_names, ip_names,
        ),
        **{
            f"certificate_aia_{key}": value
            for key, value in _authority_access(parsed).items() if value
        },
        "certificate_self_signed": parsed.subject == parsed.issuer,
        "certificate_signature_algorithm": (
            parsed.signature_algorithm_oid.dotted_string
        ),
        **{f"certificate_{key}": value for key, value in strength.items()},
        **_certificate_chain_summary(chain_certificates or (certificate,), captured=chain_captured),
        "certificate_chain_details": _chain_details(chain_certificates or (certificate,)),
    }


def _certificate_chain_summary(
    certificates: tuple[bytes, ...], *, captured: bool = True,
) -> dict[str, Any]:
    """Digests, count and status of the chain. ``not_captured``: only the leaf is known, so the
    count is not what the server sent."""
    bounded = tuple(item for item in certificates[:20] if item)
    return {
        "certificate_chain_sha256": [
            hashlib.sha256(item).hexdigest() for item in bounded
        ],
        "certificate_chain_length": len(bounded),
        "certificate_chain_status": (
            "missing" if not bounded
            else "not_captured" if not captured
            else "peer_chain" if len(bounded) > 1
            else "leaf_only"
        ),
    }


def _hostname_matches(
    hostname: str, dns_names: tuple[str, ...], ip_names: tuple[str, ...] = (),
) -> bool | None:
    normalized = str(hostname or "").lower().rstrip(".").strip("[]")
    try:
        literal = ipaddress.ip_address(normalized)
    except ValueError:
        literal = None
    if not dns_names and not ip_names:
        # RFC 9525 section 4.1: the common name cannot identify a service. An IP identity
        # matches only an IP SAN, independently of chain trust (section 6.4).
        return False
    if literal is not None:
        # An address is matched only by an IP SAN, never by a DNS name or the common name.
        return any(_same_address(literal, item) for item in ip_names)
    for raw_name in dns_names:
        name = str(raw_name or "").lower().rstrip(".")
        if name == normalized:
            return True
        if name.startswith("*.") and normalized.endswith(name[1:]) and (
            normalized.count(".") == name.count(".")
        ):
            return True
    return False


async def inspect_tls_binding(
    *,
    target: TargetBinding,
    timeout_seconds_per_target: int = 15,
    legacy_probes: bool = True,
) -> dict[str, Any]:
    """Inspect every frozen HTTPS origin/address pair under one exact action hold."""
    origins = tuple(sorted(
        str(item) for item in target.allowed_origins
        if str(item).lower().startswith("https://")
    ))
    try:
        socket_factory = FrozenTargetSocketFactory(
            hostname=target.canonical_host,
            port=443,
            frozen_addresses=target.allowed_addresses,
        )
    except ValueError:
        addresses = ()
    else:
        addresses = socket_factory.addresses
    if not origins or not addresses:
        return {
            "ok": False,
            "status": "not_applicable",
            "partial": False,
            "error": "tls binding has no HTTPS origin/address pairs",
            "errors": [],
            "observations": [],
            "budget_consumed": {
                "tcp_ports_attempted": 0,
                "tool_wall_seconds": 0,
            },
        }
    observations: list[Mapping[str, Any]] = []
    errors: list[str] = []
    route_errors: list[str] = []
    consumed = {"tcp_ports_attempted": 0, "tool_wall_seconds": 0}
    successes = 0
    examined = 0
    for origin in origins:
        for address in addresses:
            result = await inspect_tls_origin(
                origin,
                target=target,
                timeout_seconds=timeout_seconds_per_target,
                pinned_address=address,
                legacy_probes=legacy_probes,
            )
            measured = result.get("budget_consumed")
            if isinstance(measured, Mapping):
                for name in consumed:
                    consumed[name] += max(0, int(measured.get(name) or 0))
            if isinstance(result.get("observation"), Mapping):
                observations.append(dict(result["observation"]))
            if result.get("status") == "not_examined":
                # The frozen address stays in the record with its examination gap, but a
                # worker that cannot route it (a Docker bridge without IPv6 egress facing
                # a CDN's AAAA records) must not turn every such target partial forever.
                route_errors.append(str(result.get("error") or "")[:200])
                continue
            examined += 1
            if result.get("ok"):
                successes += 1
            elif result.get("error"):
                errors.append(str(result["error"])[:200])
    if not examined:
        # Nothing this worker could route: no TLS evidence exists, which is a failure,
        # never a clean result.
        errors = route_errors
    partial = 0 < successes < examined
    return {
        "ok": successes > 0,
        "status": (
            "partial" if partial
            else "success" if examined and successes == examined
            else "failed"
        ),
        "partial": partial,
        "error": "tls_binding_partial" if partial else errors[0] if errors else None,
        "errors": errors[:100],
        "observations": observations,
        "budget_consumed": consumed,
    }


def _same_address(literal: Any, candidate: str) -> bool:
    try:
        return ipaddress.ip_address(str(candidate)) == literal
    except ValueError:
        return False
