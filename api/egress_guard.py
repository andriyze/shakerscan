"""Destination egress validation for API-process outbound HTTP probes.

Shares ``scanner.scanner_tools.address_classes`` so API-side probes
(AI provider tests, AI target connectivity checks, Honey registry fetches,
and principal auto-provisioning) always refuse cloud metadata, link-local,
multicast, broadcast, unspecified, and ``SHAKERSCAN_DEVICE_DENY_CIDRS``
addresses, and refuse private/loopback ranges when
``SHAKERSCAN_PRIVATE_NETWORK_TARGETS=refuse``.
"""
from __future__ import annotations

import ipaddress
import os
import socket
from urllib.parse import urlsplit

try:
    from scanner_tools.address_classes import (
        always_refused,
        deployment_deny_networks,
        judged_addresses,
        private_class,
    )
except ImportError:  # pragma: no cover - package import layout
    from scanner.scanner_tools.address_classes import (
        always_refused,
        deployment_deny_networks,
        judged_addresses,
        private_class,
    )


def origin_tuple(url: str) -> tuple[str, str, int] | None:
    """Return normalized ``(scheme, hostname, port)`` for an HTTP(S) URL, or None."""
    raw = (url or "").strip()
    if not raw:
        return None
    parts = urlsplit(raw)
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https") or not parts.hostname:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    return (scheme, parts.hostname.lower().rstrip("."), port)


def _private_networks_allowed_by_env() -> bool:
    return os.environ.get("SHAKERSCAN_PRIVATE_NETWORK_TARGETS", "").strip().lower() != "refuse"


def _egress_block_reason(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private: bool,
) -> str | None:
    candidates = judged_addresses(address)
    if any(always_refused(candidate) for candidate in candidates):
        return "always_refused_destination"
    deny_networks = deployment_deny_networks()
    if any(
        candidate.version == net.version and candidate in net
        for candidate in candidates
        for net in deny_networks
    ):
        return "deployment_deny_cidr"
    if not allow_private and any(private_class(candidate) for candidate in candidates):
        return "loopback_or_private_range"
    return None


def validate_egress_url(
    url: str,
    *,
    allow_private: bool | None = None,
    allow_unresolved_hostname: bool = False,
) -> list[str]:
    """Validate scheme and every resolved IP of ``url`` against egress policy."""
    origin = origin_tuple(url)
    if origin is None:
        raise ValueError("URL must be a valid http:// or https:// address")
    _scheme, host, port = origin
    effective_allow_private = (
        _private_networks_allowed_by_env() if allow_private is None else bool(allow_private)
    )

    addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    try:
        addresses.append(ipaddress.ip_address(host))
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            if allow_unresolved_hostname:
                return []
            raise ValueError(f"Unable to resolve host '{host}': {exc}") from exc
        seen: set[str] = set()
        for info in infos:
            sockaddr = info[4]
            if not sockaddr:
                continue
            raw_ip = str(sockaddr[0])
            if raw_ip in seen:
                continue
            seen.add(raw_ip)
            addresses.append(ipaddress.ip_address(raw_ip))

    if not addresses:
        raise ValueError(f"Host '{host}' resolved to no IP addresses")

    validated: list[str] = []
    for addr in addresses:
        reason = _egress_block_reason(addr, allow_private=effective_allow_private)
        if reason is not None:
            raise ValueError(
                f"Destination '{host}' ({addr}) is blocked by egress policy ({reason})"
            )
        validated.append(str(addr))
    return validated
