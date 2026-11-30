"""Destination egress validation for API-process outbound HTTP probes.

Shares ``scanner.scanner_tools.address_classes`` so API-side probes
(AI provider tests, AI target connectivity checks, Honey registry fetches,
and principal auto-provisioning) enforce the same cloud-metadata,
deployment-fenced (loopback + ``SHAKERSCAN_DEVICE_DENY_CIDRS``), and
``SHAKERSCAN_PRIVATE_NETWORK_TARGETS=refuse`` rules as the worker tier.
"""
from __future__ import annotations

import ipaddress
import os
import socket
from urllib.parse import urlsplit

try:
    from scanner_tools.address_classes import (
        destination_block_reason,
    )
except ImportError:  # pragma: no cover - package import layout
    from scanner.scanner_tools.address_classes import (
        destination_block_reason,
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


def validate_egress_url(url: str, *, allow_private: bool | None = None) -> list[str]:
    """Validate scheme and every resolved IP of ``url`` against destination policy.

    Raises ``ValueError`` when the URL scheme is unsupported, hostname is missing,
    DNS fails, or any resolved IP is refused by ``address_classes.destination_block_reason``.
    Returns the deduplicated list of validated IP strings.
    """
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
        reason = destination_block_reason(addr, lab=False, allow_private=effective_allow_private)
        if reason is not None:
            raise ValueError(
                f"Destination '{host}' ({addr}) is blocked by egress policy ({reason})"
            )
        validated.append(str(addr))
    return validated
