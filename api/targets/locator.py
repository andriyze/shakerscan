"""Pure URL-to-host-locator normalization shared across target asset modules."""
from __future__ import annotations

import ipaddress
import urllib.parse

try:
    from scanner_tools.host_names import canonical_host
except ModuleNotFoundError:  # package import
    from scanner.scanner_tools.host_names import canonical_host


def locator_from_url(value: str) -> str | None:
    """Normalize a literal host, without resolving DNS or equating aliases."""
    try:
        parsed = urllib.parse.urlsplit(value)
        if parsed.scheme.lower() not in {"http", "https", "host"} or parsed.username or parsed.password:
            return None
        host = str(parsed.hostname or "").lower().rstrip(".")
        if not host:
            return None
        try:
            return str(ipaddress.ip_address(host))
        except ValueError:
            return canonical_host(host)  # HostNameError is a ValueError: no locator
    except (ValueError, UnicodeError):
        return None
