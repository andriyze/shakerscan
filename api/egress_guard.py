"""Destination egress validation for API-process outbound HTTP probes.

Shares ``scanner.scanner_tools.address_classes`` with the web scope guard so API-side probes
(AI provider calls and tests, AI target connectivity checks, Honey registry fetches, and
principal auto-provisioning) refuse what a Scan refuses:

- cloud metadata/platform-service, link-local, multicast, unspecified and broadcast addresses,
  always;
- this deployment's own addresses (loopback and ``SHAKERSCAN_DEVICE_DENY_CIDRS``,
  ``address_classes.deployment_fenced``), always, whatever the private-network setting;
- private, reserved and shared address space outside a Lab environment when the deployment
  refuses private-network targets (``SHAKERSCAN_PRIVATE_NETWORK_TARGETS``).

A name that does not resolve is refused: the guard never lets a request through on the
assumption that the HTTP client will fail on its own.

Validation alone is not enough, because the HTTP client would resolve the name a second time
and could receive a different (rebinding) answer. ``resolve_egress_destination`` therefore
returns the validated addresses, and the pinning helpers below make each client connect only
to them while TLS still verifies the certificate against the hostname:

- ``pinned_aiohttp_connector`` (aiohttp, a resolver that answers only the validated host),
- ``pinned_httpx_transport`` (httpx, connects to the validated address with SNI and ``Host``
  set to the hostname),
- ``pinned_urllib_opener`` (urllib, connects to the validated address; same-origin redirects
  stay on the host and therefore on the pinned addresses).
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
import functools
import http.client
import ipaddress
import socket
from typing import Any, Iterable
import urllib.parse
import urllib.request

try:
    import deployment_policy
except ModuleNotFoundError:  # package import (api.egress_guard)
    from api import deployment_policy

try:
    from scanner_tools.address_classes import (
        LAB_ENVIRONMENTS,
        always_refused,
        deployment_fenced,
        judged_addresses,
        private_class,
    )
except ImportError:  # pragma: no cover - package import layout
    from scanner.scanner_tools.address_classes import (
        LAB_ENVIRONMENTS,
        always_refused,
        deployment_fenced,
        judged_addresses,
        private_class,
    )

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class EgressPolicyError(ValueError):
    """The destination is refused (unsupported URL or a refused address)."""


class EgressResolutionError(EgressPolicyError):
    """The destination name could not be resolved, so it cannot be validated: refused."""


@dataclass(frozen=True)
class EgressDestination:
    """A URL's origin and the addresses validated for it; connect only to these."""

    scheme: str
    host: str
    port: int
    addresses: tuple[str, ...]


def origin_tuple(url: str) -> tuple[str, str, int] | None:
    """Return normalized ``(scheme, hostname, port)`` for an HTTP(S) URL, or None."""
    raw = (url or "").strip()
    if not raw:
        return None
    parts = urllib.parse.urlsplit(raw)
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


def address_block_reason(address: IPAddress, *, lab: bool, allow_private: bool) -> str | None:
    """Why ``address`` is refused as an API-side probe destination, or None.

    The web scope guard's decision (``address_classes.destination_block_reason``) with the
    reason named: no setting or environment admits an always-refused class or one of this
    deployment's own addresses (loopback included).
    """
    candidates = judged_addresses(address)
    if any(always_refused(candidate) for candidate in candidates):
        return "always_refused_destination"
    if deployment_fenced(address):
        return "deployment_own_address"
    if not lab and not allow_private and any(private_class(candidate) for candidate in candidates):
        return "loopback_or_private_range"
    return None


def _getaddrinfo(host: str, port: int) -> list[tuple[Any, ...]]:
    """The system resolver. Tests that need a name to resolve replace this function."""
    return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)


def _parse(url: str) -> tuple[str, str, int, IPAddress | None]:
    origin = origin_tuple(url)
    if origin is None:
        raise EgressPolicyError("URL must be a valid http:// or https:// address")
    scheme, host, port = origin
    try:
        literal: IPAddress | None = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    return scheme, host, port, literal


def _addresses_from_infos(host: str, infos: Iterable[tuple[Any, ...]]) -> list[IPAddress]:
    addresses: list[IPAddress] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4] if len(info) > 4 else None
        if not sockaddr:
            continue
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        if raw_ip in seen:
            continue
        seen.add(raw_ip)
        try:
            addresses.append(ipaddress.ip_address(raw_ip))
        except ValueError as exc:
            raise EgressResolutionError(f"Host '{host}' resolved to an unusable address") from exc
    return addresses


def _judge(
    scheme: str,
    host: str,
    port: int,
    addresses: list[IPAddress],
    *,
    allow_private: bool | None,
    environment: str | None,
) -> EgressDestination:
    if not addresses:
        raise EgressResolutionError(f"Host '{host}' resolved to no IP addresses")
    effective_allow_private = (
        deployment_policy.private_network_targets_allowed()
        if allow_private is None else bool(allow_private)
    )
    lab = str(environment or "").strip().lower() in LAB_ENVIRONMENTS
    validated: list[str] = []
    for addr in addresses:
        reason = address_block_reason(addr, lab=lab, allow_private=effective_allow_private)
        if reason is not None:
            raise EgressPolicyError(
                f"Destination '{host}' ({addr}) is blocked by egress policy ({reason})"
            )
        validated.append(str(addr))
    return EgressDestination(scheme=scheme, host=host, port=port, addresses=tuple(validated))


def resolve_egress_destination(
    url: str, *, allow_private: bool | None = None, environment: str | None = None,
) -> EgressDestination:
    """Resolve ``url``'s host once and validate every address against egress policy.

    ``environment`` is the policy environment of the target the request is for (a Lab
    environment admits private-class space, as it does for a Scan); None judges it as
    production. ``allow_private`` overrides the deployment's private-network setting.
    Raises ``EgressPolicyError`` (``EgressResolutionError`` when the name does not resolve).
    Blocking: call it from a worker thread, or use ``aresolve_egress_destination``.
    """
    scheme, host, port, literal = _parse(url)
    if literal is not None:
        addresses = [literal]
    else:
        try:
            infos = _getaddrinfo(host, port)
        except OSError as exc:
            raise EgressResolutionError(f"Unable to resolve host '{host}': {exc}") from exc
        addresses = _addresses_from_infos(host, infos)
    return _judge(scheme, host, port, addresses, allow_private=allow_private, environment=environment)


async def aresolve_egress_destination(
    url: str, *, allow_private: bool | None = None, environment: str | None = None,
) -> EgressDestination:
    """``resolve_egress_destination`` without blocking the event loop (DNS runs in a thread)."""
    scheme, host, port, literal = _parse(url)
    if literal is not None:
        addresses = [literal]
    else:
        try:
            infos = await asyncio.to_thread(_getaddrinfo, host, port)
        except OSError as exc:
            raise EgressResolutionError(f"Unable to resolve host '{host}': {exc}") from exc
        addresses = _addresses_from_infos(host, infos)
    return _judge(scheme, host, port, addresses, allow_private=allow_private, environment=environment)


def validate_egress_url(
    url: str, *, allow_private: bool | None = None, environment: str | None = None,
) -> list[str]:
    """Validate scheme and every resolved IP of ``url``; returns the validated addresses."""
    return list(resolve_egress_destination(
        url, allow_private=allow_private, environment=environment,
    ).addresses)


async def avalidate_egress_url(
    url: str, *, allow_private: bool | None = None, environment: str | None = None,
) -> list[str]:
    """``validate_egress_url`` for async callers."""
    return list((await aresolve_egress_destination(
        url, allow_private=allow_private, environment=environment,
    )).addresses)


def _same_host(left: str | None, right: str) -> bool:
    return str(left or "").strip("[]").lower().rstrip(".") == right


def _connect_pinned(
    destination: EgressDestination, port: int, timeout: Any, source_address: Any,
) -> socket.socket:
    last_error: OSError | None = None
    for address in destination.addresses:
        try:
            return socket.create_connection((address, port), timeout, source_address)
        except OSError as exc:
            last_error = exc
    raise last_error or OSError(f"no validated address for {destination.host}")


# --- aiohttp -------------------------------------------------------------------------------------

def env_proxy_for_url(url: str) -> str | None:
    """The proxy the operator configured for ``url`` (``HTTPS_PROXY``/``HTTP_PROXY``/
    ``NO_PROXY``, read the way aiohttp's ``trust_env`` reads them), or None for a direct
    connection."""
    try:
        from aiohttp.helpers import get_env_proxy_for_url
        from yarl import URL
    except ImportError:  # pragma: no cover - aiohttp is a scanner/API dependency
        return None
    try:
        proxy, _auth = get_env_proxy_for_url(URL(url))
    except LookupError:
        return None
    return str(proxy)


def pinned_aiohttp_connector(destination: EgressDestination | None, *, proxy: str | None = None) -> Any:
    """A ``TCPConnector`` that connects ``destination.host`` only to its validated addresses.

    TLS still verifies the certificate against the hostname (aiohttp takes the server name
    from the request URL, not from the resolver). Any other name is refused, except the
    operator's ``proxy`` host: through a proxy the connection this process makes is to the
    proxy, which resolves the destination itself (standard proxy behaviour), so the pin
    applies to the proxy connection and the destination check is the guard for the name.
    """
    import aiohttp
    from aiohttp.abc import AbstractResolver

    proxy_host = (urllib.parse.urlsplit(proxy).hostname or "").lower().rstrip(".") if proxy else ""

    class _PinnedResolver(AbstractResolver):
        def __init__(self) -> None:
            self._default = aiohttp.ThreadedResolver() if proxy_host else None

        async def resolve(self, host: str, port: int = 0, family: int = socket.AF_INET) -> list[dict[str, Any]]:
            if destination is not None and _same_host(host, destination.host):
                results = []
                for raw in destination.addresses:
                    address = ipaddress.ip_address(raw)
                    address_family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
                    if family not in (0, socket.AF_UNSPEC, address_family):
                        continue
                    results.append({
                        "hostname": host, "host": raw, "port": port, "family": address_family,
                        "proto": 0, "flags": socket.AI_NUMERICHOST,
                    })
                if results:
                    return results
                raise OSError(f"no validated {family!s} address for {host}")
            if proxy_host and self._default is not None and _same_host(host, proxy_host):
                return await self._default.resolve(host, port, family)
            raise OSError(f"egress pin refuses '{host}': not the validated destination")

        async def close(self) -> None:
            if self._default is not None:
                await self._default.close()

    return aiohttp.TCPConnector(resolver=_PinnedResolver(), use_dns_cache=False)


async def aresolve_aiohttp_destination(
    url: str, *, allow_private: bool | None = None, environment: str | None = None,
) -> tuple[EgressDestination | None, str | None]:
    """The validation half of ``aiohttp_egress_options``: ``(destination, proxy)``, where
    ``destination`` is None only when a proxy is configured and the name does not resolve
    here. Raises ``EgressPolicyError``."""
    proxy = await asyncio.to_thread(env_proxy_for_url, url)
    try:
        destination = await aresolve_egress_destination(
            url, allow_private=allow_private, environment=environment,
        )
    except EgressResolutionError:
        if not proxy:
            raise
        return None, proxy
    return destination, proxy


async def aiohttp_egress_options(
    url: str, *, allow_private: bool | None = None, environment: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Validate ``url`` and return ``(session_kwargs, request_kwargs)`` for one aiohttp call.

    The session gets a connector pinned to the validated addresses; use it with
    ``trust_env=False`` (so ``.netrc`` credentials are never attached to the destination) and
    ``allow_redirects=False``. When the operator configured ``HTTPS_PROXY``/``HTTP_PROXY`` for
    this URL (and ``NO_PROXY`` does not exempt it), the request goes through that proxy:
    ``request_kwargs`` carries it and the connector admits only the proxy's host besides the
    destination. A name that resolves here is still judged, and a refused address is still
    refused; a name that does not resolve here is left to the proxy, which is the one that
    resolves it (proxy-only networks often have no public DNS), so it is not refused for that
    alone. Without a proxy an unresolvable name is refused. Raises ``EgressPolicyError``.
    """
    destination, proxy = await aresolve_aiohttp_destination(
        url, allow_private=allow_private, environment=environment,
    )
    session_kwargs = {"connector": pinned_aiohttp_connector(destination, proxy=proxy)}
    request_kwargs = {"proxy": proxy} if proxy else {}
    return session_kwargs, request_kwargs


# --- httpx ---------------------------------------------------------------------------------------

def pinned_httpx_transport(destination: EgressDestination, **transport_options: Any) -> Any:
    """An ``httpx.AsyncHTTPTransport`` that sends requests for ``destination.host`` to its
    validated addresses, keeping ``Host`` and TLS SNI/certificate verification on the hostname.
    A request for any other host is refused. Use it with ``trust_env=False`` (no proxy)."""
    import httpx

    class _PinnedTransport(httpx.AsyncHTTPTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            original = request.url
            if not _same_host(original.host, destination.host):
                raise httpx.ConnectError(
                    f"egress pin refuses '{original.host}': not the validated destination",
                    request=request,
                )
            extensions = dict(request.extensions)
            request.extensions = {**extensions, "sni_hostname": destination.host}
            last_error: httpx.ConnectError | None = None
            try:
                for address in destination.addresses:
                    request.url = original.copy_with(host=address)
                    try:
                        return await super().handle_async_request(request)
                    except httpx.ConnectError as exc:
                        last_error = exc
            finally:
                request.url = original
                request.extensions = extensions
            raise last_error or httpx.ConnectError("no validated address", request=request)

    return _PinnedTransport(**transport_options)


# --- urllib --------------------------------------------------------------------------------------

def _env_proxy_hosts() -> frozenset[str]:
    hosts = set()
    for proxy in urllib.request.getproxies().values():
        host = urllib.parse.urlsplit(proxy if "://" in proxy else f"//{proxy}").hostname
        if host:
            hosts.add(host.lower().rstrip("."))
    return frozenset(hosts)


def _pinned_create_connection(destination: EgressDestination, proxy_hosts: frozenset[str]):
    def create(address: tuple[str, int], timeout: Any = socket._GLOBAL_DEFAULT_TIMEOUT,  # type: ignore[attr-defined]
               source_address: Any = None) -> socket.socket:
        host, port = address
        if _same_host(host, destination.host):
            return _connect_pinned(destination, port, timeout, source_address)
        if str(host or "").lower().rstrip(".") in proxy_hosts:
            # The operator's proxy (urllib's ProxyHandler, from the environment): the proxy
            # resolves the destination itself, so the pin applies to this connection only.
            return socket.create_connection(address, timeout, source_address)
        raise OSError(f"egress pin refuses '{host}': not the validated destination")
    return create


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, *args: Any, egress_destination: EgressDestination,
                 egress_proxy_hosts: frozenset[str], **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._create_connection = _pinned_create_connection(egress_destination, egress_proxy_hosts)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args: Any, egress_destination: EgressDestination,
                 egress_proxy_hosts: frozenset[str], **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        # HTTPSConnection wraps the socket with server_hostname=self.host (or the tunnel host),
        # so the certificate is still verified against the name, not the pinned address.
        self._create_connection = _pinned_create_connection(egress_destination, egress_proxy_hosts)


def pinned_urllib_opener(
    destination: EgressDestination, *handlers: urllib.request.BaseHandler,
) -> urllib.request.OpenerDirector:
    """An opener whose HTTP(S) connections to ``destination.host`` go only to its validated
    addresses. Redirect handlers passed in still decide which redirects are followed; a
    followed redirect to the same host reuses the pin, and any other host is refused."""
    proxy_hosts = _env_proxy_hosts()
    connection = functools.partial(
        _PinnedHTTPConnection, egress_destination=destination, egress_proxy_hosts=proxy_hosts,
    )
    tls_connection = functools.partial(
        _PinnedHTTPSConnection, egress_destination=destination, egress_proxy_hosts=proxy_hosts,
    )

    class _HTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, req: urllib.request.Request) -> Any:
            return self.do_open(connection, req)

    class _HTTPSHandler(urllib.request.HTTPSHandler):
        def https_open(self, req: urllib.request.Request) -> Any:
            return self.do_open(tls_connection, req, context=self._context)

    return urllib.request.build_opener(_HTTPHandler(), _HTTPSHandler(), *handlers)


__all__ = [
    "EgressDestination", "EgressPolicyError", "EgressResolutionError", "address_block_reason",
    "aiohttp_egress_options", "aresolve_aiohttp_destination", "aresolve_egress_destination", "avalidate_egress_url", "env_proxy_for_url", "origin_tuple",
    "pinned_aiohttp_connector", "pinned_httpx_transport", "pinned_urllib_opener",
    "resolve_egress_destination", "validate_egress_url",
]
