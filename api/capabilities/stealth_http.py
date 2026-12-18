"""Browser-grade TLS/HTTP2 stealth HTTP transport with strict IP pinning.

Used exclusively when ``traffic_attribution.is_stealth()`` is active on an authorized
Scan or Hunt so outbound requests negotiate a standard desktop Chrome TLS ClientHello
(JA3/JA4), ALPN HTTP/2, and Brotli/gzip encoding instead of Python/OpenSSL HTTP/1.1.

Security invariants preserved:
- Strict IP pinning via libcurl ``CURLOPT_RESOLVE``: libcurl connects ONLY to the
  already scope-validated ``candidate_address`` supplied by ``socket_factory`` and
  never performs independent DNS resolution.
- ``allow_redirects=False``: every redirect hop stays under ShakerScan's own scope,
  origin, and DNS-pinning validation loop.
- ``verify=False``: target certificate defects remain assessment evidence, not vetoes.
- Bounded response streaming under one absolute wall-clock deadline.
- Never solves, waits out, or bypasses CAPTCHAs or anti-bot challenges; challenge
  responses are returned faithfully as observations.
"""
from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import ipaddress
import os
import random
import time
import urllib.parse
from typing import Any, Mapping

import httpx

STEALTH_IMPERSONATE_PROFILE = "chrome131"
_MAX_STEALTH_JITTER_SECONDS = 0.25
_MIN_STEALTH_JITTER_SECONDS = 0.08


def curl_cffi_available() -> bool:
    """True when ``curl_cffi`` is importable in this runtime."""
    return importlib.util.find_spec("curl_cffi") is not None


def h2_available() -> bool:
    """True when ``h2`` is installed so ``httpx.AsyncClient(http2=True)`` works."""
    return importlib.util.find_spec("h2") is not None


def stealth_pacing_delay(deadline: float) -> float:
    """Small bounded human-like jitter in stealth mode; 0 when disabled or tight on deadline."""
    raw = str(os.environ.get("SHAKERSCAN_STEALTH_JITTER_SECONDS") or "").strip()
    if raw:
        try:
            ceiling = max(0.0, min(2.0, float(raw)))
        except ValueError:
            ceiling = _MAX_STEALTH_JITTER_SECONDS
        if ceiling <= 0.0:
            return 0.0
        low = min(_MIN_STEALTH_JITTER_SECONDS, ceiling)
    else:
        low, ceiling = _MIN_STEALTH_JITTER_SECONDS, _MAX_STEALTH_JITTER_SECONDS
    remaining = deadline - time.perf_counter()
    if remaining <= ceiling + 1.0:
        return 0.0
    return random.uniform(low, ceiling)


def _is_ip_literal(host: str) -> bool:
    clean = str(host or "").strip().strip("[]")
    if not clean:
        return False
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def build_resolve_entry(
    hostname: str,
    port: int,
    pinned_address: str,
) -> str | None:
    """Build a libcurl ``CURLOPT_RESOLVE`` ``host:port:addr`` pin, or None for literal IPs."""
    clean_host = str(hostname or "").strip().strip("[]")
    clean_addr = str(pinned_address or "").strip().strip("[]")
    if not clean_host or not clean_addr or _is_ip_literal(clean_host):
        return None
    formatted_addr = f"[{clean_addr}]" if ":" in clean_addr else clean_addr
    return f"{clean_host}:{int(port)}:{formatted_addr}"


def is_waf_challenge_response(status_code: int, headers: httpx.Headers, body: bytes) -> bool:
    """Detect an anti-bot/WAF interactive challenge without attempting to solve or bypass it."""
    if str(headers.get("cf-mitigated") or "").strip().lower() == "challenge":
        return True
    if status_code in {403, 429, 503}:
        head = body[:4096].decode("utf-8", errors="ignore").lower()
        if any(
            marker in head
            for marker in (
                "just a moment...",
                "/cdn-cgi/challenge-platform/",
                "cf-turnstile",
                "g-recaptcha",
                "hcaptcha",
            )
        ):
            return True
    return False


class _StealthResponse:
    """Minimal ``httpx.Response``-compatible view over a completed bounded ``curl_cffi`` response."""

    def __init__(
        self,
        *,
        status_code: int,
        headers: httpx.Headers,
        http_version: str,
        request: httpx.Request,
        cookies: Mapping[str, str] | None = None,
    ) -> None:
        self.status_code = int(status_code)
        self.headers = headers
        self.http_version = http_version
        self.request = request
        self.cookies = dict(cookies or {})

    async def aclose(self) -> None:
        return None


def _http_version_label(raw_version: Any) -> str:
    # libcurl CURL_HTTP_VERSION constants: 1=1.0, 2=1.1, 3=2.0, 4/30=3.0
    if raw_version in {3, "2", "2.0", "HTTP/2", "HTTP/2.0", "h2"}:
        return "HTTP/2"
    if raw_version in {4, 30, "3", "3.0", "HTTP/3", "h3"}:
        return "HTTP/3"
    if raw_version in {1, "1.0", "HTTP/1.0"}:
        return "HTTP/1.0"
    return "HTTP/1.1"


def _to_httpx_headers(raw_headers: Any) -> httpx.Headers:
    pairs: list[tuple[str, str]] = []
    if hasattr(raw_headers, "multi_items"):
        for k, v in raw_headers.multi_items():
            pairs.append((str(k), str(v)))
    elif hasattr(raw_headers, "items"):
        for k, v in raw_headers.items():
            if isinstance(v, (list, tuple)):
                for item in v:
                    pairs.append((str(k), str(item)))
            else:
                pairs.append((str(k), str(v)))
    return httpx.Headers(pairs)


async def send_stealth_pinned_request(
    *,
    method: str,
    current_url: str,
    candidate_address: str,
    sni_hostname: str,
    host_header: str,
    headers: Mapping[str, str],
    cookies: Mapping[str, str] | None,
    query: Mapping[str, Any] | None,
    json_body: dict[str, Any] | None,
    form_body: dict[str, Any] | None,
    raw_body: str | None,
    timeout: int,
    deadline: float,
    body_limit: int,
    lookahead: bytearray | None = None,
    lookahead_limit: int = 0,
    lookahead_state: dict[str, bool] | None = None,
) -> tuple[_StealthResponse, bytes, str, int, bool, bool]:
    """Execute one IP-pinned Chrome-impersonated HTTP/2 request under bounded read limits."""
    from curl_cffi import CurlOpt
    from curl_cffi.requests import AsyncSession

    parsed = urllib.parse.urlsplit(current_url)
    scheme = parsed.scheme.lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    target_host = sni_hostname or (parsed.hostname or "")
    # Rewrite netloc only if a virtual_host override replaced the hostname; keep scheme/path/query.
    netloc_host = f"[{target_host}]" if ":" in target_host and not target_host.startswith("[") else target_host
    if (scheme == "https" and port != 443) or (scheme == "http" and port != 80):
        netloc = f"{netloc_host}:{port}"
    else:
        netloc = netloc_host
    effective_url = urllib.parse.urlunsplit((scheme, netloc, parsed.path or "/", parsed.query, ""))

    resolve_entry = build_resolve_entry(target_host, port, candidate_address)
    curl_opts: dict[Any, Any] = {}
    if resolve_entry:
        curl_opts[CurlOpt.RESOLVE] = [resolve_entry]

    # Build an httpx.Request mirror for consistent archive recording & target/body hashing.
    req_headers = dict(headers)
    if host_header and "host" not in {k.lower() for k in req_headers}:
        req_headers["Host"] = host_header
    mirror_request = httpx.Request(
        method,
        effective_url,
        params=query,
        headers=req_headers,
        cookies=dict(cookies or {}),
        json=json_body if json_body is not None else None,
        data=form_body if form_body is not None else None,
        content=raw_body.encode("utf-8") if raw_body is not None else None,
    )

    # Strip Host when it equals the URL's authority so HTTP/2 :authority isn't duplicated.
    send_headers = {
        k: v for k, v in headers.items() if k.lower() != "host"
    }
    if host_header and host_header.lower() != netloc.lower():
        send_headers["Host"] = host_header

    remaining_connect = max(0.5, min(float(timeout), deadline - time.perf_counter()))
    retained = bytearray()
    observed = bytearray()
    truncated = False
    deadline_exceeded = False

    async with AsyncSession(
        impersonate=STEALTH_IMPERSONATE_PROFILE,
        verify=False,
        allow_redirects=False,
        trust_env=False,
        timeout=remaining_connect,
        curl_options=curl_opts or None,
    ) as session:
        try:
            async with asyncio.timeout(max(0.5, deadline - time.perf_counter())):
                resp = await session.request(
                    method,
                    effective_url,
                    params=query,
                    headers=send_headers,
                    cookies=dict(cookies or {}) or None,
                    json=json_body if json_body is not None else None,
                    data=form_body if form_body is not None else None,
                    content=raw_body.encode("utf-8") if raw_body is not None else None,
                    stream=True,
                )
        except TimeoutError as exc:
            raise httpx.TimeoutException("stealth request timed out") from exc
        except TypeError:
            raise
        except Exception as exc:
            msg = str(exc).lower()
            if "timed out" in msg or "timeout" in msg:
                raise httpx.TimeoutException(str(exc)) from exc
            raise httpx.ConnectError(str(exc)) from exc

        try:
            remaining_read = max(0.001, deadline - time.perf_counter())
            try:
                async with asyncio.timeout(remaining_read):
                    async for chunk in resp.aiter_content():
                        if not chunk:
                            continue
                        remaining_obs = max(0, body_limit + 1 - len(observed))
                        if remaining_obs:
                            observed.extend(chunk[:remaining_obs])
                        remaining_body = max(0, body_limit - len(retained))
                        if remaining_body:
                            retained.extend(chunk[:remaining_body])
                        if lookahead is not None and len(chunk) > remaining_body:
                            take = max(0, lookahead_limit - len(lookahead))
                            if take:
                                lookahead.extend(chunk[remaining_body:remaining_body + take])
                        if len(observed) > body_limit:
                            truncated = True
                            if lookahead is None or len(lookahead) >= lookahead_limit:
                                if lookahead_state is not None:
                                    lookahead_state["complete"] = False
                                break
            except TimeoutError:
                deadline_exceeded = True
                truncated = True
                if lookahead_state is not None:
                    lookahead_state["complete"] = False
            except Exception:
                truncated = True
                if lookahead_state is not None:
                    lookahead_state["complete"] = False

            raw_cookies = getattr(resp, "cookies", None)
            cookie_map: dict[str, str] = {}
            if hasattr(raw_cookies, "items"):
                cookie_map = {str(k): str(v) for k, v in raw_cookies.items()}
            adapted = _StealthResponse(
                status_code=int(resp.status_code),
                headers=_to_httpx_headers(resp.headers),
                http_version=_http_version_label(getattr(resp, "http_version", None)),
                request=mirror_request,
                cookies=cookie_map,
            )
        finally:
            try:
                await resp.aclose()
            except Exception:
                pass

    body = bytes(retained)
    digest = hashlib.sha256(body).hexdigest()
    return adapted, body, digest, len(body), truncated, deadline_exceeded
