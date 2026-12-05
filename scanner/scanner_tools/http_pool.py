"""Pooled async HTTP transport fast-path for standard curl probes in ``common.run()``.

Python DAST modules invoke ``common.run(["curl", ...])`` across ~270 call sites. Spawning a
fresh OS ``curl`` subprocess for every probe incurs ``fork+exec`` and repeated TCP/TLS handshakes.
This module parses standard HTTP/HTTPS ``curl`` invocations and executes them over a per-loop
keep-alive ``httpx.AsyncClient`` pool while preserving exact ``curl`` output formatting,
metering, adaptive throttling, and HTTP archive capture.

Any invocation using exotic ``curl`` flags, SOCKS proxy env vars (e.g. ``PinnedSocksProxy`` when
``socksio`` is absent), file uploads/outputs, or a monkeypatched ``create_subprocess_exec``
returns ``None`` from ``parse_simple_curl_cmd()`` so ``common.run()`` transparently falls back to
the real ``/usr/bin/curl`` binary.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import os
import re
import time
from typing import Any, Sequence
import weakref

import httpx

POOL_ENABLED_ENV = "SHAKERSCAN_POOLED_HTTP_PROBES"
_KNOWN_WRITE_OUT_RE = re.compile(r"%\{([^}]+)\}")
_SUPPORTED_WRITE_OUT_KEYS = frozenset({
    "http_code",
    "url_effective",
    "size_download",
    "time_total",
    "redirect_url",
    "content_type",
})

# Weak map: running event loop -> {verify_bool: httpx.AsyncClient}
_LOOP_CLIENTS: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, dict[bool, httpx.AsyncClient]]" = (
    weakref.WeakKeyDictionary()
)


@dataclass(frozen=True)
class PooledCurlSpec:
    url: str
    method: str = "GET"
    headers: tuple[tuple[str, str], ...] = ()
    body: bytes | None = None
    verify_ssl: bool = True
    include_headers: bool = False
    head_only: bool = False
    follow_redirects: bool = False
    max_redirects: int = 10
    discard_body: bool = False
    write_out: str | None = None
    max_time: float | None = None
    connect_timeout: float | None = None
    max_filesize: int | None = None
    cookies: tuple[str, ...] = field(default_factory=tuple)


def pooling_enabled() -> bool:
    raw = os.environ.get(POOL_ENABLED_ENV, "true").strip().lower()
    return raw not in {"0", "false", "no", "off"}


def _has_socks_proxy_env() -> bool:
    for name in ("ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"):
        val = (os.environ.get(name) or "").strip().lower()
        if val.startswith("socks"):
            return True
    return False


def _parse_float(value: str) -> float | None:
    try:
        parsed = float(value)
        return parsed if parsed > 0 else None
    except ValueError:
        return None


def _parse_int(value: str) -> int | None:
    try:
        parsed = int(value)
        return parsed if parsed >= 0 else None
    except ValueError:
        return None


def parse_simple_curl_cmd(cmd: Sequence[str]) -> PooledCurlSpec | None:
    """Parse a standard ``curl`` argv into a ``PooledCurlSpec``, or ``None`` to fall back."""
    if not cmd or os.path.basename(str(cmd[0])) != "curl":
        return None
    if not pooling_enabled() or _has_socks_proxy_env():
        return None

    method: str | None = None
    headers: list[tuple[str, str]] = []
    cookies: list[str] = []
    data_parts: list[str] = []
    verify_ssl = True
    include_headers = False
    head_only = False
    follow_redirects = False
    max_redirects = 10
    discard_body = False
    write_out: str | None = None
    max_time: float | None = None
    connect_timeout: float | None = None
    max_filesize: int | None = None
    url: str | None = None

    i = 1
    n = len(cmd)
    while i < n:
        arg = str(cmd[i])
        i += 1

        if arg == "--":
            if i != n - 1:
                return None
            candidate = str(cmd[i])
            if not candidate.startswith(("http://", "https://")):
                return None
            url = candidate
            break

        if arg.startswith(("http://", "https://")):
            if url is not None:
                return None
            url = arg
            continue

        # Combined short flags such as -sS, -sSk, -sSi, -sSL, -sSkL, -skI
        if arg.startswith("-") and not arg.startswith("--") and len(arg) > 2:
            short_chars = arg[1:]
            if all(ch in {"s", "S", "k", "i", "I", "L"} for ch in short_chars):
                for ch in short_chars:
                    if ch == "k":
                        verify_ssl = False
                    elif ch == "i":
                        include_headers = True
                    elif ch == "I":
                        head_only = True
                    elif ch == "L":
                        follow_redirects = True
                continue
            return None

        if arg in {"-s", "--silent", "-S", "--show-error", "--compressed", "--http1.1", "-g", "--globoff"}:
            continue
        if arg in {"-k", "--insecure"}:
            verify_ssl = False
            continue
        if arg in {"-i", "--include"}:
            include_headers = True
            continue
        if arg in {"-I", "--head"}:
            head_only = True
            continue
        if arg in {"-L", "--location"}:
            follow_redirects = True
            continue

        # Flags taking one value
        if arg in {
            "-X", "--request", "-H", "--header", "-A", "--user-agent", "-b", "--cookie",
            "-d", "--data", "--data-raw", "--data-binary", "-m", "--max-time",
            "--connect-timeout", "--max-redirs", "-w", "--write-out", "-o", "--output",
            "--max-filesize",
        }:
            if i >= n:
                return None
            val = str(cmd[i])
            i += 1
            if arg in {"-X", "--request"}:
                method = val.upper()
            elif arg in {"-H", "--header"}:
                if ":" not in val:
                    return None
                hname, hval = val.split(":", 1)
                hname = hname.strip()
                if not hname:
                    return None
                headers.append((hname, hval.lstrip()))
            elif arg in {"-A", "--user-agent"}:
                headers.append(("User-Agent", val))
            elif arg in {"-b", "--cookie"}:
                if os.path.exists(val):
                    return None  # cookie jar file -> let curl handle it
                cookies.append(val)
            elif arg in {"-d", "--data", "--data-raw", "--data-binary"}:
                if arg in {"-d", "--data", "--data-binary"} and val.startswith("@"):
                    return None  # file payload -> let curl handle it
                data_parts.append(val)
            elif arg in {"-m", "--max-time"}:
                max_time = _parse_float(val)
                if max_time is None:
                    return None
            elif arg == "--connect-timeout":
                connect_timeout = _parse_float(val)
                if connect_timeout is None:
                    return None
            elif arg == "--max-redirs":
                parsed_redirs = _parse_int(val)
                if parsed_redirs is None:
                    return None
                max_redirects = parsed_redirs
            elif arg in {"-w", "--write-out"}:
                tokens = _KNOWN_WRITE_OUT_RE.findall(val)
                if any(tok not in _SUPPORTED_WRITE_OUT_KEYS for tok in tokens):
                    return None
                write_out = val
            elif arg in {"-o", "--output"}:
                if val != "/dev/null":
                    return None
                discard_body = True
            elif arg == "--max-filesize":
                max_filesize = _parse_int(val)
                if max_filesize is None:
                    return None
            continue

        # Any other flag (e.g. --resolve, -x/--proxy, -F, --cert, -v, -D, -c, --http3) -> fallback
        return None

    if not url:
        return None

    body_bytes: bytes | None = None
    if data_parts:
        body_bytes = "&".join(data_parts).encode("utf-8", errors="replace")

    if method is None:
        if head_only:
            method = "HEAD"
        elif body_bytes is not None:
            method = "POST"
        else:
            method = "GET"

    if cookies:
        headers.append(("Cookie", "; ".join(cookies)))
    if body_bytes is not None and not any(k.lower() == "content-type" for k, _ in headers):
        headers.append(("Content-Type", "application/x-www-form-urlencoded"))

    return PooledCurlSpec(
        url=url,
        method=method,
        headers=tuple(headers),
        body=body_bytes,
        verify_ssl=verify_ssl,
        include_headers=include_headers,
        head_only=head_only,
        follow_redirects=follow_redirects,
        max_redirects=max_redirects,
        discard_body=discard_body,
        write_out=write_out,
        max_time=max_time,
        connect_timeout=connect_timeout,
        max_filesize=max_filesize,
        cookies=tuple(cookies),
    )


def _client_for_loop(verify_ssl: bool) -> httpx.AsyncClient:
    loop = asyncio.get_running_loop()
    per_loop = _LOOP_CLIENTS.get(loop)
    if per_loop is None:
        per_loop = {}
        _LOOP_CLIENTS[loop] = per_loop
    client = per_loop.get(verify_ssl)
    if client is None or client.is_closed:
        client = httpx.AsyncClient(
            verify=verify_ssl,
            limits=httpx.Limits(
                max_connections=64,
                max_keepalive_connections=32,
                keepalive_expiry=30.0,
            ),
            trust_env=True,
        )
        per_loop[verify_ssl] = client
    return client


async def close_loop_clients() -> None:
    """Close pooled HTTP clients attached to the current event loop."""
    loop = asyncio.get_running_loop()
    per_loop = _LOOP_CLIENTS.pop(loop, None)
    if not per_loop:
        return
    for client in per_loop.values():
        if not client.is_closed:
            await client.aclose()


def _format_write_out(template: str, response: httpx.Response, elapsed: float) -> str:
    rendered = (
        template.replace("\\n", "\n")
        .replace("\\t", "\t")
        .replace("\\r", "\r")
    )
    redirect_url = ""
    if 300 <= response.status_code < 400:
        redirect_url = response.headers.get("location", "")
    values = {
        "http_code": f"{response.status_code:03d}",
        "url_effective": str(response.url),
        "size_download": str(len(response.content)),
        "time_total": f"{elapsed:.6f}",
        "redirect_url": redirect_url,
        "content_type": response.headers.get("content-type", ""),
    }
    return _KNOWN_WRITE_OUT_RE.sub(lambda m: values.get(m.group(1), ""), rendered)


def _format_headers_block(response: httpx.Response) -> str:
    version = response.http_version or "HTTP/1.1"
    reason = response.reason_phrase or ""
    status_line = f"{version} {response.status_code}" + (f" {reason}" if reason else "")
    lines = [status_line]
    for name, value in response.headers.multi_items():
        lines.append(f"{name}: {value}")
    return "\r\n".join(lines) + "\r\n\r\n"


async def execute_pooled_curl(spec: PooledCurlSpec, *, timeout: float) -> tuple[str, str, int]:
    """Execute a ``PooledCurlSpec`` via the per-loop keep-alive ``httpx.AsyncClient``."""
    client = _client_for_loop(spec.verify_ssl)
    effective_total = min(float(timeout), float(spec.max_time)) if spec.max_time else float(timeout)
    connect_to = min(effective_total, float(spec.connect_timeout)) if spec.connect_timeout else min(effective_total, 10.0)
    req_timeout = httpx.Timeout(effective_total, connect=connect_to)
    started = time.monotonic()

    try:
        response = await client.request(
            spec.method,
            spec.url,
            headers=list(spec.headers),
            content=spec.body,
            timeout=req_timeout,
            follow_redirects=spec.follow_redirects,
        )
    except httpx.TimeoutException:
        if spec.max_time is not None and spec.max_time < float(timeout):
            return "", f"curl: (28) Operation timed out after {spec.max_time}s", 28
        raise asyncio.TimeoutError()
    except httpx.ConnectError as exc:
        return "", f"curl: (7) Failed to connect: {exc}", 7
    except httpx.TooManyRedirects as exc:
        return "", f"curl: (47) Maximum redirects exceeded: {exc}", 47
    except httpx.HTTPError as exc:
        return "", f"curl: (56) HTTP transport error: {exc}", 56

    elapsed = max(0.0, time.monotonic() - started)

    if spec.max_filesize is not None and len(response.content) > spec.max_filesize:
        return "", f"curl: (63) Maximum file size exceeded ({len(response.content)} > {spec.max_filesize})", 63

    parts: list[str] = []
    if spec.include_headers or spec.head_only:
        for prior in response.history:
            parts.append(_format_headers_block(prior))
        parts.append(_format_headers_block(response))
    if not spec.head_only and not spec.discard_body:
        parts.append(response.content.decode("utf-8", errors="ignore"))
    if spec.write_out is not None:
        parts.append(_format_write_out(spec.write_out, response, elapsed))

    return "".join(parts), "", 0


__all__ = [
    "POOL_ENABLED_ENV",
    "PooledCurlSpec",
    "close_loop_clients",
    "execute_pooled_curl",
    "parse_simple_curl_cmd",
    "pooling_enabled",
]
