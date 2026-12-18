"""Per-job SOCKS5 broker that preserves hostname semantics while pinning network egress."""

from __future__ import annotations

import asyncio
from collections import deque
import re
import contextlib
import hashlib
import hmac
import ipaddress
import secrets
import struct
from typing import Any, Awaitable, Callable, Iterable

from runtime import origin_pace
try:  # the worker image; a process without the scanner tools sends the probe unlabelled
    from scanner_tools import traffic_attribution as _traffic_attribution
except ModuleNotFoundError:  # pragma: no cover - package layout of host-side tests
    try:
        from scanner.scanner_tools import traffic_attribution as _traffic_attribution
    except ModuleNotFoundError:
        _traffic_attribution = None  # type: ignore[assignment]
from runtime.target_backoff import BACKOFF, ResponseReader
from runtime.target_bound_socket import FrozenTargetSocketFactory


_REQUEST_LINE = re.compile(rb"^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT) \S+ HTTP/1\.[01]$")
_MAX_HEADER_BYTES = 64 * 1024
# What one tunnel keeps of the cleartext request lines it relays, for the Scan's request archive.
# Past it the lines are counted, not kept, and the archive says how many it lacks.
MAX_TUNNEL_REQUEST_LINES = 5_000
_MAX_REQUEST_TARGET_CHARS = 2_048
_MAX_HOST_CHARS = 255
# Headers that say who sends a request. Their keyed tag (a key of this process's memory only)
# goes to the backoff under ``principal`` and is never exported with the request lines.
_IDENTITY_HEADER = re.compile(rb"authorization|cookie|token|api[-_]?key|session|auth")
_SENDER_TAG_KEY = secrets.token_bytes(32)
SENDER_KEY = "principal"
# Distinct destinations the tunnel refused, kept by name; any further ones are only counted.
MAX_REFUSED_DESTINATIONS = 16


class RequestCounter:
    """Count HTTP/1 requests in the bytes one client connection sends toward the target.

    Requests are counted only at message boundaries: a request line, then headers, then the body
    the headers frame (Content-Length or chunked), then the next request line. A request-shaped
    string inside a body or a header value is data, not a request -- nuclei's smuggling templates
    send exactly such payloads, and the first counter, which matched anywhere in the stream,
    turned one POST carrying 120 of them into 121 "requests", failed a 120-request hold on one real
    message, and charged the full hold. A count that can exceed the real number of messages is
    not a lower bound.

    Anything that is not well-formed HTTP/1 -- a TLS handshake, another protocol, malformed
    framing -- is unmeasurable: the counter keeps what it has already counted, which remains a
    true lower bound, sets ``measurable`` to False and never adds to the count again.
    """

    def __init__(self, on_request: Callable[[dict[str, Any]], None] | None = None) -> None:
        self.count = 0
        self.measurable = True
        self._buffer = b""
        self._state = "request_line"
        self._body_remaining = 0
        # Called once per counted request with its method and request target; the Host header
        # is added to the same mapping once the header block has been read.
        self._on_request = on_request
        self._current: dict[str, Any] | None = None

    def _fail(self) -> int:
        self.measurable = False
        self._state = "opaque"
        self._buffer = b""
        return 0

    def feed(self, chunk: bytes) -> int:
        """Consume bytes; return how many complete requests began in this chunk."""
        if self._state == "opaque":
            return 0
        self._buffer += chunk
        counted = 0
        while True:
            if self._state == "request_line":
                if not self._buffer:
                    return counted
                if b"\r\n" not in self._buffer:
                    if len(self._buffer) > 8192 or not _REQUEST_LINE.match(self._buffer.split(b"\r")[0] + b"") and not self._plausible_prefix():
                        self._fail()
                    return counted
                line, rest = self._buffer.split(b"\r\n", 1)
                if not _REQUEST_LINE.match(line):
                    self._fail()
                    return counted
                self.count += 1
                counted += 1
                self._buffer = rest
                self._state = "headers"
                if self._on_request is not None:
                    method, target, _version = line.split(b" ", 2)
                    self._current = {
                        "method": method.decode("ascii"),
                        "target": target[:_MAX_REQUEST_TARGET_CHARS].decode("latin-1"),
                    }
                    self._on_request(self._current)
            if self._state == "headers":
                idx = self._buffer.find(b"\r\n\r\n")
                if idx < 0:
                    if len(self._buffer) > _MAX_HEADER_BYTES:
                        self._fail()
                    return counted
                header_block, self._buffer = self._buffer[:idx], self._buffer[idx + 4:]
                length, chunked = 0, False
                identity: list[bytes] = []
                for raw in header_block.split(b"\r\n"):
                    name, sep, value = raw.partition(b":")
                    if not sep:
                        continue
                    key = name.strip().lower()
                    if _IDENTITY_HEADER.search(key):
                        identity.append(key + b":" + value.strip())
                    if key == b"content-length":
                        try:
                            length = int(value.strip())
                        except ValueError:
                            self._fail()
                            return counted
                    elif key == b"transfer-encoding" and b"chunked" in value.lower():
                        chunked = True
                    elif key == b"host" and self._current is not None and "host" not in self._current:
                        self._current["host"] = value.strip()[:_MAX_HOST_CHARS].decode("latin-1")
                if identity and self._current is not None:
                    # Who sent it, for the backoff's "served before, refused now" comparison: one
                    # account's 200 and another's 403 for the same request are not a ban.
                    self._current[SENDER_KEY] = hmac.new(
                        _SENDER_TAG_KEY, b"\n".join(sorted(identity)), hashlib.sha256).hexdigest()[:32]
                self._current = None
                if chunked:
                    self._state = "chunk_size"
                elif length > 0:
                    self._body_remaining = length
                    self._state = "body"
                else:
                    self._state = "request_line"
            if self._state == "body":
                take = min(self._body_remaining, len(self._buffer))
                self._buffer = self._buffer[take:]
                self._body_remaining -= take
                if self._body_remaining > 0:
                    return counted
                self._state = "request_line"
            if self._state == "chunk_size":
                if b"\r\n" not in self._buffer:
                    return counted
                size_line, rest = self._buffer.split(b"\r\n", 1)
                try:
                    size = int(size_line.split(b";", 1)[0].strip() or b"0", 16)
                except ValueError:
                    self._fail()
                    return counted
                if size == 0:
                    # trailer section ends with an empty line
                    idx = rest.find(b"\r\n")
                    if idx < 0:
                        return counted
                    self._buffer = rest[idx + 2:]
                    self._state = "request_line"
                    continue
                self._body_remaining = size + 2  # data plus its CRLF
                self._buffer = rest
                self._state = "chunk_data"
            if self._state == "chunk_data":
                take = min(self._body_remaining, len(self._buffer))
                self._buffer = self._buffer[take:]
                self._body_remaining -= take
                if self._body_remaining > 0:
                    return counted
                self._state = "chunk_size"

    def _plausible_prefix(self) -> bool:
        head = self._buffer[:8].upper()
        return any(head.startswith(m[: len(head)] if len(head) < len(m) else m) for m in
                   (b"GET ", b"POST ", b"PUT ", b"PATCH ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"TRACE ", b"CONNECT "))


class PinnedSocksProxy:
    """A minimal CONNECT-only SOCKS5 server bound to loopback.

    Clients address the original hostname, which preserves Host and TLS SNI. The broker never
    resolves that name: after validating the exact host and port, it connects to the frozen IP.
    """

    def __init__(
        self, *, hostname: str, pinned_address: str | None = None,
        pinned_addresses: Iterable[str] | None = None, port: int,
        max_connections: int | None = None,
        admit: Callable[[], Awaitable[None]] | None = None,
        scheme: str | None = None,
    ) -> None:
        self.hostname = str(hostname or "").strip().lower().rstrip(".")
        self.port = int(port)
        if not self.hostname:
            raise ValueError("pinned SOCKS proxy requires a hostname")
        if not 1 <= self.port <= 65535:
            raise ValueError("pinned SOCKS proxy requires a valid port")
        supplied = list(pinned_addresses or ())
        if pinned_address is not None:
            supplied.append(str(pinned_address))
        self.socket_factory = FrozenTargetSocketFactory(
            hostname=self.hostname,
            port=self.port,
            frozen_addresses=supplied,
        )
        self.pinned_addresses = self.socket_factory.addresses
        self.pinned_address = self.socket_factory.primary_address
        self.max_connections = (
            None if max_connections is None else max(1, int(max_connections))
        )
        self._server: asyncio.AbstractServer | None = None
        self._connections: set[asyncio.Task[Any]] = set()
        self.connection_attempts = 0
        self.connections_opened = 0
        self.http_requests_observed = 0
        self.wire_requests_measurable = True
        self.connections_rejected = 0
        self.upstream_connection_attempts = 0
        self.address_attempts = {
            address: 0 for address in self.socket_factory.connection_addresses
        }
        self.address_connections = {
            address: 0 for address in self.socket_factory.connection_addresses
        }
        self.bytes_to_target = 0
        self.bytes_from_target = 0
        # The archive's account of the tunnel: the cleartext request lines it relayed (an
        # encrypted connection has none to read), their methods, and the destinations it refused.
        self.request_lines: list[dict[str, Any]] = []
        self.request_lines_dropped = 0
        self.methods_observed: dict[str, int] = {}
        self.refused_destinations: dict[str, int] = {}
        self.refused_destinations_other = 0
        # A hostname target is reached by its hostname only; its address written as the host
        # is another origin (see _destination_allowed).
        self.address_literal_destinations_refused = 0
        # With a bound scheme the first bytes a client sends must be that scheme's: a TLS
        # record for https, plaintext for http. SOCKS carries no scheme, so the tunnel reads it:
        # an https origin's redirect to http on the same port is refused before a byte of it
        # reaches the target.
        self.scheme = str(scheme).lower() if scheme else None
        self.scheme_mismatch_refused = 0
        try:
            ipaddress.ip_address(self.hostname.strip("[]"))
            self._address_target = True
        except ValueError:
            self._address_target = False
        self.limit_exceeded = asyncio.Event()
        # A shared request gate (scan.sqli_concurrency.RequestRateGate): every connection to the
        # target waits for its start time, so the processes sharing one gate stay within its
        # aggregate rate. Tools that open one connection per request are paced per request.
        self._admit = admit
        self.admitted_connections = 0
        # The Hunt's aggregate rate at the target origin (runtime/origin_pace), captured from the
        # job that starts the proxy: every relayed request line waits for its token, and an
        # encrypted connection, whose requests cannot be read, takes one per connection.
        self._pace = origin_pace.current()
        self.paced_origin = f"{self.scheme or 'http'}://{self.hostname}:{self.port}"
        # The target's answers, read from cleartext responses (runtime/target_backoff): their
        # statuses, and the holds they set on the origin (a 429's Retry-After, a WAF ban), which
        # this tunnel waits out before it relays more.
        self._backoff = BACKOFF
        self.status_counts: dict[str, int] = {}
        self.holds: dict[str, int] = {}
        self.held_seconds = 0.0
        self.refused_after_lock = 0
        # A cleartext tunnel sends a banned origin's probe (runtime/target_backoff) when the
        # ban's hold ends: one replay of a request the target served, labelled as this run's.
        self._run_label = (
            _traffic_attribution.current_label() if _traffic_attribution is not None else None
        )
        self._stealth = (
            _traffic_attribution.is_stealth() if _traffic_attribution is not None else False
        )
        self._prober_token: int | None = None
        self.ban_probes = 0

    @property
    def proxy_url(self) -> str:
        if self._server is None or not self._server.sockets:
            raise RuntimeError("pinned SOCKS proxy is not running")
        port = int(self._server.sockets[0].getsockname()[1])
        return f"socks5://127.0.0.1:{port}"

    async def start(self) -> "PinnedSocksProxy":
        if self._server is None:
            self._server = await asyncio.start_server(self._accept, "127.0.0.1", 0)
        if self._prober_token is None and (self.scheme or "http") == "http":
            self._prober_token = self._backoff.register_prober(self.paced_origin, self.ban_probe)
        return self

    async def ban_probe(self, target: str) -> tuple[int, dict[bytes, bytes]] | None:
        """Send one ``GET target`` to the pinned target and read its status and headers; None
        when nothing answered. Only cleartext HTTP; the request carries no identity."""
        if not str(target).startswith("/") or any(ch in str(target) for ch in "\r\n "):
            return None
        host = self.hostname if self.port == 80 else f"{self.hostname}:{self.port}"
        if ":" in self.hostname and not self.hostname.startswith("["):
            host = f"[{self.hostname}]" if self.port == 80 else f"[{self.hostname}]:{self.port}"
        stealth = bool(
            _traffic_attribution is not None
            and not self._run_label
            and (self._stealth or _traffic_attribution.is_stealth())
        )
        user_agent = (
            _traffic_attribution.browser_user_agent()
            if stealth
            else "Mozilla/5.0 (compatible)"
        )
        extra = ""
        if stealth:
            accept = _traffic_attribution.STEALTH_BROWSER_HEADERS.get("Accept", "*/*")
            for name, value in _traffic_attribution.STEALTH_BROWSER_HEADERS.items():
                if name.lower() not in {"user-agent", "accept", "connection", "host"}:
                    extra += f"{name}: {value}\r\n"
        else:
            accept = "*/*"
            if _traffic_attribution is not None and self._run_label:
                # Labelled exactly as the run that opened the tunnel; a run that sends no label
                # (attribution off) sends none here either.
                user_agent = _traffic_attribution.with_user_agent(user_agent) or user_agent
                for name, value in _traffic_attribution.headers(self._run_label).items():
                    extra += f"{name}: {value}\r\n"
        request = (
            f"GET {target} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {user_agent}\r\n"
            f"Accept: {accept}\r\n{extra}Connection: close\r\n\r\n"
        ).encode("latin-1", "replace")
        for address in self.socket_factory.connection_addresses:
            try:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(address, self.port), 3.0)
            except (OSError, asyncio.TimeoutError):
                continue
            self.ban_probes += 1
            try:
                writer.write(request)
                await writer.drain()
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 8.0)
            except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
                return None
            finally:
                writer.close()
                with contextlib.suppress(OSError):
                    await writer.wait_closed()
            lines = head.split(b"\r\n")
            match = re.match(rb"^HTTP/1\.[01] (\d{3})", lines[0])
            if match is None:
                return None
            headers: dict[bytes, bytes] = {}
            for raw in lines[1:]:
                name, sep, value = raw.partition(b":")
                if sep:
                    headers[name.strip().lower()] = value.strip()
            return int(match.group(1)), headers
        return None

    async def close(self) -> None:
        if self._prober_token is not None:
            self._backoff.unregister_prober(self.paced_origin, self._prober_token)
            self._prober_token = None
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        tasks = list(self._connections)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def __aenter__(self) -> "PinnedSocksProxy":
        return await self.start()

    async def __aexit__(self, *_args: Any) -> None:
        await self.close()

    def _note_request(self, request: dict[str, Any]) -> None:
        method = str(request.get("method") or "")
        self.methods_observed[method] = self.methods_observed.get(method, 0) + 1
        if len(self.request_lines) < MAX_TUNNEL_REQUEST_LINES:
            self.request_lines.append(request)
        else:
            self.request_lines_dropped += 1

    def _note_response(self, status: int, headers: dict[bytes, bytes], request: dict | None) -> None:
        key = str(status)
        self.status_counts[key] = self.status_counts.get(key, 0) + 1
        if request is not None:
            request["status"] = status
        hold = self._backoff.observe(self.paced_origin, status, headers, request)
        if hold:
            self.holds[hold] = self.holds.get(hold, 0) + 1

    def _note_silence(self) -> None:
        hold = self._backoff.observe_silence(self.paced_origin)
        if hold:
            self.holds[hold] = self.holds.get(hold, 0) + 1

    async def _wait_hold(self) -> None:
        self.held_seconds += await self._backoff.wait(self.paced_origin)

    def _note_refused(self, destination: str, port: int) -> None:
        key = f"{str(destination)[:_MAX_HOST_CHARS]}:{int(port)}"
        if key in self.refused_destinations or len(self.refused_destinations) < MAX_REFUSED_DESTINATIONS:
            self.refused_destinations[key] = self.refused_destinations.get(key, 0) + 1
        else:
            self.refused_destinations_other += 1

    def tunnel_record(self, *, scheme: str) -> dict[str, Any]:
        """What crossed this tunnel, for the Scan's request archive.

        The tunnel admits one destination, so its host, port and the frozen addresses it
        connected to are the whole of where the tool's traffic went. Cleartext request lines
        are kept (bounded); an encrypted tunnel is ciphertext to the engine, so for it the
        record proves the destination and counts the bytes, but holds no request content.
        """
        return {
            "scheme": str(scheme or "").lower() or ("https" if self.port == 443 else "http"),
            "host": self.hostname,
            "port": self.port,
            "address_connections": {
                address: count for address, count in self.address_connections.items() if count
            },
            "connections_attempted": int(self.connection_attempts),
            "connections_opened": int(self.connections_opened),
            "connections_rejected": int(self.connections_rejected),
            "bytes_to_target": int(self.bytes_to_target),
            "bytes_from_target": int(self.bytes_from_target),
            "http_requests_observed": int(self.http_requests_observed),
            # False once any connection carried something other than cleartext HTTP/1 (TLS):
            # its requests are neither counted nor listed.
            "content_readable": bool(self.wire_requests_measurable),
            "methods_observed": dict(sorted(self.methods_observed.items())),
            "request_lines": [
                {name: value for name, value in item.items() if name != SENDER_KEY}
                for item in self.request_lines
            ],
            "request_lines_dropped": int(self.request_lines_dropped),
            "refused_destinations": [
                {"destination": key, "attempts": count}
                for key, count in sorted(self.refused_destinations.items())
            ],
            "refused_destinations_other": int(self.refused_destinations_other),
            "address_literal_destinations_refused": int(self.address_literal_destinations_refused),
            "scheme_mismatch_refused": int(self.scheme_mismatch_refused),
            # Statuses of the cleartext answers read, and the holds they set (runtime/target_backoff).
            "status_counts": dict(sorted(self.status_counts.items())),
            "holds": dict(sorted(self.holds.items())),
            "held_seconds": round(self.held_seconds, 1),
            "refused_after_lock": int(self.refused_after_lock),
        }

    def receipt(self) -> dict[str, Any]:
        """The tunnel record (``tunnel_record``) of this proxy's own scheme."""
        return self.tunnel_record(scheme="https" if self.port == 443 else "http")

    def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connection_attempts += 1
        task = asyncio.create_task(self._handle(reader, writer))
        self._connections.add(task)
        task.add_done_callback(self._connections.discard)

    async def _reply(self, writer: asyncio.StreamWriter, code: int) -> None:
        writer.write(bytes((5, code, 0, 1)) + b"\x00\x00\x00\x00\x00\x00")
        await writer.drain()

    async def _read_destination(self, reader: asyncio.StreamReader, atyp: int) -> str:
        if atyp == 1:
            return str(ipaddress.ip_address(await reader.readexactly(4)))
        if atyp == 4:
            return str(ipaddress.ip_address(await reader.readexactly(16)))
        if atyp == 3:
            length = (await reader.readexactly(1))[0]
            if not length:
                raise ValueError("empty SOCKS hostname")
            return (await reader.readexactly(length)).decode("ascii").lower().rstrip(".")
        raise ValueError("unsupported SOCKS address type")

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        upstream_writer: asyncio.StreamWriter | None = None
        try:
            version, method_count = await asyncio.wait_for(reader.readexactly(2), timeout=3)
            if version != 5 or not 1 <= method_count <= 32:
                return
            methods = await asyncio.wait_for(reader.readexactly(method_count), timeout=3)
            if 0 not in methods:
                writer.write(b"\x05\xff")
                await writer.drain()
                return
            writer.write(b"\x05\x00")
            await writer.drain()

            version, command, _reserved, atyp = await asyncio.wait_for(
                reader.readexactly(4), timeout=3,
            )
            if version != 5 or command != 1:
                await self._reply(writer, 7)
                return
            destination = await asyncio.wait_for(self._read_destination(reader, atyp), timeout=3)
            requested_port = struct.unpack("!H", await reader.readexactly(2))[0]
            # Every scanner on this path addresses the proxy by hostname (remote DNS), so for a
            # hostname target a request for its address can only be a redirect or a page
            # reference to that address as another origin, which would carry the session
            # headers browsers and tools add to every request: refused and counted.
            allowed_hosts = {self.hostname, *self.pinned_addresses} if self._address_target else {self.hostname}
            if destination not in allowed_hosts and destination in self.pinned_addresses:
                self.address_literal_destinations_refused += 1
            if destination not in allowed_hosts or requested_port != self.port:
                self._note_refused(destination, requested_port)
                await self._reply(writer, 2)
                return
            # A held origin (the target asked to wait, or banned us) gets no new connection.
            await self._wait_hold()
            if self._admit is not None:
                await self._admit()
                self.admitted_connections += 1
            candidate_addresses = (
                (destination,)
                if destination in self.pinned_addresses
                else self.socket_factory.connection_addresses
            )
            deadline = asyncio.get_running_loop().time() + 5.0
            connected_address = None
            for address in candidate_addresses:
                remaining = deadline - asyncio.get_running_loop().time()
                if remaining <= 0:
                    break
                # Local proxy probes and rejected SOCKS destinations send no target
                # traffic. Charge only frozen-target connection attempts, including
                # failed address fallbacks, before opening each upstream socket.
                if self.max_connections is not None and self.upstream_connection_attempts >= self.max_connections:
                    self.connections_rejected += 1
                    self.limit_exceeded.set()
                    await self._reply(writer, 1)
                    return
                self.upstream_connection_attempts += 1
                self.address_attempts[address] = self.address_attempts.get(address, 0) + 1
                try:
                    upstream_reader, upstream_writer = await asyncio.wait_for(
                        asyncio.open_connection(address, self.port),
                        timeout=min(2.0, remaining),
                    )
                except (OSError, asyncio.TimeoutError):
                    continue
                connected_address = address
                self.address_connections[address] = (
                    self.address_connections.get(address, 0) + 1
                )
                break
            if connected_address is None:
                self._note_silence()
                await self._reply(writer, 5)
                return
            self.connections_opened += 1
            await self._reply(writer, 0)

            sent: deque = deque()
            refuse = [False]

            def on_request(request: dict[str, Any]) -> None:
                self._note_request(request)
                sent.append(request)
                if self._backoff.is_locked(self.paced_origin, request):
                    refuse[0] = True

            answers = ResponseReader(sent, self._note_response)
            answered = [False]

            async def relay(
                source: asyncio.StreamReader,
                target: asyncio.StreamWriter,
                *,
                toward_target: bool,
            ) -> None:
                counter = RequestCounter(on_request=on_request if toward_target else None)
                paced_tls = [True]
                first = toward_target and self.scheme is not None
                try:
                    while chunk := await source.read(65536):
                        if toward_target and self._pace is not None and paced_tls[0] and chunk[:1] == b"\x16":
                            # A TLS connection's requests cannot be counted: one token for it.
                            paced_tls[0] = False
                            await self._pace.take(self.paced_origin, 1)
                        if first:
                            first = False
                            tls = chunk[:1] == b"\x16"
                            if tls != (self.scheme == "https"):
                                self.scheme_mismatch_refused += 1
                                with contextlib.suppress(OSError):
                                    writer.close()
                                return
                        if toward_target:
                            self.bytes_to_target += len(chunk)
                            started = counter.feed(chunk)
                            self.http_requests_observed += started
                            if not counter.measurable:
                                self.wire_requests_measurable = False
                            if refuse[0]:
                                # The target locked what this request would try again (423).
                                self.refused_after_lock += 1
                                with contextlib.suppress(OSError):
                                    writer.close()
                                return
                            if started or (not counter.measurable and self._backoff is not None
                                           and self.paced_origin and self._backoff.remaining(self.paced_origin) > 0):
                                await self._wait_hold()
                            if self._pace is not None and started:
                                await self._pace.take(self.paced_origin, started)
                        else:
                            self.bytes_from_target += len(chunk)
                            answered[0] = True
                            answers.feed(chunk)
                        target.write(chunk)
                        await target.drain()
                except (OSError, ConnectionError, asyncio.CancelledError):
                    pass
                finally:
                    with contextlib.suppress(OSError):
                        target.close()

            left = asyncio.create_task(
                relay(reader, upstream_writer, toward_target=True)
            )
            right = asyncio.create_task(
                relay(upstream_reader, writer, toward_target=False)
            )
            await asyncio.gather(left, right, return_exceptions=True)
            if sent and not answered[0]:
                # Plain HTTP requests went out and not one byte came back before the client gave up.
                self._note_silence()
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, UnicodeError, ValueError, OSError):
            pass
        finally:
            if upstream_writer is not None:
                upstream_writer.close()
                with contextlib.suppress(OSError):
                    await upstream_writer.wait_closed()
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()
