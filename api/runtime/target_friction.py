"""Which target hosts have pushed back on this worker process, and when.

A Scan runs its ready actions in parallel while the target answers normally, and serializes a
target's active and heavy discovery actions once the target pushes back (``scan.orchestrator``:
``TargetLanes``). The evidence it reads is the engine's own:

* ``throttled`` -- a ``429`` (or a ``403``/``503`` with ``Retry-After``) that set a
  ``TargetBackoff`` hold;
* ``banned`` -- a WAF ban ``TargetBackoff`` recognised (refused replays of served requests);
* ``pacing_slowed`` / ``pacing_paused`` -- ``target_pacing`` slowed or paused a tool attempt
  because the target's recent answers were degraded.

A run of unanswered requests (``TargetBackoff``'s silence hold) is not friction here: a
time-based payload that keeps a slow endpoint busy is not the target asking for less traffic.

Over cleartext HTTP the pinned tunnel reads every external tool's answers as they arrive and
records the friction live. Over HTTPS those answers are encrypted in the tunnel, so what records
friction for an HTTPS target is the engine's own requests (``capabilities.http``: baseline probes,
built-in verifiers, proofs), the pacing that reads their archived statuses, and, once a tool
attempt ends, the answers the tool itself recorded (sqlmap's and Dalfox's wire logs, the statuses
in ffuf's and httpx's output: ``target_backoff.observe_tool_answers``).

The record is this process's memory, keyed by host: the tunnels, the engine's HTTP client and
pacing all run in the worker process that runs the Scan's orchestrator. A Scan asks only about
what was recorded after it started (``seen_since``, by record sequence), so an earlier Scan's friction never switches a
later Scan. Two Scans of one host at the same time do see each other's friction: it is the same
host asking for less traffic.

A ``throttled`` or ``banned`` record seen live (``TargetBackoff`` holding the origin) also says
how long the target asked for: ``held_seconds`` / ``scan_hold`` report what is left of it, so a
Scan's queued actions wait it out before they start (``TargetLanes``) and a running external
tool is paused for it (``target_backoff.ToolPause``). Friction read afterwards from a tool's own
record of its answers (``target_backoff.observe_tool_answers``) names a kind but sets no hold:
the cooldown it describes may already be over.
"""
from __future__ import annotations

import asyncio

import ipaddress
import threading
import time
from typing import Any, Awaitable, Callable, Iterable
import urllib.parse

KINDS = frozenset({"throttled", "banned", "pacing_slowed", "pacing_paused"})
MAX_HOSTS = 4_096

# Guard shared process-local friction state across proxy threads and the asyncio event loop.
_lock = threading.RLock()
# host -> (sequence number of its latest record, kind). A sequence, not a clock: a Scan that
# starts after a record never inherits it, even within one clock tick.
_seen: dict[str, tuple[int, str]] = {}
_sequence = 0
# host -> the monotonic time its latest live hold (a 429's Retry-After, a WAF ban) ends.
_held_until: dict[str, float] = {}
# The kinds whose hold pauses a Scan's queued and running tool actions. A silence hold or a
# pacing slowdown is not one: a time-based payload keeps an endpoint busy without the target
# asking for less traffic, and pacing already acts between attempts.
HOLD_KINDS = frozenset({"throttled", "banned"})
SHARED_HOLD_KEY = "target_friction:hold:{host}"
_EXTEND_HOLD_LUA = (
    "local cur = redis.call('PTTL', KEYS[1]); "
    "local req = tonumber(ARGV[1]); "
    "if cur < req then redis.call('PSETEX', KEYS[1], req, ARGV[2]); return req end; "
    "return cur"
)
_clock: Callable[[], float] = time.monotonic
# Callables host -> seconds a live hold still has that no record carries (a ban's probation:
# ``TargetBackoff.held_for_host``).
_hold_sources: list[Callable[[str], float]] = []
_shared_redis: Any | None = None


def share_redis(client: Any | None) -> None:
    """Share live friction holds across sibling worker processes via Redis."""
    global _shared_redis
    if client is None:
        return
    with _lock:
        if _shared_redis is None:
            _shared_redis = client


def clear_shared_redis() -> None:
    """Detach any shared Redis client (tests)."""
    global _shared_redis
    with _lock:
        _shared_redis = None


def _address(text: str) -> str | None:
    """A bare or bracketed IP literal, normalised; None for anything else."""
    candidate = text[1:-1] if text.startswith("[") and text.endswith("]") else text
    try:
        return ipaddress.ip_address(candidate.split("%", 1)[0]).compressed
    except ValueError:
        return None


def host_of(value: str) -> str | None:
    """The lowercase host of an origin or URL (``scheme://host:port``), or a bare host.

    Idempotent on its own output: a bare IPv6 literal (``2001:db8::1``) is that address, not a
    host ``2001`` with a port.
    """
    text = str(value or "").strip()
    if not text:
        return None
    address = _address(text)
    if address is not None:
        return address
    authority = text.split("://", 1)[1] if "://" in text else text
    authority = authority.split("/", 1)[0].split("?", 1)[0].rsplit("@", 1)[-1]
    if not authority.startswith("[") and authority.count(":") > 1:
        # An unbracketed IPv6 origin as a tunnel writes it (``http://2001:db8::1:80``): an
        # origin always ends in its port.
        address = (
            _address(authority.rsplit(":", 1)[0]) if "://" in text else None
        ) or _address(authority)
        if address is not None:
            return address
    try:
        host = urllib.parse.urlsplit(text if "://" in text else f"//{text}").hostname
    except ValueError:
        return None
    host = (host or "").strip().lower().rstrip(".")
    if not host:
        return None
    return _address(host) or host


def note(origin: str, kind: str, *, hold_seconds: float | None = None) -> None:
    """Record that the target at ``origin`` pushed back with ``kind``.

    ``hold_seconds`` is how long a live ``throttled`` or ``banned`` hold lasts from now; while
    it lasts the host is held (``held_seconds``)."""
    global _sequence
    host = host_of(origin)
    if host is None or kind not in KINDS:
        return
    with _lock:
        if host not in _seen and len(_seen) >= MAX_HOSTS:
            _seen.pop(min(_seen, key=lambda item: _seen[item][0]))
            for stale in [item for item in _held_until if item not in _seen]:
                _held_until.pop(stale, None)
        _sequence += 1
        _seen[host] = (_sequence, kind)
        if kind in HOLD_KINDS and hold_seconds is not None and hold_seconds > 0:
            until = _clock() + float(hold_seconds)
            if until > _held_until.get(host, 0.0):
                _held_until[host] = until
            shared = _shared_redis
        else:
            shared = None
    if shared is not None and hold_seconds is not None and hold_seconds > 0:
        ms = max(1, int(float(hold_seconds) * 1000))
        try:
            if hasattr(shared, "eval"):
                shared.eval(_EXTEND_HOLD_LUA, 1, SHARED_HOLD_KEY.format(host=host), str(ms), kind)
            elif hasattr(shared, "psetex"):
                shared.psetex(SHARED_HOLD_KEY.format(host=host), ms, kind)
        except Exception:  # noqa: BLE001 - shared friction sync is best-effort
            pass


def held_seconds(hosts: Iterable[str]) -> float:
    """Seconds left of the longest live 429 or ban hold on any of ``hosts`` (0.0 when none),
    a ban's probation included (``register_hold_source``)."""
    now = _clock()
    normalized = [host for value in hosts if (host := host_of(value))]
    if not normalized:
        return 0.0
    with _lock:
        left = max((_held_until.get(host, 0.0) - now for host in normalized), default=0.0)
        sources = tuple(_hold_sources)
        shared = _shared_redis
    for host in normalized:
        if shared is not None:
            try:
                pttl = shared.pttl(SHARED_HOLD_KEY.format(host=host))
                if isinstance(pttl, (int, float)) and pttl > 0:
                    left = max(left, float(pttl) / 1000.0)
            except Exception:  # noqa: BLE001 - shared friction read is advisory
                pass
        for source in sources:
            try:
                left = max(left, float(source(host) or 0.0))
            except Exception:  # noqa: BLE001 - a hold source is advisory
                continue
    return max(0.0, left)


def register_hold_source(source: Callable[[str], float]) -> None:
    """Also count ``source(host)`` (seconds) as a live hold on ``host``."""
    with _lock:
        if source not in _hold_sources:
            _hold_sources.append(source)


def current_sequence() -> int:
    """The sequence number of the latest record; later records are strictly greater."""
    with _lock:
        return _sequence


def seen_since(hosts: Iterable[str], since: int) -> str | None:
    """The latest friction kind any of ``hosts`` showed after sequence ``since``, or None."""
    latest: tuple[int, str] | None = None
    with _lock:
        for value in hosts:
            host = host_of(value)
            record = _seen.get(host) if host else None
            if record is not None and record[0] > since and (latest is None or record[0] > latest[0]):
                latest = record
    return None if latest is None else latest[1]


def binding_hosts(target: Any) -> tuple[str, ...]:
    """Every host a target binding lets a Scan reach: its canonical host and its origins'."""
    values = (
        getattr(target, "canonical_host", None),
        *tuple(getattr(target, "allowed_origins", ()) or ()),
        *tuple(getattr(target, "inferred_origins", ()) or ()),
    )
    hosts: list[str] = []
    for value in values:
        host = host_of(str(value or ""))
        if host and host not in hosts:
            hosts.append(host)
    return tuple(hosts)


def scan_probe(
    hosts: Iterable[str], *, since: int | None = None,
) -> Callable[[Any], Awaitable[str | None]]:
    """The friction probe of one Scan (``TargetLanes``): what its hosts showed since it began.

    Created once when the Scan starts and shared by its continuation rounds, so ``since`` is
    the Scan's own start in this process: only records made after it count.
    """
    started = current_sequence() if since is None else int(since)
    frozen = tuple(hosts)

    async def probe(_action: Any) -> str | None:
        return seen_since(frozen, started)

    return probe


def scan_hold(hosts: Iterable[str]) -> Callable[[Any], Awaitable[float]]:
    """The hold probe of one Scan (``TargetLanes``): seconds left of its hosts' live hold."""
    frozen = tuple(hosts)

    async def hold(_action: Any) -> float:
        return await asyncio.to_thread(held_seconds, frozen)

    return hold


def clear() -> None:
    """Forget every record (tests)."""
    with _lock:
        _seen.clear()
        _held_until.clear()


__all__ = [
    "HOLD_KINDS", "KINDS", "SHARED_HOLD_KEY", "binding_hosts", "clear", "clear_shared_redis",
    "current_sequence", "held_seconds", "host_of", "note", "register_hold_source", "scan_hold",
    "scan_probe", "seen_since", "share_redis",
]
