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

The record is this process's memory, keyed by host: the tunnels, the engine's HTTP client and
pacing all run in the worker process that runs the Scan's orchestrator. A Scan asks only about
what happened since it started (``seen_since``), so an earlier Scan's friction never switches a
later Scan. Two Scans of one host at the same time do see each other's friction: it is the same
host asking for less traffic.
"""
from __future__ import annotations

import time
from typing import Any, Awaitable, Callable, Iterable
import urllib.parse

KINDS = frozenset({"throttled", "banned", "pacing_slowed", "pacing_paused"})
MAX_HOSTS = 4_096

_seen: dict[str, tuple[float, str]] = {}


def host_of(value: str) -> str | None:
    """The lowercase host of an origin or URL (``scheme://host:port``), or a bare host."""
    text = str(value or "").strip()
    if not text:
        return None
    try:
        host = urllib.parse.urlsplit(text if "://" in text else f"//{text}").hostname
    except ValueError:
        return None
    host = (host or "").strip().lower().rstrip(".")
    return host or None


def note(origin: str, kind: str, *, clock: Callable[[], float] = time.monotonic) -> None:
    """Record that the target at ``origin`` pushed back with ``kind``."""
    host = host_of(origin)
    if host is None or kind not in KINDS:
        return
    if host not in _seen and len(_seen) >= MAX_HOSTS:
        _seen.pop(min(_seen, key=lambda item: _seen[item][0]))
    _seen[host] = (clock(), kind)


def seen_since(hosts: Iterable[str], since: float) -> str | None:
    """The latest friction kind any of ``hosts`` showed at or after ``since``, or None."""
    latest: tuple[float, str] | None = None
    for value in hosts:
        host = host_of(value)
        record = _seen.get(host) if host else None
        if record is not None and record[0] >= since and (latest is None or record[0] > latest[0]):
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
    hosts: Iterable[str], *, since: float | None = None,
) -> Callable[[Any], Awaitable[str | None]]:
    """The friction probe of one Scan (``TargetLanes``): what its hosts showed since it began.

    Created once when the Scan starts and shared by its continuation rounds, so ``since`` is
    the Scan's own start in this process.
    """
    started = time.monotonic() if since is None else float(since)
    frozen = tuple(hosts)

    async def probe(_action: Any) -> str | None:
        return seen_since(frozen, started)

    return probe


def clear() -> None:
    """Forget every record (tests)."""
    _seen.clear()


__all__ = ["KINDS", "binding_hosts", "clear", "host_of", "note", "scan_probe", "seen_since"]
