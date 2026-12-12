"""The target tells a scanner to wait; the pinned tunnel makes the scanner wait.

External scanners (nuclei, sqlmap, Dalfox, ffuf, katana) reach a target through the pinned SOCKS
proxy, and none of them honours a ``429 Too Many Requests`` with ``Retry-After``, nor notices that
a WAF has started refusing everything it sends. The Scan's adaptive pacing (``target_pacing``)
acts only between tool attempts, from the answers in the request archive -- and the tunnel's
archived request lines carried no status, so one tool attempt kept sending through a whole
cooldown. Measured in the finding zoo: 2,078 requests while the target said to wait, 2,316 while
a WAF ban was in force.

The tunnel now reads each cleartext HTTP/1 answer's status line (``ResponseReader``: it frames
responses the way ``RequestCounter`` frames requests, so a status-shaped string inside a body is
data) and pairs it with the request it answers. ``TargetBackoff`` turns those answers into a hold
on the origin, which every tunnel to that origin in this worker process observes before it relays
the next request or opens the next connection:

* ``429`` (or ``403``/``503`` with ``Retry-After``): hold for the ``Retry-After`` the target asked for
  (seconds or an HTTP date, at most ``MAX_HOLD_SECONDS``), or, without one, an exponential
  backoff from ``THROTTLE_BASE_SECONDS``.
* ``423 Locked``: the request locked something (an account after failed sign-ins). Further
  requests with that method and path are refused in the tunnel for ``LOCK_HOLD_SECONDS``: more
  sign-in attempts would only keep a real user locked out (nuclei's default-login templates try
  several passwords per account).
* A ban: ``BAN_REPLAY_REFUSALS`` ``403`` answers to replays of requests the origin had answered
  without one, with nothing served in between. Refusals across protected paths alone do not
  establish a ban: authorization tests expect them. A replay is the same request from the same sender: the same
  identity (``principal``: an opaque key the caller gives, anonymous distinct from every
  signed-in identity), method, whole request-target (query included) and, for a request with a
  body, the same body (``fingerprint``). So a 403 for another account reading an object the first
  account was served, for another query value on a served path, or for one attack payload a WAF
  blocks is that request's own answer and never a ban; a ban answers everything with 403,
  including requests it served before. Holds for a ban back off from ``BAN_BASE_SECONDS`` and
  double while the ban persists; ``BAN_DECAY_SECONDS`` after the last ban hold ended the count
  starts again. A ban's hold does not simply run out: the origin stays held until one probe (a
  replay of a request the target served, sent by a cleartext tunnel) is served; a refused probe
  holds it again for twice as long. Without a prober the first answer after the hold decides.
  Within ``BAN_DECAY_SECONDS`` of a ban, ``RECENT_BAN_STREAK`` 403s in a row with nothing else
  answered are the ban again: a target that banned once bans again as soon as it is sent what
  it blocks, and every answer of a ban is the same refusal.

An encrypted (TLS) tunnel's answers cannot be read, so they set no hold; such a tunnel still
waits out a hold set by readable traffic to the same origin. Holds are shared by every worker
through Redis (``share``; key ``scan:origin_hold:<origin>``, expiring with the hold), so a tool in
another worker container waits too; without Redis they hold this process only. Every
hold is counted in the tunnel record (``holds``), and the answers' statuses reach the archive,
where ``target_pacing`` sees them for the next attempt.

A tunnel hold stops the next request, not the tool: a tool kept sending into the hold, its
requests timed out at its own client while they waited, and its wall clock ran out during the
cooldown. A 429 or ban hold is therefore also recorded with its length in ``target_friction``,
where the Scan's queued actions wait it out before they start (``TargetLanes``) and the worker
pauses a running tool for it (``ToolPause``: the process tree is stopped, the time paused is not
tool time). Once an attempt ends, the answers the tool recorded itself (``observe_tool_answers``:
its wire log, the statuses in its output) are read by the same rules, so an HTTPS target whose
tool traffic the tunnel cannot read still switches the Scan's lanes when it pushed back.
"""
from __future__ import annotations

import asyncio
from collections import deque
from email.utils import parsedate_to_datetime
import hashlib
import re
import time
from typing import Any, Callable, Iterable, Mapping
import urllib.parse

from . import target_friction

MAX_HOLD_SECONDS = 120.0
THROTTLE_BASE_SECONDS = 5.0
BAN_BASE_SECONDS = 30.0
MAX_BAN_HOLD_SECONDS = 300.0
# When a cleartext prober can check a single GET without releasing scanner traffic, probe at
# 30 s, 60 s, 120 s, then every 60 s for longer bans, and remember the observed ban duration
# (capped at MAX_LEARNED_BAN_SECONDS) so later bans on the same origin wake right when the ban
# lifts instead of escalating into 240-300 s holds. Without a prober (HTTPS), the hold still
# doubles up to MAX_BAN_HOLD_SECONDS because releasing traffic itself is the probe.
BAN_PROBE_HOLD_SECONDS = (BAN_BASE_SECONDS, BAN_BASE_SECONDS, 60.0)
MAX_LEARNED_BAN_SECONDS = 120.0
# Replays of served requests that must be refused, with nothing served in between, before the
# origin is held: one 403 for one request is that request's answer (a rule that fired, a session
# that ended), not a ban.
BAN_REPLAY_REFUSALS = 2
# After this long without a ban the next one backs off from BAN_BASE_SECONDS again.
BAN_DECAY_SECONDS = 900.0
# A ban's hold does not simply run out. When it ends the origin is on probation: nothing is
# released until one probe -- a replay of a request the target served before, sent once by the
# tunnel that registered a prober (``register_prober``) -- is answered. Served: the origin is
# free. Refused (403): the ban is still on, so it is held again for twice as long (up to
# MAX_BAN_HOLD_SECONDS). While the probe is out every waiter keeps waiting PROBE_WAIT_SECONDS at
# a time. A probe that gets no answer is retried after PROBE_RETRY_SECONDS, at most
# MAX_PROBE_FAILURES times; then the origin is released (the tunnels still read every answer).
PROBE_WAIT_SECONDS = 1.0
PROBE_TIMEOUT_SECONDS = 10.0
PROBE_RETRY_SECONDS = 15.0
MAX_PROBE_FAILURES = 3
# Within BAN_DECAY_SECONDS of a ban this many 403s in a row, with nothing else answered in
# between, are the ban again: the target that banned once bans again as soon as it is sent
# what it blocks, and its ban answers every request alike. A target that only refuses some
# requests answers others in between; one never banned is never judged by this.
RECENT_BAN_STREAK = 4
# Before any ban has been observed on an origin, a streak of 403s across distinct scanner
# requests triggers a single confirmation GET of a previously-served anonymous path when a
# prober is available. If that probe gets 200 there is zero pause; if it gets 403 the ban is
# confirmed immediately instead of leaking 100+ blocked requests.
FIRST_BAN_PROBE_STREAK = 6
# Methods whose request is the request line alone; any other is a replay only when the caller
# says its body is the same (``fingerprint``).
_BODILESS_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
MAX_KNOWN_GOOD = 4_096
LOCK_HOLD_SECONDS = 900.0
# A target that stops answering (timeouts, refused or unanswered connections, nothing else in
# between) is held: an overloaded application gets room to recover, and a hung one is not sent
# minutes of requests that can only time out. Any answer clears the streak.
SILENT_STREAK = 5
SILENT_BASE_SECONDS = 15.0
SHARED_KEY = "scan:origin_hold:{origin}"
SHARED_CHECK_SECONDS = 1.0
# Extend the shared hold only when this one ends later (PTTL in ms; -2 missing, -1 no expiry).
_EXTEND = """
local left = redis.call('PTTL', KEYS[1])
if left < tonumber(ARGV[1]) then redis.call('SET', KEYS[1], ARGV[2], 'PX', ARGV[1]) end
return 1
"""
_STATUS_LINE = re.compile(rb"^HTTP/1\.[01] (\d{3})(?: .*)?$")
_MAX_HEADER_BYTES = 64 * 1024
# Retry-After is delta-seconds (ASCII digits) or an HTTP date (29 characters); a longer value is
# not one. A delta beyond a day reads as a day: every hold is capped far below it anyway.
_DELTA_SECONDS = re.compile(r"[0-9]+")
_MAX_RETRY_AFTER_CHARS = 64
_MAX_DELTA_DIGITS = 9
_MAX_RETRY_AFTER_SECONDS = 86_400.0
# A chunk-size line is a hex number and optional extensions; a longer one is not HTTP framing.
_MAX_CHUNK_SIZE_LINE_BYTES = 256


def retry_after_seconds(value: Any, *, now: float | None = None) -> float | None:
    """Seconds a ``Retry-After`` value asks for (delta-seconds or an HTTP date), or None.

    The value is the target's: only ASCII digits are delta-seconds (``str.isdigit`` also accepts
    other scripts' digits and superscripts, which ``int`` rejects), a delta longer than any hold
    reads as the longest one, and anything longer than an HTTP date is not a value at all."""
    text = str(value or "").strip()
    if not text or len(text) > _MAX_RETRY_AFTER_CHARS:
        return None
    if _DELTA_SECONDS.fullmatch(text):
        if len(text) > _MAX_DELTA_DIGITS:
            return _MAX_RETRY_AFTER_SECONDS
        return min(float(int(text)), _MAX_RETRY_AFTER_SECONDS)
    try:
        when = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if when is None:
        return None
    return max(0.0, when.timestamp() - (time.time() if now is None else now))


class ResponseReader:
    """Read the status of each HTTP/1 response in the bytes one connection receives.

    ``methods`` is the connection's queue of request methods, in the order they were sent (a
    HEAD response has no body). Anything not framed as HTTP/1 -- TLS, another protocol, a body
    delimited by the connection closing, an upgrade -- stops the reader; what it read stands.
    """

    def __init__(self, methods: deque, on_response: Callable[[int, dict[bytes, bytes], dict | None], None]) -> None:
        self._methods = methods
        self._on_response = on_response
        self._buffer = b""
        self._state = "status_line"
        self._remaining = 0
        self._status = 0
        self.readable = True

    def _stop(self) -> None:
        self.readable = False
        self._state = "opaque"
        self._buffer = b""

    def feed(self, chunk: bytes) -> None:
        if self._state == "opaque":
            return
        self._buffer += chunk
        while self._buffer:
            if self._state == "status_line":
                if b"\r\n" not in self._buffer:
                    if len(self._buffer) > 8192 or not b"HTTP/1.".startswith(self._buffer[:7]):
                        self._stop()
                    return
                line, rest = self._buffer.split(b"\r\n", 1)
                match = _STATUS_LINE.match(line)
                if not match:
                    return self._stop()
                self._status, self._buffer, self._state = int(match.group(1)), rest, "headers"
            if self._state == "headers":
                if self._buffer.startswith(b"\r\n"):  # no header fields at all
                    block, self._buffer = b"", self._buffer[2:]
                else:
                    idx = self._buffer.find(b"\r\n\r\n")
                    if idx < 0:
                        if len(self._buffer) > _MAX_HEADER_BYTES:
                            self._stop()
                        return
                    block, self._buffer = self._buffer[:idx], self._buffer[idx + 4:]
                headers: dict[bytes, bytes] = {}
                for raw in block.split(b"\r\n"):
                    name, sep, value = raw.partition(b":")
                    if sep:
                        headers[name.strip().lower()] = value.strip()
                status = self._status
                if 100 <= status < 200:
                    if status == 101:
                        return self._stop()
                    self._state = "status_line"
                    continue
                request = self._methods.popleft() if self._methods else None
                self._on_response(status, headers, request)
                method = str((request or {}).get("method") or "").upper()
                if method == "HEAD" or status in {204, 304}:
                    self._state = "status_line"
                    continue
                if b"chunked" in headers.get(b"transfer-encoding", b"").lower():
                    self._state = "chunk_size"
                    continue
                try:
                    length = int(headers[b"content-length"])
                except KeyError:
                    return self._stop()  # delimited by the connection closing
                except ValueError:
                    return self._stop()
                self._remaining, self._state = length, ("body" if length > 0 else "status_line")
                continue
            if self._state in {"body", "chunk_data"}:
                take = min(self._remaining, len(self._buffer))
                self._buffer, self._remaining = self._buffer[take:], self._remaining - take
                if self._remaining > 0:
                    return
                self._state = "status_line" if self._state == "body" else "chunk_size"
                continue
            if self._state == "chunk_size":
                end_of_line = self._buffer.find(b"\r\n", 0, _MAX_CHUNK_SIZE_LINE_BYTES + 2)
                if end_of_line < 0:
                    if len(self._buffer) > _MAX_CHUNK_SIZE_LINE_BYTES:
                        self._stop()  # no size line within the bound: never buffered further
                    return
                size_line, rest = self._buffer[:end_of_line], self._buffer[end_of_line + 2:]
                try:
                    size = int(size_line.split(b";", 1)[0].strip() or b"0", 16)
                except ValueError:
                    return self._stop()
                if size == 0:
                    idx = rest.find(b"\r\n")
                    if idx < 0:
                        return
                    if idx == 0:
                        self._buffer, self._state = rest[2:], "status_line"
                    else:  # trailers: skip to the blank line
                        end = rest.find(b"\r\n\r\n")
                        if end < 0:
                            if len(rest) > _MAX_HEADER_BYTES:
                                self._stop()
                            return
                        self._buffer, self._state = rest[end + 4:], "status_line"
                    continue
                self._remaining, self._buffer, self._state = size + 2, rest, "chunk_data"


class _Origin:
    __slots__ = ("until", "reason", "throttles", "bans", "known_good", "locked",
                 "silent", "outages", "replays_refused", "ban_until", "ban_started",
                 "ban_duration", "probation", "probing",
                 "probe_failures", "probe_holds", "probe_target", "refusal_streak")

    def __init__(self) -> None:
        self.until = 0.0
        self.reason = ""
        self.throttles = 0
        self.bans = 0
        # Requests the origin served: (sender identity, method, whole request-target, body print).
        self.known_good: set[tuple[str, str, str, str]] = set()
        self.locked: dict[tuple[str, str], float] = {}
        self.silent = 0
        self.outages = 0
        # Refusals of replays of served requests, since the origin last served anything.
        self.replays_refused: dict[tuple[str, str, str, str], int] = {}
        self.ban_until = 0.0
        self.ban_started = 0.0
        self.ban_duration = 0.0
        # Banned, and nothing has shown the ban is over since: see PROBE_WAIT_SECONDS.
        self.probation = False
        self.probing = False
        self.probe_failures = 0
        self.probe_holds = 0
        # Last known anonymous GET target preserved across ban pruning so probation can still probe
        # even when `/` itself was the request whose 403 replays proved the ban.
        self.probe_target: str | None = None
        # 403s in a row, nothing else answered in between (RECENT_BAN_STREAK).
        self.refusal_streak = 0


class TargetBackoff:
    """Holds per origin, set by the target's answers and observed by every tunnel to it."""

    def __init__(self, clock: Callable[[], float] = time.monotonic, *, lazy_store: bool = False,
                 live: bool = True) -> None:
        self._clock = clock
        # A live instance's holds are happening now and are recorded in target_friction; one
        # that reads a finished attempt's answers (``observe_tool_answers``) records nothing
        # itself: its caller records the strongest kind once, with no hold.
        self._live = live
        self._origins: dict[str, _Origin] = {}
        self._store: Any = None
        self._store_tried = not lazy_store
        self._shared: dict[str, tuple[float, float]] = {}  # origin -> (checked at, held until)
        # origin -> {token: (loop, prober)}: who can send a banned origin's probe.
        self._probers: dict[str, dict[int, tuple[Any, Callable[[str], Any]]]] = {}
        self._prober_tokens = 0
        self.probes_sent = 0

    def share(self, store: Any) -> None:
        """Share holds through this Redis client (the first one given is kept)."""
        if store is not None and self._store is None:
            self._store = store

    def _lazy_store(self) -> None:
        """A worker process that never called ``share`` (the engine's own HTTP client) connects
        to the workers' Redis by itself (``REDIS_URL``), once."""
        if self._store is not None or self._store_tried:
            return
        self._store_tried = True
        import os
        url = os.environ.get("REDIS_URL")
        if not url:
            return
        try:
            import redis  # type: ignore
            self._store = redis.from_url(url, socket_timeout=2, socket_connect_timeout=2)
        except Exception:  # noqa: BLE001 - holds stay process-local
            self._store = None

    def _publish(self, origin: str, seconds: float, reason: str) -> None:
        self._lazy_store()
        if self._store is None:
            return
        try:
            self._store.eval(_EXTEND, 1, SHARED_KEY.format(origin=origin), str(int(seconds * 1000)), reason)
        except Exception:  # noqa: BLE001 - the shared store failed: this process still holds
            pass

    def _shared_remaining(self, origin: str) -> float:
        self._lazy_store()
        if self._store is None:
            return 0.0
        now = self._clock()
        checked, until = self._shared.get(origin, (-1e9, 0.0))
        if now - checked >= SHARED_CHECK_SECONDS:
            try:
                left = int(self._store.pttl(SHARED_KEY.format(origin=origin)))
            except Exception:  # noqa: BLE001
                left = -2
            until = now + left / 1000.0 if left > 0 else 0.0
            self._shared[origin] = (now, until)
        return max(0.0, until - now)

    def _get(self, origin: str) -> _Origin:
        state = self._origins.get(origin)
        if state is None:
            state = self._origins[origin] = _Origin()
        return state

    def observe(self, origin: str, status: int, headers: dict[bytes, bytes], request: dict | None) -> str | None:
        """Account one answer; returns ``throttled`` or ``banned`` when it set a hold.

        ``request`` names what was answered: ``method``, ``target`` (the whole request-target,
        query included) and, when the caller knows them, ``principal`` (an opaque key for the
        identity that sent it; absent or empty is anonymous) and ``fingerprint`` (an opaque print
        of the request body). They decide what counts as a replay of a served request."""
        state = self._get(origin)
        state.silent, state.outages = 0, 0  # it answered
        method = str((request or {}).get("method") or "").upper()
        target = str((request or {}).get("target") or "")
        fingerprint = str((request or {}).get("fingerprint") or "")
        key = (str((request or {}).get("principal") or ""), method, target, fingerprint)
        # A request with a body is comparable only when the caller says what the body was.
        comparable = bool(target) and (method in _BODILESS_METHODS or bool(fingerprint))
        path = target.split("?", 1)[0]
        retry = retry_after_seconds(headers.get(b"retry-after", b"").decode("latin-1"))
        if status == 423 and target:
            state.locked[(method, path)] = self._clock() + LOCK_HOLD_SECONDS
            return "locked"
        if status == 429 or (status in {403, 503} and retry is not None):
            state.throttles += 1
            hold = retry if retry is not None else THROTTLE_BASE_SECONDS * 2 ** min(state.throttles - 1, 5)
            hold = min(MAX_HOLD_SECONDS, max(1.0, hold))
            self._hold(origin, state, hold, f"{status} from the target")
            if self._live:
                target_friction.note(origin, "throttled", hold_seconds=hold)
            return "throttled"
        now = self._clock()
        held = state.until > now
        if status == 403:
            if comparable and (key in state.known_good or key in state.replays_refused):
                state.replays_refused[key] = state.replays_refused.get(key, 0) + 1
            if not held:
                # Answers to requests sent before a hold began are not counted again.
                state.refusal_streak += 1
            if sum(state.replays_refused.values()) >= BAN_REPLAY_REFUSALS:
                return self._ban(origin, state, "403 for requests the target served before")
            if not held and state.probation and not self._prober(origin, state):
                # No probe can be sent: the first answer after the hold is the probe.
                return self._ban(origin, state, "403 again once the ban's hold ended")
            if (not held and state.bans and now - state.ban_until <= BAN_DECAY_SECONDS
                    and state.refusal_streak >= RECENT_BAN_STREAK):
                if self._prober(origin, state) is not None:
                    # Confirm with a single GET before committing to a full ban hold, so blocked
                    # attack payloads that did not actually trigger a ban cause zero pause.
                    state.refusal_streak = 0
                    state.probation = True
                    if self._start_probe(origin, state):
                        return None
                return self._ban(origin, state, f"{RECENT_BAN_STREAK} 403s in a row after a ban")
            if (not held and not state.bans
                    and state.refusal_streak >= FIRST_BAN_PROBE_STREAK
                    and self._prober(origin, state) is not None):
                state.refusal_streak = 0
                state.probation = True
                if not self._start_probe(origin, state):
                    state.probation = False
                return None
            return None
        state.refusal_streak = 0
        if status < 500:
            state.throttles = 0
            if status < 400:
                # It serves: whatever was refused before this was not a ban.
                state.replays_refused = {}
                if not held:
                    self._clear_ban_probation(state, now)
                if comparable and len(state.known_good) < MAX_KNOWN_GOOD:
                    state.known_good.add(key)
        return None

    @staticmethod
    def _clear_ban_probation(state: _Origin, now: float) -> None:
        if state.ban_started > 0.0:
            elapsed = max(BAN_BASE_SECONDS, now - state.ban_started)
            state.ban_duration = min(MAX_LEARNED_BAN_SECONDS, elapsed)
            state.ban_started = 0.0
        state.probation, state.probe_failures, state.probe_holds = False, 0, 0

    def _ban(self, origin: str, state: _Origin, reason: str) -> str:
        """Hold a banning origin; when a prober is registered, hold on the bounded
        ``BAN_PROBE_HOLD_SECONDS`` cadence (or the origin's learned ban duration on subsequent
        bans) so a single GET detects ban expiry promptly without releasing scanner traffic.
        Without a prober, a ban within ``BAN_DECAY_SECONDS`` doubles up to
        ``MAX_BAN_HOLD_SECONDS``."""
        now = self._clock()
        if state.bans and now - state.ban_until > BAN_DECAY_SECONDS:
            state.bans = 0  # a quiet period: the next ban starts from the base hold
            state.ban_duration = 0.0
        state.bans += 1
        candidate = self._probe_target(state)
        if candidate is not None:
            state.probe_target = candidate
        state.known_good.difference_update(state.replays_refused)
        state.replays_refused = {}
        state.refusal_streak = 0
        if state.ban_started <= 0.0:
            state.ban_started = now
            state.probe_holds = 0
        state.probation = True
        if self._prober(origin, state) is not None:
            if state.probe_holds == 0 and state.ban_duration > BAN_BASE_SECONDS:
                hold = state.ban_duration
            else:
                hold = BAN_PROBE_HOLD_SECONDS[min(state.probe_holds, len(BAN_PROBE_HOLD_SECONDS) - 1)]
            state.probe_holds += 1
        else:
            hold = min(MAX_BAN_HOLD_SECONDS, BAN_BASE_SECONDS * 2 ** min(state.bans - 1, 4))
        state.ban_until = max(state.ban_until, now + hold)
        self._hold(origin, state, hold, reason)
        if self._live:
            target_friction.note(origin, "banned", hold_seconds=hold)
        return "banned"

    # -- the probe that ends a ban --------------------------------------------------------------

    def register_prober(self, origin: str, prober: Callable[[str], Any]) -> int:
        """Let ``prober`` send a banned origin's probe: an async callable taking a request-target
        and returning ``(status, headers)`` or None (no answer). Called on this event loop; the
        returned token unregisters it (``unregister_prober``)."""
        self._prober_tokens += 1
        token = self._prober_tokens
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        self._probers.setdefault(origin, {})[token] = (loop, prober)
        return token

    def unregister_prober(self, origin: str, token: int) -> None:
        probers = self._probers.get(origin)
        if probers is not None:
            probers.pop(token, None)
            if not probers:
                self._probers.pop(origin, None)

    @staticmethod
    def _probe_target(state: _Origin) -> str | None:
        """The request-target of the lightest anonymous GET the origin served, ``/`` first."""
        targets = [key[2] for key in state.known_good if not key[0] and key[1] == "GET" and not key[3]]
        if targets:
            return "/" if "/" in targets else min(targets, key=lambda item: (len(item), item))
        return state.probe_target

    def _prober(self, origin: str, state: _Origin) -> tuple[Any, Callable[[str], Any], str] | None:
        probers = self._probers.get(origin)
        target = self._probe_target(state) if probers else None
        if not probers or target is None:
            return None
        loop, prober = probers[max(probers)]
        return loop, prober, target

    def _start_probe(self, origin: str, state: _Origin) -> bool:
        """Send the probe of an origin on probation (once at a time); False when none can be."""
        if state.probing:
            return True
        chosen = self._prober(origin, state)
        if chosen is None:
            return False
        loop, prober, target = chosen
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        target_loop = loop or running
        if target_loop is None or target_loop.is_closed():
            return False
        state.probing = True

        async def run() -> None:
            try:
                answer = await asyncio.wait_for(prober(target), PROBE_TIMEOUT_SECONDS)
            except asyncio.CancelledError:
                state.probing = False
                raise
            except Exception:  # noqa: BLE001 - an unanswered probe is retried
                answer = None
            self._resolve_probe(origin, state, answer, {"method": "GET", "target": target})

        try:
            if target_loop is not running:
                target_loop.call_soon_threadsafe(lambda: target_loop.create_task(run()))
            else:
                target_loop.create_task(run())
        except Exception:  # noqa: BLE001 - no loop to probe on: the first answer decides
            state.probing = False
            return False
        self.probes_sent += 1
        return True

    def _resolve_probe(self, origin: str, state: _Origin, answer: Any, request: dict) -> None:
        state.probing = False
        if not state.probation:
            return
        if answer is None:
            state.probe_failures += 1
            if state.probe_failures >= MAX_PROBE_FAILURES:
                state.ban_started = 0.0
                state.probation, state.probe_failures, state.probe_holds = False, 0, 0
            else:
                self._hold(origin, state, PROBE_RETRY_SECONDS, "the ban's probe got no answer")
            return
        status, headers = answer
        if int(status) == 403:
            self._ban(origin, state, "the ban's probe was refused")
            return
        self._clear_ban_probation(state, self._clock())
        self.observe(origin, int(status), dict(headers or {}), request)

    def observe_silence(self, origin: str) -> str | None:
        """Account one request the target never answered (a timeout, a connection it refused or
        left unanswered); returns ``unreachable`` when the streak set a hold."""
        state = self._get(origin)
        state.silent += 1
        if state.silent < SILENT_STREAK:
            return None
        state.silent = 0
        state.outages += 1
        hold = min(MAX_HOLD_SECONDS, SILENT_BASE_SECONDS * 2 ** min(state.outages - 1, 3))
        self._hold(origin, state, hold, f"{SILENT_STREAK} requests in a row got no answer")
        return "unreachable"

    def _hold(self, origin: str, state: _Origin, seconds: float, reason: str) -> None:
        until = self._clock() + seconds
        if until > state.until:
            state.until, state.reason = until, reason
        self._publish(origin, seconds, reason)

    def is_locked(self, origin: str, request: dict | None) -> bool:
        """Whether a request goes to a method and path the target answered 423 for."""
        state = self._origins.get(origin)
        if state is None or not state.locked:
            return False
        key = (str((request or {}).get("method") or "").upper(),
               str((request or {}).get("target") or "").split("?", 1)[0])
        until = state.locked.get(key)
        return until is not None and until > self._clock()

    def remaining(self, origin: str) -> float:
        state = self._origins.get(origin)
        local = max(0.0, state.until - self._clock()) if state else 0.0
        if local <= 0 and state is not None and state.probation and self._start_probe(origin, state):
            local = PROBE_WAIT_SECONDS  # the ban's probe is out: nothing else goes yet
        return max(local, self._shared_remaining(origin))

    def held_for_host(self, host: str) -> float:
        """Seconds this process holds any origin of ``host`` off, its ban probation included
        (``target_friction`` asks: the Scan's lanes and paused tools wait for the probe too)."""
        left = 0.0
        for origin, state in list(self._origins.items()):
            if target_friction.host_of(origin) != host:
                continue
            local = max(0.0, state.until - self._clock())
            if local <= 0 and state.probation and self._start_probe(origin, state):
                local = PROBE_WAIT_SECONDS
            left = max(left, local)
        return left

    def reason(self, origin: str) -> str:
        """Why the origin is held by this process's own observations ("" when it is not, or when
        only another worker's shared hold applies)."""
        state = self._origins.get(origin)
        return state.reason if state is not None and state.until > self._clock() else ""

    async def _remaining(self, origin: str) -> float:
        self._lazy_store()
        if self._store is None:
            return self.remaining(origin)
        return await asyncio.to_thread(self.remaining, origin)

    async def wait(self, origin: str, sleep: Callable[[float], Any] = asyncio.sleep, *,
                   max_seconds: float | None = None) -> float:
        """Wait while the origin is held (here or by another worker); returns the seconds waited.

        With ``max_seconds`` the wait never exceeds it: a caller that holds something with a
        deadline of its own (a capability action's reservation lease) checks ``wait_or_refuse``
        instead of waiting a long hold out."""
        waited = 0.0
        while (left := await self._remaining(origin)) > 0:
            step = min(left, 5.0)
            if max_seconds is not None:
                if waited >= max_seconds:
                    break
                step = min(step, max_seconds - waited)
            await sleep(step)
            waited += step
        return waited

    async def wait_or_refuse(self, origin: str, max_seconds: float,
                             sleep: Callable[[float], Any] = asyncio.sleep) -> float:
        """Wait out a hold of at most ``max_seconds``; returns 0 when the origin is then free, else
        the seconds the hold still has (nothing was waited for a hold longer than the bound: the
        caller reports it and sends nothing)."""
        left = await self._remaining(origin)
        if left <= 0:
            return 0.0
        if left > max_seconds:
            return left
        await self.wait(origin, sleep, max_seconds=max_seconds)
        return await self._remaining(origin)

    def reset(self) -> None:
        self._origins.clear()
        self._shared.clear()
        self._probers.clear()
        self._store = None
        self._store_tried = True  # a reset (tests) never connects by itself


BACKOFF = TargetBackoff(lazy_store=True)
# The Scan's lanes and paused tools see a ban's probation as a hold (target_friction).
target_friction.register_hold_source(BACKOFF.held_for_host)

# What one finished attempt's answers are read for, at most.
MAX_TOOL_ANSWERS = 5_000
_IDENTITY_HEADER = re.compile(r"authorization|cookie|token|api[-_]?key|session|auth", re.IGNORECASE)
_KIND_RANK = {"throttled": 1, "banned": 2}


def _answer_request(answer: Mapping[str, Any]) -> dict[str, str]:
    """``observe``'s request view of one recorded answer: method, request-target, and opaque
    prints of the sender identity and the body (never kept)."""
    url = str(answer.get("url") or "")
    try:
        parts = urllib.parse.urlsplit(url)
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "") if url else ""
    except ValueError:
        target = ""
    headers = answer.get("request_headers")
    identity = sorted(
        f"{name}:{value}".lower() for name, value in (
            headers.items() if isinstance(headers, Mapping) else ()
        ) if _IDENTITY_HEADER.search(str(name))
    )
    body = answer.get("request_body")
    return {
        "method": str(answer.get("method") or "").upper(),
        "target": target,
        "principal": hashlib.sha256("\n".join(identity).encode()).hexdigest() if identity else "",
        "fingerprint": hashlib.sha256(str(body).encode()).hexdigest() if body else "",
    }


def observe_tool_answers(origin: str, answers: Iterable[Mapping[str, Any]]) -> str | None:
    """Read the answers a finished tool attempt recorded itself, in the order it got them, by
    ``TargetBackoff``'s rules: a 429 (or a 403/503 with ``Retry-After``) is ``throttled``, 403s
    for replays of requests the target served before are ``banned``; any other refusal is not
    friction. The strongest kind found is recorded in ``target_friction`` (the Scan's lanes
    switch to one action at a time) and returned. No hold is set: the attempt is over and the
    cooldown it saw may be too.

    An answer is a mapping with ``status_code`` (or ``status``) and, when the tool logged them,
    ``method``, ``url``, ``request_headers``, ``request_body`` and ``response_headers``."""
    reader = TargetBackoff(lambda: 0.0, live=False)
    strongest: str | None = None
    for index, answer in enumerate(answers):
        if index >= MAX_TOOL_ANSWERS:
            break
        if not isinstance(answer, Mapping):
            continue
        try:
            status = int(answer.get("status_code") or answer.get("status") or 0)
        except (TypeError, ValueError):
            continue
        if not 100 <= status <= 599:
            continue
        raw_headers = answer.get("response_headers")
        headers = {
            str(name).strip().lower().encode("latin-1", "replace"):
                str(value).strip().encode("latin-1", "replace")
            for name, value in (raw_headers.items() if isinstance(raw_headers, Mapping) else ())
        }
        kind = reader.observe(origin, status, headers, _answer_request(answer))
        if kind in _KIND_RANK and _KIND_RANK[kind] > _KIND_RANK.get(strongest or "", 0):
            strongest = kind
    if strongest is not None:
        target_friction.note(origin, strongest)
    return strongest


# A tool is paused for one hold at most this long in all; past it the tunnel still holds each
# request, and the tool's own wall clock decides.
MAX_TOOL_PAUSE_SECONDS = 330.0


class ToolPause:
    """Pause a running external tool while its target holds the Scan off.

    ``poll`` is called from the tool's supervisor loop: while ``held()`` reports a live 429 or
    ban hold (``target_friction.held_seconds`` for the tool's host) it calls ``pause`` once (the
    worker stops the tool's process tree), and when the hold ends, or the tool has been paused
    ``max_pause_seconds`` in all, it calls ``resume``. ``paused_seconds`` is the time spent
    paused, which the supervisor adds to the tool's deadline and leaves out of its wall time.
    ``release`` resumes a paused tool (the supervisor calls it before it stops or reaps one).
    """

    def __init__(
        self,
        held: Callable[[], float],
        *,
        pause: Callable[[], Any],
        resume: Callable[[], Any],
        clock: Callable[[], float] = time.monotonic,
        max_pause_seconds: float = MAX_TOOL_PAUSE_SECONDS,
    ) -> None:
        self._held = held
        self._pause = pause
        self._resume = resume
        self._clock = clock
        self._max = float(max_pause_seconds)
        self._since: float | None = None
        self._total = 0.0
        self.pauses = 0

    @property
    def paused(self) -> bool:
        return self._since is not None

    @property
    def paused_seconds(self) -> float:
        return self._total + (self._clock() - self._since if self._since is not None else 0.0)

    def poll(self) -> bool:
        """Pause or resume for the hold as it stands now; returns whether the tool is paused."""
        return self._apply_hold(self._is_held())

    async def poll_async(self) -> bool:
        # The hold source can read Redis. Only the owning event loop may signal
        # the process, so cancellation cannot race a background pause signal.
        return self._apply_hold(await asyncio.to_thread(self._is_held))

    def _is_held(self) -> bool:
        try:
            return float(self._held() or 0.0) > 0.0
        except Exception:  # noqa: BLE001 - the hold is advisory: no answer, no pause
            return False

    def _apply_hold(self, held: bool) -> bool:
        if self._since is None:
            if held and self.paused_seconds < self._max:
                self._pause()
                self._since = self._clock()
                self.pauses += 1
        elif not held or self.paused_seconds >= self._max:
            self.release()
        return self._since is not None

    def release(self) -> None:
        if self._since is None:
            return
        self._total += self._clock() - self._since
        self._since = None
        self._resume()

    def receipt(self) -> dict[str, Any]:
        return {"pauses": self.pauses, "paused_seconds": round(self.paused_seconds, 1)}


__all__ = [
    "BACKOFF", "MAX_TOOL_PAUSE_SECONDS", "ResponseReader", "TargetBackoff", "ToolPause",
    "observe_tool_answers", "retry_after_seconds",
]
