"""SEP-3415 MCP Events (``io.modelcontextprotocol/events``) over ShakerScan REST reads.

Exposes metadata-only, secret-free lifecycle events for long-running Scans and Hunts so MCP
clients such as OpenCode can subscribe to state transitions instead of polling in a loop:

- ``scan.settled``: emitted once when a deterministic Scan reaches a terminal status.
- ``hunt.permission_decided``: emitted when a Hunt permission request leaves ``pending``.
- ``hunt.action_settled``: emitted when a Hunt action settles.
- ``hunt.sweep_completed``: emitted once when a Hunt's engine sweep and in-flight actions finish.

Security invariants:
- No scanner or database imports; uses the existing authenticated ``ArsenalClient``.
- Never exposed in public posture-check mode (``PublicClient``).
- Payloads carry only closed-set IDs, statuses, booleans, and numeric counters: never target URLs,
  HTTP bodies, headers, error prose, credentials, or operator free text.
- Subscribing grants no Scan, Hunt, approval, scope, or budget authority.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import threading
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping, NamedTuple

EVENTS_EXTENSION = "io.modelcontextprotocol/events"
SUBSCRIPTION_ID_META = "io.modelcontextprotocol/subscriptionId"
PROTOCOL_VERSION_META = "io.modelcontextprotocol/protocolVersion"
SERVER_INFO_META = "io.modelcontextprotocol/serverInfo"
MODERN_PROTOCOL_VERSION = "2026-07-28"

DEFAULT_HEARTBEAT_MS = 15_000
MIN_HEARTBEAT_MS = 1_000
MAX_HEARTBEAT_MS = 60_000
DEFAULT_POLL_INTERVAL_SECONDS = 2.0
ACTIVITY_WAIT_SECONDS = 5
MAX_STREAM_SECONDS = 43_200.0
# A full upstream cursor plus 64 compact delivery markers and JSON/base64 framing.
MAX_ACTIVITY_CURSOR_CHARS = 8_192
MAX_CURSOR_CHARS = 16_384
MAX_SEEN_IDS = 64
MAX_POLL_LIMIT = 50
MAX_CONCURRENT_STREAMS = 16

ERR_INVALID_PARAMS = -32602
ERR_METHOD_NOT_FOUND = -32601
ERR_UNKNOWN_EVENT = -32023
ERR_INVALID_CURSOR = -32024
ERR_INTERNAL = -32603

_UUID_PATTERN = r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
_UUID_RE = re.compile(_UUID_PATTERN)
_PLAIN_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")

_TERMINAL_SCAN_STATUSES = frozenset({"completed", "failed", "cancelled"})
_TERMINAL_HUNT_STATUSES = frozenset({"completed", "failed", "cancelled"})
_SETTLED_ACTION_STATUSES = frozenset({"completed", "partial", "failed", "blocked", "cancelled"})
_DECIDED_PERMISSION_STATUSES = frozenset({"granted", "approved", "denied", "expired", "withdrawn", "revoked"})

_UUID_SCHEMA: dict[str, Any] = {"type": "string", "pattern": _UUID_PATTERN}

EVENT_CATALOG: tuple[dict[str, Any], ...] = (
    {
        "name": "scan.settled",
        "description": (
            "Emitted once when a deterministic Scan reaches a terminal status (completed, failed, "
            "or cancelled). Metadata only; read findings and full reports with shakerscan_scans "
            "or shakerscan_findings."
        ),
        "delivery": ["push", "poll"],
        "inputSchema": {
            "type": "object",
            "properties": {
                "scan_id": _UUID_SCHEMA,
            },
            "required": ["scan_id"],
            "additionalProperties": False,
        },
        "payloadSchema": {
            "type": "object",
            "properties": {
                "scan_id": {"type": "string"},
                "status": {"type": "string", "enum": ["completed", "failed", "cancelled"]},
                "grade": {"type": ["string", "null"]},
                "grade_reliable": {"type": ["boolean", "null"]},
                "assurance_band": {"type": ["string", "null"]},
                "risk_assessment_state": {"type": ["string", "null"]},
                "application_observed": {"type": ["boolean", "null"]},
                "finding_count": {"type": ["integer", "null"]},
                "degraded": {"type": ["boolean", "null"]},
            },
            "required": ["scan_id", "status"],
            "additionalProperties": False,
        },
    },
    {
        "name": "hunt.permission_decided",
        "description": (
            "Emitted when a Hunt permission request leaves pending status (granted, denied, "
            "expired, or withdrawn). Metadata only; never grants or changes authority."
        ),
        "delivery": ["push", "poll"],
        "inputSchema": {
            "type": "object",
            "properties": {
                "hunt_id": _UUID_SCHEMA,
                "request_id": _UUID_SCHEMA,
            },
            "required": ["hunt_id"],
            "additionalProperties": False,
        },
        "payloadSchema": {
            "type": "object",
            "properties": {
                "hunt_id": {"type": "string"},
                "request_id": {"type": "string"},
                "kind": {"type": ["string", "null"]},
                "status": {"type": "string"},
            },
            "required": ["hunt_id", "request_id", "status"],
            "additionalProperties": False,
        },
    },
    {
        "name": "hunt.action_settled",
        "description": (
            "Emitted when a Hunt action settles (completed, partial, failed, blocked, or "
            "cancelled). Metadata only; collect or read results with shakerscan_hunt_capability "
            "or shakerscan_hunt_query."
        ),
        "delivery": ["push", "poll"],
        "inputSchema": {
            "type": "object",
            "properties": {
                "hunt_id": _UUID_SCHEMA,
                "action_id": _UUID_SCHEMA,
            },
            "required": ["hunt_id"],
            "additionalProperties": False,
        },
        "payloadSchema": {
            "type": "object",
            "properties": {
                "hunt_id": {"type": "string"},
                "action_id": {"type": "string"},
                "capability": {"type": "string"},
                "status": {"type": "string"},
                "in_flight_actions": {"type": ["integer", "null"]},
            },
            "required": ["hunt_id", "action_id", "capability", "status"],
            "additionalProperties": False,
        },
    },
    {
        "name": "hunt.sweep_completed",
        "description": (
            "Emitted once when a Hunt's background engine sweep and in-flight actions finish or "
            "the Hunt reaches a terminal state. Metadata only; inspect coverage with "
            "shakerscan_hunts action=coverage."
        ),
        "delivery": ["push", "poll"],
        "inputSchema": {
            "type": "object",
            "properties": {
                "hunt_id": _UUID_SCHEMA,
            },
            "required": ["hunt_id"],
            "additionalProperties": False,
        },
        "payloadSchema": {
            "type": "object",
            "properties": {
                "hunt_id": {"type": "string"},
                "status": {"type": "string"},
                "sweep_running": {"type": "boolean"},
                "in_flight_actions": {"type": "integer"},
                "pairs_open": {"type": ["integer", "null"]},
            },
            "required": ["hunt_id", "status", "sweep_running", "in_flight_actions"],
            "additionalProperties": False,
        },
    },
)

EVENT_BY_NAME: dict[str, dict[str, Any]] = {item["name"]: item for item in EVENT_CATALOG}


def _event_time(value: Any) -> datetime | None:
    try:
        stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return stamp.astimezone(timezone.utc) if stamp.tzinfo else None
    except (ValueError, OverflowError):
        return None


def _safe_token(value: Any, *, allow_none: bool = True) -> str | None:
    if value is None:
        return None if allow_none else "unknown"
    text = str(value).strip()
    if _PLAIN_TOKEN_RE.fullmatch(text):
        return text
    return None if allow_none else "unknown"


def _safe_bool(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def _safe_int(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return None


def _args_digest(event_name: str, arguments: Mapping[str, Any]) -> str:
    raw = json.dumps({"n": event_name, "a": arguments}, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()[:16]


def _marker(event_id: str) -> str:
    # Deduplication only. The full occurrence ID is still delivered on the wire.
    return hashlib.sha256(event_id.encode()).hexdigest()[:32]


def encode_cursor(
    event_name: str,
    arguments: Mapping[str, Any],
    seen: list[str],
    *,
    activity_cursor: str | None = None,
) -> str:
    payload: dict[str, Any] = {
        "v": 2,
        "k": _args_digest(event_name, arguments),
        "s": list(seen[-MAX_SEEN_IDS:]),
    }
    if activity_cursor:
        payload["a"] = activity_cursor
    raw = json.dumps(payload, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_cursor(
    cursor: Any,
    event_name: str,
    arguments: Mapping[str, Any],
    error_type: type[Exception],
) -> tuple[list[str], str | None]:
    if cursor is None:
        return [], None
    if not isinstance(cursor, str) or not cursor or len(cursor) > MAX_CURSOR_CHARS:
        raise error_type(ERR_INVALID_CURSOR, "Invalid MCP event cursor")
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded))
    except (ValueError, TypeError):
        raise error_type(ERR_INVALID_CURSOR, "Invalid MCP event cursor") from None
    if not isinstance(data, dict) or data.get("v") not in (1, 2):
        raise error_type(ERR_INVALID_CURSOR, "Unsupported MCP event cursor version")
    if data.get("k") != _args_digest(event_name, arguments):
        raise error_type(ERR_INVALID_PARAMS, "Event cursor does not match this event subscription")
    raw_seen = data.get("s")
    if not isinstance(raw_seen, list) or len(raw_seen) > MAX_SEEN_IDS or not all(
        isinstance(item, str) and len(item) <= 256 for item in raw_seen
    ):
        raise error_type(ERR_INVALID_CURSOR, "Malformed MCP event cursor state")
    if data["v"] == 1:
        raw_seen = [_marker(item) for item in raw_seen]
    elif not all(re.fullmatch(r"[0-9a-f]{32}", item) for item in raw_seen):
        raise error_type(ERR_INVALID_CURSOR, "Malformed MCP event delivery marker")
    activity_cursor = data.get("a")
    if activity_cursor is not None and not _valid_activity_cursor(activity_cursor):
        raise error_type(ERR_INVALID_CURSOR, "Malformed MCP event activity cursor")
    return list(raw_seen[-MAX_SEEN_IDS:]), activity_cursor


def _valid_activity_cursor(value: Any) -> bool:
    return (isinstance(value, str) and 0 < len(value) <= MAX_ACTIVITY_CURSOR_CHARS
            and re.fullmatch(r"[A-Za-z0-9_=-]+", value) is not None)


def validate_event_request(
    name: Any,
    arguments: Any,
    error_type: type[Exception],
) -> tuple[str, dict[str, str]]:
    if not isinstance(name, str) or name not in EVENT_BY_NAME:
        raise error_type(ERR_UNKNOWN_EVENT, f"Unknown MCP event type: {name!r}")
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, Mapping):
        raise error_type(ERR_INVALID_PARAMS, f"Arguments for {name} must be a JSON object")
    schema = EVENT_BY_NAME[name]["inputSchema"]
    props = schema["properties"]
    required = schema["required"]
    unknown = set(arguments) - set(props)
    if unknown:
        raise error_type(ERR_INVALID_PARAMS, f"Unsupported arguments for {name}: {', '.join(sorted(unknown))}")
    validated: dict[str, str] = {}
    for key in required:
        if key not in arguments:
            raise error_type(ERR_INVALID_PARAMS, f"{name} requires {key}")
    for key, value in arguments.items():
        if not isinstance(value, str) or not _UUID_RE.fullmatch(value):
            raise error_type(ERR_INVALID_PARAMS, f"{name}.{key} must be a UUID")
        validated[key] = value.lower()
    return name, validated


def _seg(value: str) -> str:
    return urllib.parse.quote(value, safe="")


def _http_status(exc: Exception) -> int | None:
    status = getattr(exc, "http_status", None)
    if type(status) is int:
        return status
    data = getattr(exc, "data", None)
    if isinstance(data, Mapping):
        status = data.get("http_status")
        if isinstance(status, int):
            return status
    return None


def _is_fatal_upstream(exc: Exception) -> bool:
    status = _http_status(exc)
    return status is not None and 400 <= status < 500 and status not in {408, 425, 429}


def _scan_settled_payload(scan_id: str, row: Mapping[str, Any]) -> dict[str, Any] | None:
    status = _safe_token(row.get("status"))
    if status not in _TERMINAL_SCAN_STATUSES:
        return None
    finding_count = _safe_int(row.get("finding_count"))
    if finding_count is None:
        finding_count = _safe_int(row.get("findings_count"))
    if finding_count is None:
        finding_count = _safe_int(row.get("findings_total"))
    return {
        "scan_id": scan_id,
        "status": status,
        "grade": row["grade"] if re.fullmatch(r"[ABCDF]\*?", str(row.get("grade") or "")) else None,
        "grade_reliable": _safe_bool(row.get("grade_reliable")),
        "assurance_band": _safe_token(row.get("assurance_band")),
        "risk_assessment_state": _safe_token(row.get("risk_assessment_state")),
        "application_observed": _safe_bool(row.get("application_observed")),
        "finding_count": finding_count,
        "degraded": _safe_bool(row.get("degraded")),
    }


def _permission_payload(hunt_id: str, row: Mapping[str, Any]) -> tuple[str, dict[str, Any]] | None:
    request_id = str(row.get("request_id") or row.get("id") or "").strip()
    status = _safe_token(row.get("status"))
    if not request_id or not status or status == "pending":
        return None
    if status not in _DECIDED_PERMISSION_STATUSES:
        return None
    event_id = f"perm:{hunt_id}:{request_id}:{status}"
    return event_id, {
        "hunt_id": hunt_id,
        "request_id": request_id,
        "kind": _safe_token(row.get("kind")),
        "status": status,
    }


def _action_payload(
    hunt_id: str,
    row: Mapping[str, Any],
    *,
    in_flight_actions: int | None,
) -> tuple[str, dict[str, Any]] | None:
    action_id = str(row.get("action_id") or row.get("id") or "").strip()
    capability = _safe_token(row.get("capability") or row.get("capability_name"))
    status = _safe_token(row.get("status"))
    if not action_id or not capability or status not in _SETTLED_ACTION_STATUSES:
        return None
    event_id = f"act:{hunt_id}:{action_id}:{status}"
    return event_id, {
        "hunt_id": hunt_id,
        "action_id": action_id,
        "capability": capability,
        "status": status,
        "in_flight_actions": in_flight_actions,
    }


class _Batch(NamedTuple):
    events: list[tuple[str, dict[str, Any], datetime | None]]
    cursor: str | None = None
    done: bool = False
    more: bool = False


class EventManager:
    """Manages SEP-3415 event listing, polling, and streaming over an ``ArsenalClient``."""

    def __init__(
        self,
        client: Any,
        *,
        error_type: type[Exception],
        heartbeat_ms: int = DEFAULT_HEARTBEAT_MS,
        poll_interval_seconds: float = DEFAULT_POLL_INTERVAL_SECONDS,
        activity_wait_seconds: int = ACTIVITY_WAIT_SECONDS,
        max_stream_seconds: float = MAX_STREAM_SECONDS,
    ) -> None:
        self.client = client
        self.error_type = error_type
        self.heartbeat_ms = max(MIN_HEARTBEAT_MS, min(MAX_HEARTBEAT_MS, int(heartbeat_ms)))
        self.poll_interval_seconds = max(0.05, float(poll_interval_seconds))
        self.activity_wait_seconds = max(0, min(15, int(activity_wait_seconds)))
        self.max_stream_seconds = max(1.0, float(max_stream_seconds))
        self._lock = threading.Lock()
        self._active: dict[str | int, threading.Event] = {}
        self._prepared: dict[str | int, threading.Event] = {}
        self._closed = False
        self._action_filter_supported = True

    def list_events(self, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        if params and params.get("cursor") is not None:
            raise self.error_type(ERR_INVALID_CURSOR, "Unknown pagination cursor for events/list")
        return {"events": [dict(item) for item in EVENT_CATALOG]}

    def prepare_stream(self, request_id: Any) -> None:
        if type(request_id) not in (str, int):
            return
        with self._lock:
            if self._closed or request_id in self._active or request_id in self._prepared:
                return
            self._prepared[request_id] = threading.Event()

    def release_prepared_stream(self, request_id: Any) -> None:
        if type(request_id) not in (str, int):
            return
        with self._lock:
            self._prepared.pop(request_id, None)

    def cancel(self, request_id: Any) -> bool:
        if type(request_id) not in (str, int):
            return False
        with self._lock:
            flag = self._active.get(request_id) or self._prepared.get(request_id)
        if flag is not None:
            flag.set()
            return True
        return False

    def close(self) -> None:
        with self._lock:
            self._closed = True
            flags = [*self._active.values(), *self._prepared.values()]
        for flag in flags:
            flag.set()

    def _replay_floor(self, params: Mapping[str, Any]) -> datetime | None:
        if "maxAgeMs" not in params:
            return None
        age = params["maxAgeMs"]
        if type(age) is not int or age < 0:
            raise self.error_type(ERR_INVALID_PARAMS, "maxAgeMs must be a non-negative integer")
        if params.get("cursor") is None:
            return None
        try:
            return datetime.now(timezone.utc) - timedelta(milliseconds=age)
        except OverflowError:
            return datetime.min.replace(tzinfo=timezone.utc)

    def _read(
        self, name: str, arguments: Mapping[str, str], cursor: str | None, *,
        limit: int, wait_seconds: int, streaming: bool = False, floor: datetime | None = None,
        cancel_flag: threading.Event | None = None,
    ) -> tuple[dict[str, Any], bool]:
        seen, before = decode_cursor(cursor, name, arguments, self.error_type)
        if seen and ("action_id" in arguments or name == "hunt.sweep_completed"):
            # These subscriptions have exactly one occurrence. Honor older
            # sweep markers too, which included the Hunt's mutable status.
            batch = _Batch([], before, done=True)
        else:
            batch = self._collect(name, arguments, before, wait_seconds=wait_seconds, cancel_flag=cancel_flag)
        # Activity reports acknowledge the entire upstream page. Until the last
        # occurrence is delivered, replay from the page's starting position and
        # suppress only IDs the client has already received. This also makes a
        # disconnect between two notifications equivalent to a partial poll.
        pending = []
        known = set(seen)
        truncated = False
        for event_id, data, stamp in batch.events:
            marker = _marker(event_id)
            if marker not in known:
                known.add(marker)
                # An active Hunt can finish a sweep without a completion time.
                # Use detection time below unless the source proves it expired.
                if floor is not None and stamp is not None and stamp < floor:
                    truncated = True
                    seen.append(marker)
                else:
                    pending.append((event_id, data, marker, stamp))
        if truncated:
            # Report the gap before delivering anything. Re-read a mixed page
            # from its start, acknowledging only the discarded occurrences.
            return {
                "events": [], "truncated": True, "hasMore": bool(pending) or batch.more,
                "cursor": encode_cursor(name, arguments, seen, activity_cursor=before if pending else batch.cursor),
                "nextPollMs": int(self.poll_interval_seconds * 1000),
            }, batch.done and not pending
        out = []
        for index, (event_id, data, marker, stamp) in enumerate(pending[:limit]):
            seen.append(marker)
            occurrence = {
                "eventId": event_id,
                "name": name,
                "timestamp": (stamp or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "data": data,
            }
            if streaming:
                position = batch.cursor if index + 1 == len(pending) else before
                occurrence["cursor"] = encode_cursor(name, arguments, seen, activity_cursor=position)
            out.append(occurrence)
        partial = len(pending) > limit
        return {
            "events": out,
            "cursor": encode_cursor(name, arguments, seen, activity_cursor=before if partial else batch.cursor),
            # A stream needs upstream pagination even on a duplicate-only or
            # filtered page. Poll clients should still back off on empty reads.
            "hasMore": partial or (batch.more and (streaming or bool(out))),
            "truncated": False,
            "nextPollMs": int(self.poll_interval_seconds * 1000),
        }, batch.done and not partial

    def poll(self, params: Mapping[str, Any]) -> dict[str, Any]:
        name, arguments = validate_event_request(params.get("name"), params.get("arguments"), self.error_type)
        limit = params.get("maxEvents", params.get("limit", 20))
        if type(limit) is not int or limit < 1:
            raise self.error_type(ERR_INVALID_PARAMS, "maxEvents must be a positive integer")
        result, _ = self._read(
            name, arguments, params.get("cursor"), limit=min(limit, MAX_POLL_LIMIT), wait_seconds=0,
            floor=self._replay_floor(params),
        )
        return result

    def stream(
        self,
        request_id: Any,
        params: Mapping[str, Any],
        notify: Callable[[dict[str, Any]], None] | None,
    ) -> dict[str, Any] | None:
        if request_id is None:
            raise self.error_type(ERR_INVALID_PARAMS, "events/stream requires a JSON-RPC request id")
        if notify is None:
            raise self.error_type(ERR_INTERNAL, "MCP transport cannot deliver event stream notifications")
        name, arguments = validate_event_request(params.get("name"), params.get("arguments"), self.error_type)
        seen, activity_cursor = decode_cursor(params.get("cursor"), name, arguments, self.error_type)
        floor = self._replay_floor(params)
        heartbeat = params.get("heartbeatMs", self.heartbeat_ms)
        if type(heartbeat) is not int or heartbeat < 1:
            raise self.error_type(ERR_INVALID_PARAMS, "heartbeatMs must be a positive integer")
        heartbeat = max(MIN_HEARTBEAT_MS, min(MAX_HEARTBEAT_MS, heartbeat))
        heartbeat_seconds = heartbeat / 1000.0
        key = request_id
        with self._lock:
            prepared = self._prepared.pop(key, None)
            if self._closed or (prepared is not None and prepared.is_set()):
                return None
            if key in self._active or len(self._active) >= MAX_CONCURRENT_STREAMS:
                raise self.error_type(-32009, "Duplicate or excessive concurrent MCP event streams")
            cancel_flag = prepared if prepared is not None else threading.Event()
            self._active[key] = cancel_flag

        meta = {SUBSCRIPTION_ID_META: request_id}
        final = {"_meta": meta}

        def send(method: str, body: dict[str, Any]) -> None:
            if not cancel_flag.is_set():
                notify({"jsonrpc": "2.0", "method": method, "params": {**body, "_meta": meta}})

        deadline = time.monotonic() + self.max_stream_seconds
        last_sent = time.monotonic()
        active = False
        current_cursor = None
        replay_gap = False
        try:
            while not cancel_flag.is_set() and time.monotonic() < deadline:
                iter_start = time.monotonic()
                try:
                    if current_cursor is None:
                        # The first activity read establishes a baseline. The active
                        # cursor must already be resumable before we advertise it.
                        if activity_cursor is None and name in {"hunt.action_settled", "hunt.permission_decided"} and (
                            "action_id" not in arguments and "request_id" not in arguments
                        ):
                            _, activity_cursor = self._query_activity(arguments["hunt_id"], None, wait_seconds=0)
                        current_cursor = encode_cursor(name, arguments, seen, activity_cursor=activity_cursor)
                        if floor is None:
                            send("notifications/events/active", {
                                "cursor": current_cursor, "truncated": False, "heartbeatMs": heartbeat,
                            })
                            active = True
                            last_sent = time.monotonic()
                    if cancel_flag.is_set():
                        break
                    result, done = self._read(
                        name, arguments, current_cursor, limit=MAX_POLL_LIMIT, streaming=True,
                        wait_seconds=min(self.activity_wait_seconds, int(heartbeat_seconds / 2)) if floor is None else 0,
                        floor=floor, cancel_flag=cancel_flag,
                    )
                except self.error_type as exc:
                    if cancel_flag.is_set():
                        break
                    if _is_fatal_upstream(exc):
                        if not active:
                            fallback_cursor = current_cursor or encode_cursor(
                                name, arguments, seen, activity_cursor=activity_cursor,
                            )
                            send("notifications/events/active", {
                                "cursor": fallback_cursor, "truncated": replay_gap, "heartbeatMs": heartbeat,
                            })
                            active = True
                        send("notifications/events/terminated", {"error": {
                            "code": getattr(exc, "code", ERR_INTERNAL),
                            "message": f"ShakerScan API returned HTTP {_http_status(exc)}",
                        }})
                        return final
                    # Transient upstream error: keep stream alive with heartbeat, back off briefly.
                    if cancel_flag.wait(min(self.poll_interval_seconds, heartbeat_seconds)):
                        break
                    if active and time.monotonic() - last_sent >= heartbeat_seconds:
                        send("notifications/events/heartbeat", {"cursor": current_cursor})
                        last_sent = time.monotonic()
                    continue

                # A gap may span several pages. Advertise a single resumable
                # cursor after the discarded prefix, before the first event.
                if not active:
                    replay_gap |= result["truncated"]
                    if not result["events"]:
                        current_cursor = result["cursor"]
                        if result["hasMore"]:
                            # The overlap may keep the next page behind its
                            # watermark for several reads. Avoid a busy loop.
                            if not result["truncated"]:
                                cancel_flag.wait(min(self.poll_interval_seconds, 0.25))
                            continue
                    # The ordered backlog reached a retained event or ended.
                    # From activation on, older timestamps can be live commits.
                    floor = None
                    send("notifications/events/active", {
                        "cursor": current_cursor, "truncated": replay_gap, "heartbeatMs": heartbeat,
                    })
                    active = True
                    last_sent = time.monotonic()
                for occurrence in result["events"]:
                    if cancel_flag.is_set():
                        break
                    send("notifications/events/event", occurrence)
                    last_sent = time.monotonic()
                if cancel_flag.is_set():
                    break
                current_cursor = result["cursor"]
                if done:
                    return final
                now = time.monotonic()
                if now - last_sent >= heartbeat_seconds:
                    send("notifications/events/heartbeat", {"cursor": current_cursor})
                    last_sent = time.monotonic()
                if result["hasMore"] and result["events"]:
                    continue
                remaining_to_hb = max(0.05, heartbeat_seconds - (time.monotonic() - last_sent))
                elapsed = time.monotonic() - iter_start
                target_wait = min(self.poll_interval_seconds, remaining_to_hb)
                if elapsed < target_wait:
                    cancel_flag.wait(target_wait - elapsed)

            return None if cancel_flag.is_set() else final
        finally:
            with self._lock:
                self._active.pop(key, None)

    def _collect(
        self, name: str, arguments: Mapping[str, str], activity_cursor: str | None, *, wait_seconds: int,
        cancel_flag: threading.Event | None = None,
    ) -> _Batch:
        if name == "scan.settled":
            scan_id = arguments["scan_id"]
            row = self.client.request_json("GET", f"/scans/{_seg(scan_id)}?include_result=false&findings_limit=0")
            payload = _scan_settled_payload(scan_id, row)
            if payload is None:
                return _Batch([])
            return _Batch([(f"scan:{scan_id}:{payload['status']}", payload, _event_time(row.get("completed_at")))], done=True)

        hunt_id = arguments["hunt_id"]
        if name == "hunt.sweep_completed":
            return self._collect_sweep_completed(hunt_id)
        if "request_id" in arguments:
            request_id = arguments["request_id"]
            row = self.client.request_json(
                "GET", f"/hunts/{_seg(hunt_id)}/permission-requests/{_seg(request_id)}?wait_seconds={wait_seconds}",
            )
            decision = _permission_payload(hunt_id, row)
            return _Batch([(*decision, _event_time(row.get("decided_at")))] if decision else [], done=decision is not None)

        action_id = arguments.get("action_id")
        initial = action_id is not None and activity_cursor is None
        activity, new_cursor = self._query_activity(
            hunt_id, activity_cursor, wait_seconds=0 if initial else wait_seconds,
            action_id=None if initial else action_id,
        )
        in_flight = _safe_int(activity.get("in_flight_actions"))
        if initial:
            # Baseline BEFORE the snapshot. A settlement concurrent with the
            # lookup is visible either in the snapshot or after this cursor.
            action = self._lookup_action(hunt_id, action_id, cancel_flag=cancel_flag)
            if action is not None:
                settled = _action_payload(hunt_id, action, in_flight_actions=in_flight)
                if settled:
                    return _Batch([(*settled, _event_time(action.get("completed_at") or action.get("at")))],
                                  new_cursor, done=True)

        decisions = name == "hunt.permission_decided"
        events = []
        for row in activity.get("permission_requests" if decisions else "actions") or ():
            if not isinstance(row, Mapping):
                continue
            built = (_permission_payload(hunt_id, row) if decisions
                     else _action_payload(hunt_id, row, in_flight_actions=in_flight))
            if built and (action_id is None or built[1]["action_id"] == action_id):
                events.append((*built, _event_time(row.get("at"))))
        # A Hunt finished on an exhausted budget keeps that status, which also describes one that can
        # resume, so the engine says whether it ended. Engines without the field answer by status.
        finished = _safe_bool(activity.get("hunt_finished"))
        if finished is None:
            finished = activity.get("hunt_status") in _TERMINAL_HUNT_STATUSES
        # Only this subscription's backlog can delay activation. Otherwise a busy
        # sibling feed keeps the replay age cutoff applied to live commits.
        feeds = activity.get("more_feeds")
        feed = "permissions" if decisions else "actions"
        more = feed in feeds if isinstance(feeds, list) else bool(activity.get("more"))
        done = (action_id is not None and bool(events)) or (finished and not more and in_flight == 0)
        return _Batch(events, new_cursor, done=done, more=more and not done)

    def _lookup_action(
        self, hunt_id: str, action_id: str, *, cancel_flag: threading.Event | None = None,
    ) -> Mapping[str, Any] | None:
        path = f"/hunts/{_seg(hunt_id)}"
        record = self.client.request_json("GET", path + "?include_actions=false")

        def find(rows: Any) -> Mapping[str, Any] | None:
            for row in rows or ():
                if isinstance(row, Mapping) and (row.get("action_id") or row.get("id")) == action_id:
                    return row
            return None

        match = find(record.get("recent_actions")) or find(record.get("in_flight_actions"))
        if match is not None:
            return match
        # recent_actions contains just the last five starts. Search older
        # settlements once, in bounded pages, without chasing new arrivals.
        total = _safe_int(record.get("actions_total")) or 0
        offset = 0
        pages = 0
        max_pages = 50
        while offset < total and pages < max_pages:
            if cancel_flag is not None and cancel_flag.is_set():
                return None
            pages += 1
            page = self.client.fetch_hunt_action_page(path, offset)
            rows = page.get("actions") or []
            match = find(rows)
            if match is not None or not rows:
                return match
            offset += len(rows)
        return None

    def _collect_sweep_completed(self, hunt_id: str) -> _Batch:
        path = f"/hunts/{_seg(hunt_id)}"
        record = self.client.request_json("GET", path + "?include_actions=false")
        status = _safe_token(record.get("status"))
        in_flight = record.get("in_flight_actions")
        if not status or not isinstance(in_flight, list):
            return _Batch([])
        terminal = status in _TERMINAL_HUNT_STATUSES or record.get("completed_at") is not None
        sweep_running = False
        pairs_open = None
        if record.get("target_kind") not in {"network", "device"}:
            try:
                cov = self.client.request_json("GET", path + "/coverage")
            except self.error_type as exc:
                # The coverage route returns 409 when this Hunt has no web map.
                # A 404 means the Hunt itself is gone.
                if _http_status(exc) != 409 or record.get("target_kind") in {"web", "api"}:
                    raise
            else:
                discovery = cov.get("discovery")
                if not isinstance(discovery, Mapping):
                    if not terminal:
                        return _Batch([])
                else:
                    # coverage_map reports active engine work as auto_discovery
                    # in pending. A sweep in 'following' is waiting for the planner.
                    raw_steps = discovery.get("steps")
                    steps = raw_steps if isinstance(raw_steps, Mapping) else {}
                    sweep_running = bool(discovery.get("pending") or discovery.get("running")
                                         or steps.get("sweep") in {"queued", "running"})
                    pairs_open = _safe_int(cov.get("pairs_open"))
        if not terminal and (sweep_running or in_flight):
            return _Batch([])
        payload = {
            "hunt_id": hunt_id,
            "status": status,
            "sweep_running": sweep_running,
            "in_flight_actions": len(in_flight),
            "pairs_open": pairs_open,
        }
        return _Batch([(f"sweep:{hunt_id}", payload, _event_time(record.get("completed_at")))], done=True)

    def _query_activity(
        self,
        hunt_id: str,
        activity_cursor: str | None,
        *,
        wait_seconds: int,
        action_id: str | None = None,
    ) -> tuple[Mapping[str, Any], str]:
        flt: dict[str, Any] = {"wait_seconds": wait_seconds}
        if activity_cursor is not None:
            flt["after"] = activity_cursor
        # Filter before LIMIT. Otherwise an unrelated full page can keep the
        # replay age cutoff active while the watched action settles live.
        path = f"/hunts/{_seg(hunt_id)}/query"
        if action_id and self._action_filter_supported:
            flt["action_id"] = action_id
        try:
            res = self.client.request_json("POST", path, {"kind": "activity", "filter": flt})
        except self.error_type as exc:
            if "action_id" not in flt or _http_status(exc) != 422:
                raise
            # Older engines reject unknown filters. Only remember the fallback
            # after the same cursor succeeds with client-side matching.
            legacy = {k: v for k, v in flt.items() if k != "action_id"}
            res = self.client.request_json("POST", path, {"kind": "activity", "filter": legacy})
            self._action_filter_supported = False
        next_cursor = res.get("cursor")
        if not _valid_activity_cursor(next_cursor):
            raise self.error_type(ERR_INTERNAL, "Missing or invalid Hunt activity cursor")
        return res, next_cursor
