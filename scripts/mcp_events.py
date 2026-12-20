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
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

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
MAX_CURSOR_CHARS = 8_192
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
_TERMINAL_HUNT_STATUSES = frozenset({"completed", "failed", "cancelled", "budget_exhausted"})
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


def _utc_now_rfc3339() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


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


def encode_cursor(
    event_name: str,
    arguments: Mapping[str, Any],
    seen: list[str],
    *,
    activity_cursor: str | None = None,
) -> str:
    payload: dict[str, Any] = {
        "v": 1,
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
    if not isinstance(data, dict) or data.get("v") != 1:
        raise error_type(ERR_INVALID_CURSOR, "Unsupported MCP event cursor version")
    if data.get("k") != _args_digest(event_name, arguments):
        raise error_type(ERR_INVALID_PARAMS, "Event cursor does not match this event subscription")
    raw_seen = data.get("s")
    if not isinstance(raw_seen, list) or not all(isinstance(item, str) and len(item) <= 256 for item in raw_seen):
        raise error_type(ERR_INVALID_CURSOR, "Malformed MCP event cursor state")
    activity_cursor = data.get("a")
    if activity_cursor is not None and (not isinstance(activity_cursor, str) or len(activity_cursor) > MAX_CURSOR_CHARS):
        raise error_type(ERR_INVALID_CURSOR, "Malformed MCP event activity cursor")
    return list(raw_seen[-MAX_SEEN_IDS:]), activity_cursor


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
        validated[key] = value
    return name, validated


def _seg(value: str) -> str:
    return urllib.parse.quote(value, safe="")


def _http_status(exc: Exception) -> int | None:
    data = getattr(exc, "data", None)
    if isinstance(data, Mapping):
        status = data.get("http_status")
        if isinstance(status, int):
            return status
    return None


def _is_fatal_upstream(exc: Exception) -> bool:
    status = _http_status(exc)
    return status in {400, 401, 403, 404, 410, 422}


def _scan_settled_payload(scan_id: str, row: Mapping[str, Any]) -> dict[str, Any] | None:
    status = _safe_token(row.get("status"))
    if status not in _TERMINAL_SCAN_STATUSES:
        return None
    finding_count = _safe_int(row.get("finding_count"))
    if finding_count is None:
        finding_count = _safe_int(row.get("findings_count"))
    return {
        "scan_id": scan_id,
        "status": status,
        "grade": _safe_token(row.get("grade")),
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
        self._active: dict[str, threading.Event] = {}
        self._closed = False

    def list_events(self, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        if params and params.get("cursor") is not None:
            raise self.error_type(ERR_INVALID_CURSOR, "Unknown pagination cursor for events/list")
        return {"events": [dict(item) for item in EVENT_CATALOG]}

    def cancel(self, request_id: Any) -> bool:
        if request_id is None:
            return False
        key = str(request_id)
        with self._lock:
            flag = self._active.get(key)
        if flag is not None:
            flag.set()
            return True
        return False

    def close(self) -> None:
        with self._lock:
            self._closed = True
            flags = list(self._active.values())
        for flag in flags:
            flag.set()

    def poll(self, params: Mapping[str, Any]) -> dict[str, Any]:
        name, arguments = validate_event_request(params.get("name"), params.get("arguments"), self.error_type)
        seen, activity_cursor = decode_cursor(params.get("cursor"), name, arguments, self.error_type)
        limit = params.get("limit", 20)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_POLL_LIMIT:
            raise self.error_type(ERR_INVALID_PARAMS, f"limit must be an integer between 1 and {MAX_POLL_LIMIT}")
        events, seen, activity_cursor, done = self._collect(
            name, arguments, seen, activity_cursor, wait_seconds=0,
        )
        truncated = len(events) > limit
        returned = events[:limit]
        seen_set = set(seen)
        out: list[dict[str, Any]] = []
        for event_id, data in returned:
            if event_id not in seen_set:
                seen.append(event_id)
                seen_set.add(event_id)
            cur = encode_cursor(name, arguments, seen, activity_cursor=activity_cursor)
            out.append({
                "eventId": event_id,
                "name": name,
                "timestamp": _utc_now_rfc3339(),
                "data": data,
                "cursor": cur,
            })
        final_cursor = encode_cursor(name, arguments, seen, activity_cursor=activity_cursor)
        result: dict[str, Any] = {
            "events": out,
            "cursor": final_cursor,
            "hasMore": truncated,
        }
        if not done:
            result["pollAfterMs"] = int(self.poll_interval_seconds * 1000)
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
        cancel_flag = threading.Event()
        key = str(request_id)
        with self._lock:
            if self._closed:
                return None
            if len(self._active) >= MAX_CONCURRENT_STREAMS:
                raise self.error_type(-32009, "Too many concurrent MCP event streams")
            self._active[key] = cancel_flag

        meta = {SUBSCRIPTION_ID_META: request_id}

        def send(method: str, body: dict[str, Any]) -> None:
            notify({"jsonrpc": "2.0", "method": method, "params": {**body, "_meta": meta}})

        heartbeat_seconds = self.heartbeat_ms / 1000.0
        deadline = time.monotonic() + self.max_stream_seconds
        last_sent = time.monotonic()
        current_cursor = encode_cursor(name, arguments, seen, activity_cursor=activity_cursor)

        try:
            send("notifications/events/active", {
                "cursor": current_cursor,
                "truncated": False,
                "heartbeatMs": self.heartbeat_ms,
            })
            last_sent = time.monotonic()

            while not cancel_flag.is_set() and time.monotonic() < deadline:
                iter_start = time.monotonic()
                try:
                    events, seen, activity_cursor, done = self._collect(
                        name,
                        arguments,
                        seen,
                        activity_cursor,
                        wait_seconds=min(self.activity_wait_seconds, max(0, int(heartbeat_seconds / 2))),
                    )
                except self.error_type as exc:
                    if _is_fatal_upstream(exc):
                        msg = str(getattr(exc, "message", exc))[:240]
                        send("notifications/events/terminated", {
                            "error": {"code": getattr(exc, "code", ERR_INTERNAL), "message": msg},
                        })
                        return {}
                    # Transient upstream error: keep stream alive with heartbeat, back off briefly.
                    if cancel_flag.wait(min(self.poll_interval_seconds, heartbeat_seconds)):
                        break
                    if time.monotonic() - last_sent >= heartbeat_seconds:
                        send("notifications/events/heartbeat", {"cursor": current_cursor})
                        last_sent = time.monotonic()
                    continue

                seen_set = set(seen)
                for event_id, data in events:
                    if cancel_flag.is_set():
                        break
                    if event_id in seen_set:
                        continue
                    seen.append(event_id)
                    seen_set.add(event_id)
                    current_cursor = encode_cursor(name, arguments, seen, activity_cursor=activity_cursor)
                    send("notifications/events/event", {
                        "eventId": event_id,
                        "name": name,
                        "timestamp": _utc_now_rfc3339(),
                        "data": data,
                        "cursor": current_cursor,
                    })
                    last_sent = time.monotonic()
                else:
                    current_cursor = encode_cursor(name, arguments, seen, activity_cursor=activity_cursor)

                if done:
                    return {}
                if cancel_flag.is_set():
                    break
                now = time.monotonic()
                if now - last_sent >= heartbeat_seconds:
                    send("notifications/events/heartbeat", {"cursor": current_cursor})
                    last_sent = now
                remaining_to_hb = max(0.05, heartbeat_seconds - (time.monotonic() - last_sent))
                elapsed = time.monotonic() - iter_start
                target_wait = min(self.poll_interval_seconds, remaining_to_hb)
                if elapsed < target_wait:
                    cancel_flag.wait(target_wait - elapsed)

            return None if cancel_flag.is_set() else {}
        finally:
            with self._lock:
                self._active.pop(key, None)

    def _collect(
        self,
        name: str,
        arguments: Mapping[str, str],
        seen: list[str],
        activity_cursor: str | None,
        *,
        wait_seconds: int,
    ) -> tuple[list[tuple[str, dict[str, Any]]], list[str], str | None, bool]:
        if name == "scan.settled":
            return self._collect_scan_settled(arguments["scan_id"], seen)
        if name == "hunt.permission_decided":
            return self._collect_permission_decided(
                arguments["hunt_id"], arguments.get("request_id"), seen, activity_cursor, wait_seconds=wait_seconds,
            )
        if name == "hunt.action_settled":
            return self._collect_action_settled(
                arguments["hunt_id"], arguments.get("action_id"), seen, activity_cursor, wait_seconds=wait_seconds,
            )
        if name == "hunt.sweep_completed":
            return self._collect_sweep_completed(arguments["hunt_id"], seen)
        raise self.error_type(ERR_UNKNOWN_EVENT, f"Unknown MCP event type: {name}")

    def _collect_scan_settled(
        self,
        scan_id: str,
        seen: list[str],
    ) -> tuple[list[tuple[str, dict[str, Any]]], list[str], str | None, bool]:
        row = self.client.request_json("GET", f"/scans/{_seg(scan_id)}")
        if not isinstance(row, Mapping):
            return [], seen, None, False
        payload = _scan_settled_payload(scan_id, row)
        if payload is None:
            return [], seen, None, False
        event_id = f"scan:{scan_id}:{payload['status']}"
        if event_id in seen:
            return [], seen, None, True
        return [(event_id, payload)], seen, None, True

    def _collect_permission_decided(
        self,
        hunt_id: str,
        request_id: str | None,
        seen: list[str],
        activity_cursor: str | None,
        *,
        wait_seconds: int,
    ) -> tuple[list[tuple[str, dict[str, Any]]], list[str], str | None, bool]:
        if request_id is not None:
            query = f"?wait_seconds={wait_seconds}" if wait_seconds > 0 else "?wait_seconds=0"
            row = self.client.request_json(
                "GET", f"/hunts/{_seg(hunt_id)}/permission-requests/{_seg(request_id)}{query}",
            )
            if not isinstance(row, Mapping):
                return [], seen, None, False
            built = _permission_payload(hunt_id, row)
            if built is None:
                return [], seen, None, False
            event_id, payload = built
            if event_id in seen:
                return [], seen, None, True
            return [(event_id, payload)], seen, None, True

        activity, new_cursor = self._query_activity(hunt_id, activity_cursor, wait_seconds=wait_seconds)
        events: list[tuple[str, dict[str, Any]]] = []
        for row in activity.get("permission_requests") or ():
            if not isinstance(row, Mapping):
                continue
            built = _permission_payload(hunt_id, row)
            if built is not None and built[0] not in seen:
                events.append(built)
        return events, seen, new_cursor, False

    def _collect_action_settled(
        self,
        hunt_id: str,
        action_id: str | None,
        seen: list[str],
        activity_cursor: str | None,
        *,
        wait_seconds: int,
    ) -> tuple[list[tuple[str, dict[str, Any]]], list[str], str | None, bool]:
        # If watching one specific action on initial subscribe (no activity cursor yet), check the
        # Hunt's recent_actions first so subscribing just after it settled does not wait forever.
        if action_id is not None and activity_cursor is None:
            record = self.client.request_json("GET", f"/hunts/{_seg(hunt_id)}?include_actions=false")
            if isinstance(record, Mapping):
                in_flight_list = record.get("in_flight_actions")
                in_flight_count = len(in_flight_list) if isinstance(in_flight_list, list) else None
                for row in record.get("recent_actions") or ():
                    if not isinstance(row, Mapping):
                        continue
                    rid = str(row.get("action_id") or row.get("id") or "")
                    if rid != action_id:
                        continue
                    built = _action_payload(hunt_id, row, in_flight_actions=in_flight_count)
                    if built is not None:
                        return ([] if built[0] in seen else [built]), seen, None, True

        activity, new_cursor = self._query_activity(hunt_id, activity_cursor, wait_seconds=wait_seconds)
        in_flight = _safe_int(activity.get("in_flight_actions"))
        events: list[tuple[str, dict[str, Any]]] = []
        done = False
        for row in activity.get("actions") or ():
            if not isinstance(row, Mapping):
                continue
            built = _action_payload(hunt_id, row, in_flight_actions=in_flight)
            if built is None:
                continue
            event_id, payload = built
            if action_id is not None and payload["action_id"] != action_id:
                continue
            if event_id not in seen:
                events.append((event_id, payload))
            if action_id is not None:
                done = True
        return events, seen, new_cursor, done

    def _collect_sweep_completed(
        self,
        hunt_id: str,
        seen: list[str],
    ) -> tuple[list[tuple[str, dict[str, Any]]], list[str], str | None, bool]:
        record = self.client.request_json("GET", f"/hunts/{_seg(hunt_id)}?include_actions=false")
        if not isinstance(record, Mapping):
            return [], seen, None, False
        status = _safe_token(record.get("status"), allow_none=False) or "unknown"
        in_flight_list = record.get("in_flight_actions")
        in_flight_count = len(in_flight_list) if isinstance(in_flight_list, list) else 0
        sweep_running = False
        pairs_open: int | None = None
        try:
            cov = self.client.request_json("GET", f"/hunts/{_seg(hunt_id)}/coverage")
        except self.error_type as exc:
            # Non-web/API Hunts have no web coverage map (404); treat sweep_running as False.
            if _http_status(exc) != 404:
                raise
            cov = None
        if isinstance(cov, Mapping):
            discovery = cov.get("discovery")
            if isinstance(discovery, Mapping):
                sweep_running = bool(discovery.get("running"))
            pairs_open = _safe_int(cov.get("pairs_open"))

        settled = (status in _TERMINAL_HUNT_STATUSES) or (not sweep_running and in_flight_count == 0)
        if not settled:
            return [], seen, None, False
        event_id = f"sweep:{hunt_id}:{status}"
        payload = {
            "hunt_id": hunt_id,
            "status": status,
            "sweep_running": sweep_running,
            "in_flight_actions": in_flight_count,
            "pairs_open": pairs_open,
        }
        if event_id in seen:
            return [], seen, None, True
        return [(event_id, payload)], seen, None, True

    def _query_activity(
        self,
        hunt_id: str,
        activity_cursor: str | None,
        *,
        wait_seconds: int,
    ) -> tuple[Mapping[str, Any], str | None]:
        flt: dict[str, Any] = {"wait_seconds": wait_seconds}
        if activity_cursor is not None:
            flt["after"] = activity_cursor
        res = self.client.request_json(
            "POST", f"/hunts/{_seg(hunt_id)}/query", {"kind": "activity", "filter": flt},
        )
        if not isinstance(res, Mapping):
            return {}, activity_cursor
        next_cursor = res.get("cursor")
        return res, next_cursor if isinstance(next_cursor, str) else activity_cursor
