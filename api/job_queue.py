"""Reliable Redis Stream queue primitives with legacy-list upgrade compatibility.

Producers write one JSON payload field to a stream. Workers consume through one
consumer group, explicitly acknowledge completed work, refresh pending-message
idle time while running, and reclaim abandoned deliveries after the visibility
timeout. Legacy Redis-list entries are still readable during an upgrade, but no
new production enqueue uses the list path.
"""

from __future__ import annotations

import json
import hashlib
import os
from dataclasses import dataclass
from typing import Any, Iterable

CONSUMER_GROUP = os.environ.get("SHAKERSCAN_QUEUE_CONSUMER_GROUP", "shakerscan-workers")
STREAM_SUFFIX = ":leased"
PAYLOAD_FIELD = "payload"
ROUTE_SET_PREFIX = "shakerscan:queue-routes:"
ROUTE_REQUIREMENTS_PREFIX = "shakerscan:queue-route-requirements:"
DEFAULT_ROUTE_REGISTRY_MAX = 512
# Longest a worker waits on one route before looking at its other routes again. It bounds how long
# new work on an earlier route (a scan behind the broker route, say) waits for an idle worker.
QUEUE_PROBE_INTERVAL_MS = max(100, int(os.environ.get("SHAKERSCAN_QUEUE_PROBE_INTERVAL_MS", "2000")))
PLACEMENT_SCALAR_KEYS = {
    "region",
    "egress_group",
    "network",
    "budget_profile",
    "data_residency",
    "node_id",
    "node_scope",
}
DEFAULT_WORKER_TOOL_COMMANDS = {
    "nuclei": "nuclei",
    "playwright": "node",
    "sqlmap": "sqlmap",
    "nmap": "nmap",
    "naabu": "naabu",
    "subfinder": "subfinder",
}

_HEARTBEAT_LEASE_LUA = """
-- shakerscan:heartbeat-owned-lease
local rows = redis.call('XPENDING', KEYS[1], ARGV[1], ARGV[2], ARGV[2], 1)
if #rows ~= 1 or tostring(rows[1][2]) ~= ARGV[3] or rows[1][4] ~= tonumber(ARGV[4]) then
  return 0
end
local claimed = redis.call('XCLAIM', KEYS[1], ARGV[1], ARGV[3], 0, ARGV[2], 'IDLE', 0, 'JUSTID')
if #claimed == 1 and tostring(claimed[1]) == ARGV[2] then
  return 1
end
return 0
"""

_ACK_DELETE_LUA = """
-- shakerscan:ack-delete
local rows = redis.call('XPENDING', KEYS[1], ARGV[1], ARGV[2], ARGV[2], 1)
if #rows ~= 1 or rows[1][2] ~= ARGV[4] or rows[1][4] ~= tonumber(ARGV[5]) then
  return 0
end
local acknowledged = redis.call('XACK', KEYS[1], ARGV[1], ARGV[2])
if acknowledged ~= 1 then
  return 0
end
redis.call('XDEL', KEYS[1], ARGV[2])
if #KEYS == 4 and redis.call('XLEN', KEYS[1]) == 0 and redis.call('LLEN', KEYS[4]) == 0 then
  redis.call('SREM', KEYS[2], ARGV[3])
  redis.call('DEL', KEYS[3])
  redis.call('DEL', KEYS[1])
end
return 1
"""

_ROUTED_ENQUEUE_LUA = """
-- shakerscan:routed-enqueue
-- A live Stream entry (including an entry leased by a consumer) is the
-- receipt. An old boolean or a deleted entry cannot prove a live handoff.
if KEYS[4] then
  local id = redis.call('GET', KEYS[4])
  if id == 'cancelled' then return '' end
  if id and string.match(id, '^%d+%-%d+$') and #redis.call('XRANGE', KEYS[3], id, id, 'COUNT', 1) > 0 then
    redis.call('EXPIRE', KEYS[4], 86400)
    return ''
  end
end
if redis.call('SISMEMBER', KEYS[1], ARGV[1]) == 0 then
  if redis.call('SCARD', KEYS[1]) >= tonumber(ARGV[4]) then
    return redis.error_reply('SHAKERSCAN_ROUTE_CAPACITY_EXCEEDED')
  end
  redis.call('SADD', KEYS[1], ARGV[1])
end
redis.call('SET', KEYS[2], ARGV[2])
local id = redis.call('XADD', KEYS[3], '*', 'payload', ARGV[3])
if KEYS[4] then redis.call('SET', KEYS[4], id, 'EX', 86400) end
return id
"""

_PRUNE_EMPTY_ROUTE_LUA = """
-- shakerscan:prune-empty-route
if redis.call('XLEN', KEYS[1]) ~= 0 or redis.call('LLEN', KEYS[4]) ~= 0 then
  return 0
end
redis.call('SREM', KEYS[2], ARGV[1])
redis.call('DEL', KEYS[3])
redis.call('DEL', KEYS[1])
return 1
"""

_CLEAN_ORPHANED_ROUTE_STREAM_LUA = """
-- shakerscan:clean-orphaned-route-stream
if redis.call('SISMEMBER', KEYS[1], ARGV[1]) == 1 then
  return 1
end
if redis.call('XLEN', KEYS[2]) == 0 then
  redis.call('DEL', KEYS[2])
end
return 0
"""


class RouteCapacityExceeded(RuntimeError):
    def __init__(self, queue_name: str, limit: int):
        super().__init__(f"route registry for {queue_name} reached its {limit}-route capacity")
        self.queue_name = queue_name
        self.limit = limit


@dataclass(frozen=True)
class QueueLease:
    queue_name: str
    payload: str
    stream_key: str | None = None
    message_id: str | None = None
    delivery_attempts: int = 1
    reclaimed: bool = False
    consumer_name: str | None = None

    @property
    def legacy(self) -> bool:
        return self.message_id is None


def stream_key(queue_name: str) -> str:
    return f"{queue_name}{STREAM_SUFFIX}"


def normalize_placement(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    normalized: dict[str, Any] = {}
    for key in sorted(PLACEMENT_SCALAR_KEYS):
        raw = value.get(key)
        if raw is None:
            continue
        text = str(raw).strip().lower()
        if text:
            normalized[key] = text[:128]
    requires = value.get("requires")
    if isinstance(requires, str):
        requires = [requires]
    if isinstance(requires, list):
        clean = sorted({str(item).strip().lower()[:64] for item in requires if str(item).strip()})
        if clean:
            normalized["requires"] = clean[:32]
    return normalized


def placement_from_payload(payload: dict[str, Any]) -> dict[str, Any]:
    direct = payload.get("placement")
    options = payload.get("options") if isinstance(payload.get("options"), dict) else {}
    return normalize_placement(direct if isinstance(direct, dict) else options.get("placement"))


def route_set_key(queue_name: str) -> str:
    return f"{ROUTE_SET_PREFIX}{queue_name}"


def route_requirements_key(routed_queue: str) -> str:
    return f"{ROUTE_REQUIREMENTS_PREFIX}{routed_queue}"


def route_registry_max() -> int:
    try:
        configured = int(os.environ.get("SHAKERSCAN_QUEUE_ROUTE_MAX", DEFAULT_ROUTE_REGISTRY_MAX))
    except (TypeError, ValueError):
        configured = DEFAULT_ROUTE_REGISTRY_MAX
    return max(16, min(configured, 4096))


def _route_base(queue_name: str) -> str | None:
    base, separator, _digest = queue_name.partition(":route:")
    return base if separator and base else None


def _prune_empty_route(redis_client: Any, routed_queue: str) -> bool:
    base = _route_base(routed_queue)
    if not base:
        return False
    evaluator = getattr(redis_client, "eval", None)
    if not callable(evaluator):
        return False
    return bool(evaluator(
        _PRUNE_EMPTY_ROUTE_LUA,
        4,
        stream_key(routed_queue),
        route_set_key(base),
        route_requirements_key(routed_queue),
        routed_queue,
        routed_queue,
    ))


def routed_queue_name(queue_name: str, placement: dict[str, Any]) -> str:
    canonical = json.dumps(normalize_placement(placement), sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return f"{queue_name}:route:{digest}"


def worker_matches_placement(worker: dict[str, Any], placement: dict[str, Any]) -> bool:
    labels = {str(key): value for key, value in (worker or {}).items()}
    for key in PLACEMENT_SCALAR_KEYS:
        required = placement.get(key)
        if not required:
            continue
        worker_key = "budget_profiles" if key == "budget_profile" else key
        actual = labels.get(worker_key)
        if isinstance(actual, (list, tuple, set)):
            if str(required).lower() not in {str(item).lower() for item in actual}:
                return False
        elif str(actual or "").strip().lower() != str(required).lower():
            return False
    required_tools = {str(item).lower() for item in placement.get("requires") or []}
    tools = labels.get("tools") or labels.get("capabilities") or []
    if isinstance(tools, str):
        tools = [tools]
    return required_tools.issubset({str(item).lower() for item in tools})


def qualified_route_queues(
    redis_client: Any,
    queue_names: Iterable[str],
    *,
    worker_labels: dict[str, Any],
) -> list[str]:
    qualified: list[str] = []
    if not callable(getattr(redis_client, "smembers", None)):
        return qualified
    for base in queue_names:
        try:
            routes = redis_client.smembers(route_set_key(base)) or []
        except Exception:
            continue
        for raw_route in routes:
            route = _text(raw_route)
            try:
                raw = redis_client.get(route_requirements_key(route))
                placement = normalize_placement(json.loads(_text(raw))) if raw else {}
            except Exception:
                continue
            if placement and worker_matches_placement(worker_labels, placement):
                qualified.append(route)
    return list(dict.fromkeys(qualified))


def _known_routes(redis_client: Any, queue_name: str) -> list[str]:
    if ":route:" in queue_name or not callable(getattr(redis_client, "smembers", None)):
        return []
    try:
        routes = [_text(item) for item in (redis_client.smembers(route_set_key(queue_name)) or [])]
        return [route for route in routes if not _prune_empty_route(redis_client, route)]
    except Exception:
        return []


def _prune_route_registry_at_capacity(redis_client: Any, queue_name: str) -> None:
    if not callable(getattr(redis_client, "smembers", None)):
        return
    try:
        routes = [_text(item) for item in (redis_client.smembers(route_set_key(queue_name)) or [])]
    except Exception:
        return
    if len(routes) < route_registry_max():
        return
    for route in routes:
        _prune_empty_route(redis_client, route)


def _text(value: Any) -> str:
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)


def _has_streams(redis_client: Any) -> bool:
    # Narrow test doubles from older queue tests intentionally exercise the
    # upgrade fallback. Real redis-py clients always expose these methods.
    return callable(getattr(redis_client, "xadd", None)) and callable(
        getattr(redis_client, "xreadgroup", None)
    )


def ensure_consumer_group(redis_client: Any, queue_name: str) -> bool:
    if not _has_streams(redis_client):
        return True
    try:
        redis_client.xgroup_create(stream_key(queue_name), CONSUMER_GROUP, id="0-0", mkstream=True)
    except Exception as exc:
        if "BUSYGROUP" not in str(exc):
            raise
    base = _route_base(queue_name)
    if not base:
        return True
    evaluator = getattr(redis_client, "eval", None)
    if callable(evaluator):
        return bool(evaluator(
            _CLEAN_ORPHANED_ROUTE_STREAM_LUA,
            2,
            route_set_key(base),
            stream_key(queue_name),
            queue_name,
        ))
    try:
        registered = queue_name in {
            _text(item) for item in (redis_client.smembers(route_set_key(base)) or [])
        }
        if not registered and int(redis_client.xlen(stream_key(queue_name)) or 0) == 0:
            redis_client.delete(stream_key(queue_name))
        return registered
    except Exception:
        return False


def _is_nogroup_error(exc: Exception) -> bool:
    """Return whether Redis reports that a Stream consumer group disappeared.

    Dynamic route cleanup intentionally deletes the empty Stream and its group.
    A worker can already be polling a route snapshot when that happens, so
    NOGROUP is an expected lifecycle race rather than a control-plane failure.
    Keep this match narrow so connectivity, protocol, and other Redis failures
    remain visible to callers.
    """
    return "NOGROUP" in str(exc).upper()


def _refresh_groups_after_nogroup(redis_client: Any, queue_names: Iterable[str]) -> list[str]:
    """Recreate durable groups and discard dynamic routes already pruned."""
    return [
        queue_name
        for queue_name in queue_names
        if ensure_consumer_group(redis_client, queue_name)
    ]


def enqueue_job(redis_client: Any, queue_name: str, payload: str | dict[str, Any], *,
                receipt_key: str | None = None) -> str:
    routed_queue = queue_name
    normalized_payload: str | dict[str, Any] = payload
    if isinstance(payload, dict):
        placement = placement_from_payload(payload)
        if placement and callable(getattr(redis_client, "sadd", None)):
            _prune_route_registry_at_capacity(redis_client, queue_name)
            routed_queue = routed_queue_name(queue_name, placement)
            normalized_payload = dict(payload)
            normalized_payload["placement"] = placement
            normalized_payload["_base_queue_name"] = queue_name
            canonical = json.dumps(placement, sort_keys=True, separators=(",", ":"))
            if not _has_streams(redis_client) or not callable(getattr(redis_client, "eval", None)):
                routes = {
                    _text(item) for item in (redis_client.smembers(route_set_key(queue_name)) or [])
                }
                existing = routed_queue in routes
                if not existing and len(routes) >= route_registry_max():
                    raise RouteCapacityExceeded(queue_name, route_registry_max())
                redis_client.sadd(route_set_key(queue_name), routed_queue)
                redis_client.set(route_requirements_key(routed_queue), canonical)
    encoded = normalized_payload if isinstance(normalized_payload, str) else json.dumps(normalized_payload)
    if receipt_key and (routed_queue == queue_name or not _has_streams(redis_client)
                        or not callable(getattr(redis_client, "eval", None))):
        raise ValueError("A queue receipt requires a routed Redis Stream")
    if not _has_streams(redis_client):
        redis_client.rpush(routed_queue, encoded)
        return "legacy-list"
    if routed_queue != queue_name and callable(getattr(redis_client, "eval", None)):
        try:
            message_id = redis_client.eval(
                _ROUTED_ENQUEUE_LUA,
                4 if receipt_key else 3,
                route_set_key(queue_name),
                route_requirements_key(routed_queue),
                stream_key(routed_queue),
                *([receipt_key] if receipt_key else []),
                routed_queue,
                canonical,
                encoded,
                route_registry_max(),
            )
        except Exception as exc:
            if "SHAKERSCAN_ROUTE_CAPACITY_EXCEEDED" in str(exc):
                raise RouteCapacityExceeded(queue_name, route_registry_max()) from exc
            raise
        ensure_consumer_group(redis_client, routed_queue)
        return _text(message_id)
    ensure_consumer_group(redis_client, routed_queue)
    return _text(redis_client.xadd(stream_key(routed_queue), {PAYLOAD_FIELD: encoded}))


def _decode_messages(response: Any) -> list[tuple[str, str, str]]:
    decoded: list[tuple[str, str, str]] = []
    for raw_stream, raw_messages in response or []:
        for raw_id, raw_fields in raw_messages or []:
            fields = {
                _text(key): _text(value)
                for key, value in (raw_fields or {}).items()
            }
            payload = fields.get(PAYLOAD_FIELD, "")
            if payload:
                decoded.append((_text(raw_stream), _text(raw_id), payload))
    return decoded


def _delivery_attempts(redis_client: Any, key: str, message_id: str) -> int:
    try:
        rows = redis_client.xpending_range(
            key,
            CONSUMER_GROUP,
            min=message_id,
            max=message_id,
            count=1,
        )
        if rows:
            row = rows[0]
            return max(1, int(row.get("times_delivered") or row.get(b"times_delivered") or 1))
    except Exception:
        pass
    return 1


def _long_poll_slices(block_ms: int, route_count: int, probe_interval_ms: int | None = None) -> list[int]:
    """The blocking reads that make up one long poll, adding up to the caller's ``block_ms``.

    Only the last route may block (see ``lease_job``), so one long read would leave every earlier
    route unread for its whole duration: a scan submitted just after the probe waited for the full
    worker poll. Several routes therefore wait in short slices and re-probe the others in between,
    while the total wait, and with it any lease deadline, stays what the caller asked for.
    """
    total = max(1, block_ms)
    if route_count <= 1:
        return [total]
    interval = max(50, int(probe_interval_ms or QUEUE_PROBE_INTERVAL_MS))
    slices: list[int] = []
    while total > 0:
        slices.append(min(interval, total))
        total -= slices[-1]
    return slices


def lease_job(
    redis_client: Any,
    queue_names: Iterable[str],
    *,
    consumer_name: str,
    block_ms: int,
    visibility_timeout_ms: int,
    probe_interval_ms: int | None = None,
) -> QueueLease | None:
    """Lease one job, earlier routes first. ``probe_interval_ms`` (default
    ``QUEUE_PROBE_INTERVAL_MS``) is how often the earlier routes are probed again while the last
    one long-polls: the longest a job on an earlier route waits on an idle worker."""
    queues = list(dict.fromkeys(queue_names))
    if not queues:
        return None
    if not _has_streams(redis_client):
        result = redis_client.blpop(queues, timeout=max(1, block_ms // 1000))
        if not result:
            return None
        queue_name, payload = result
        return QueueLease(queue_name=_text(queue_name), payload=_text(payload))

    queues = [queue_name for queue_name in queues if ensure_consumer_group(redis_client, queue_name)]
    if not queues:
        return None

    # Reclaim one abandoned delivery before accepting fresh work. XAUTOCLAIM is
    # atomic and increments Redis' delivery counter for bounded retry policy.
    for queue_name in queues:
        key = stream_key(queue_name)
        try:
            claimed = redis_client.xautoclaim(
                key,
                CONSUMER_GROUP,
                consumer_name,
                min_idle_time=visibility_timeout_ms,
                start_id="0-0",
                count=1,
            )
        except Exception as exc:
            if not _is_nogroup_error(exc):
                raise
            # The final acknowledgement of another worker can prune an empty
            # dynamic route after this poll captured its name. Refreshing the
            # group removes that stale route (or restores a concurrently
            # re-enqueued one); the next poll can safely pick up new work.
            _refresh_groups_after_nogroup(redis_client, [queue_name])
            return None
        raw_messages = claimed[1] if claimed and len(claimed) > 1 else []
        messages = _decode_messages([(key, raw_messages)])
        if messages:
            _, message_id, payload = messages[0]
            return QueueLease(
                queue_name=queue_name,
                payload=payload,
                stream_key=key,
                message_id=message_id,
                delivery_attempts=_delivery_attempts(redis_client, key, message_id),
                reclaimed=True,
                consumer_name=consumer_name,
            )

    try:
        response = []
        # COUNT is per stream, not per XREADGROUP call. Reading every route in
        # one call could acquire several deliveries while returning only the
        # first, stranding the others in the pending list without a job lease.
        # Probe each route without blocking, then long-poll only the last one.
        # Blocking each empty stream can multiply Redis' minimum wait by the
        # number of routes and make a broker lease request exceed its deadline.
        # The long poll is sliced so the earlier routes are probed again at
        # least every QUEUE_PROBE_INTERVAL_MS rather than once per poll.
        for slice_ms in _long_poll_slices(block_ms, len(queues), probe_interval_ms):
            for index, queue_name in enumerate(queues):
                response = redis_client.xreadgroup(
                    CONSUMER_GROUP, consumer_name, {stream_key(queue_name): ">"},
                    count=1, block=slice_ms if index == len(queues) - 1 else None,
                )
                if _decode_messages(response):
                    break
            if _decode_messages(response):
                break
    except Exception as exc:
        if _is_nogroup_error(exc):
            # A newly discovered route may lose its group during a queue reset.
            # If any one is pruned while blocked, Redis aborts the whole read.
            # Refresh all groups, but do not start a second long poll inside
            # this request; returning no work keeps the broker timeout bounded.
            _refresh_groups_after_nogroup(redis_client, queues)
            return None
        is_timeout = (
            exc.__class__.__name__ == "TimeoutError"
            and (
                exc.__class__.__module__ == "builtins"
                or exc.__class__.__module__.startswith("redis.")
            )
        )
        if not is_timeout:
            raise
        # redis-py can expire its socket at the same boundary as a blocking
        # XREADGROUP. For a lease long-poll this is the ordinary "no work"
        # outcome, not an API failure; the caller will open the next poll.
        return None
    messages = _decode_messages(response)
    if not messages:
        # Drain pre-upgrade list jobs without letting the blocking legacy read
        # delay stream heartbeats or watchdog work.
        result = redis_client.blpop(queues, timeout=1)
        if not result:
            return None
        queue_name, payload = result
        return QueueLease(queue_name=_text(queue_name), payload=_text(payload))
    key, message_id, payload = messages[0]
    queue_name = next((name for name in queues if stream_key(name) == key), queues[0])
    return QueueLease(
        queue_name=queue_name,
        payload=payload,
        stream_key=key,
        message_id=message_id,
        delivery_attempts=_delivery_attempts(redis_client, key, message_id),
        consumer_name=consumer_name,
    )


def heartbeat_lease(redis_client: Any, lease: QueueLease, consumer_name: str) -> bool:
    if lease.legacy or not lease.stream_key or not lease.message_id:
        return True
    if lease.consumer_name != consumer_name:
        return False
    evaluator = getattr(redis_client, "eval", None)
    if callable(evaluator):
        return bool(evaluator(
            _HEARTBEAT_LEASE_LUA,
            1,
            lease.stream_key,
            CONSUMER_GROUP,
            lease.message_id,
            consumer_name,
            lease.delivery_attempts,
        ))
    raise RuntimeError("Stream heartbeats require atomic Redis scripting")


def acknowledge_lease(redis_client: Any, lease: QueueLease) -> bool:
    if lease.legacy or not lease.stream_key or not lease.message_id:
        return True
    if not lease.consumer_name:
        return False
    evaluator = getattr(redis_client, "eval", None)
    base = _route_base(lease.queue_name)
    if callable(evaluator):
        keys = [lease.stream_key]
        arguments = [CONSUMER_GROUP, lease.message_id, lease.queue_name, lease.consumer_name, lease.delivery_attempts]
        if base:
            keys.extend([route_set_key(base), route_requirements_key(lease.queue_name), lease.queue_name])
        return bool(evaluator(_ACK_DELETE_LUA, len(keys), *keys, *arguments))
    # A read followed by XACK cannot fence a concurrent reclaim.
    raise RuntimeError("Stream acknowledgement requires atomic Redis scripting")


def queue_payloads(redis_client: Any, queue_name: str, *, include_leased: bool = True) -> list[str]:
    payloads: list[str] = []
    variants = [queue_name, *_known_routes(redis_client, queue_name)]
    for variant in variants:
        payloads.extend(_queue_payloads_one(redis_client, variant, include_leased=include_leased))
    return payloads


def _queue_payloads_one(redis_client: Any, queue_name: str, *, include_leased: bool) -> list[str]:
    payloads: list[str] = []
    if _has_streams(redis_client):
        key = stream_key(queue_name)
        try:
            rows = redis_client.xrange(key, min="-", max="+") or []
        except Exception:
            rows = []
        if rows and not include_leased:
            pending_rows = redis_client.xpending_range(
                key,
                CONSUMER_GROUP,
                min="-",
                max="+",
                count=max(1, len(rows)),
            )
            leased_ids = {
                _text(row.get("message_id") or row.get(b"message_id"))
                for row in pending_rows
            }
            rows = [row for row in rows if _text(row[0]) not in leased_ids]
        payloads.extend(payload for _, _, payload in _decode_messages([(key, rows)]))
    try:
        payloads.extend(_text(value) for value in (redis_client.lrange(queue_name, 0, -1) or []))
    except Exception:
        pass
    return payloads


def pending_depth(redis_client: Any, queue_name: str) -> int:
    """Return work not yet leased, including pre-upgrade list entries."""
    return sum(_pending_depth_one(redis_client, name) for name in [queue_name, *_known_routes(redis_client, queue_name)])


def _pending_depth_one(redis_client: Any, queue_name: str) -> int:
    try:
        legacy = int(redis_client.llen(queue_name) or 0)
    except Exception:
        legacy = 0
    if not _has_streams(redis_client):
        return legacy
    key = stream_key(queue_name)
    try:
        total = int(redis_client.xlen(key) or 0)
        pending = redis_client.xpending(key, CONSUMER_GROUP)
        leased = int((pending or {}).get("pending") or (pending or {}).get(b"pending") or 0)
        return legacy + max(0, total - leased)
    except Exception:
        return legacy


_CLEAR_PAGE_LUA = """
-- shakerscan:clear-page
local removed = {}
local function stage(payload)
  if #KEYS == 2 then
    local ok, job = pcall(cjson.decode, payload)
    if ok and type(job) == 'table' and type(job.job_id) == 'string' and job.job_id ~= '' then
      local verification = type(job.verification_id) == 'string' and job.verification_id or ''
      redis.call('SADD', KEYS[2], cjson.encode({verification,job.job_id}))
    end
  end
  table.insert(removed, payload)
end
if ARGV[1] == 'legacy' then
  local items = redis.call('LRANGE', KEYS[1], 0, tonumber(ARGV[2])-1)
  for _,payload in ipairs(items) do stage(payload) end
  if #items > 0 then redis.call('LTRIM', KEYS[1], #items, -1) end
  return removed
end
local rows = redis.call('XRANGE', KEYS[1], ARGV[2], ARGV[3], 'COUNT', 200)
local last = ''
for _,row in ipairs(rows) do
  last = row[1]
  if #redis.call('XPENDING', KEYS[1], ARGV[1], last, last, 1) == 0 then
    for i=1,#row[2],2 do
      if row[2][i] == ARGV[4] then
        stage(row[2][i+1])
        redis.call('XDEL', KEYS[1], last)
        break
      end
    end
  end
end
return {last,removed}
"""


def clear_unleased(redis_client: Any, queue_name: str, *, journal: str | None = None) -> list[str]:
    """Clear only waiting deliveries. Retest IDs survive until DB settlement commits."""
    deleted: list[str] = []
    for variant in [queue_name, *_known_routes(redis_client, queue_name)]:
        deleted.extend(_clear_unleased_one(redis_client, variant, journal=journal))
        _prune_empty_route(redis_client, variant)
    return deleted


def _clear_unleased_one(redis_client: Any, queue_name: str, *, journal: str | None = None) -> list[str]:
    deleted: list[str] = []
    extra = [journal] if journal else []
    if _has_streams(redis_client):
        key = stream_key(queue_name)
        tail = redis_client.xrevrange(key, count=1)
        if tail:
            ensure_consumer_group(redis_client, queue_name)
            start, end = "-", _text(tail[0][0])
            while True:
                last, removed = redis_client.eval(
                    _CLEAR_PAGE_LUA, 1 + len(extra), key, *extra, CONSUMER_GROUP, start, end, PAYLOAD_FIELD)
                deleted.extend(map(_text, removed))
                if not last or _text(last) == end:
                    break
                start = "(" + _text(last)
    remaining = redis_client.llen(queue_name)
    while remaining:
        removed = redis_client.eval(_CLEAR_PAGE_LUA, 1 + len(extra), queue_name, *extra, "legacy", min(200, remaining))
        if not removed:
            break
        deleted.extend(map(_text, removed))
        remaining -= len(removed)
    return deleted

# Bounded reads of the waiting work. ``queue_payloads`` returns every payload at once (one XRANGE
# over the whole stream); background sweeps and status reads use these instead, so a large backlog
# costs bounded pages and memory, and an incomplete read is reported rather than mistaken for
# absence.
QUEUE_SCAN_PAGE_SIZE = 500
QUEUE_SCAN_MAX_ENTRIES = max(1, int(os.environ.get("SHAKERSCAN_QUEUE_SCAN_MAX_ENTRIES", "20000") or 20000))


@dataclass
class QueueJobIds:
    """Job ids seen in a queue, and whether every entry was read."""

    job_ids: set[str]
    unleased_job_ids: set[str]
    malformed: int = 0
    entries: int = 0
    complete: bool = True
    leased_complete: bool = True
    error: bool = False  # Redis failed during the read

    def presence(self, job_id: str) -> bool | None:
        """True when seen, False when the whole queue was read without it, None when unknown."""
        if job_id in self.job_ids:
            return True
        return False if self.complete else None


def _payload_job_id(payload: Any) -> str:
    try:
        decoded = json.loads(payload) if isinstance(payload, (str, bytes)) else None
    except (TypeError, ValueError):
        return ""
    if not isinstance(decoded, dict):
        return ""
    return str(decoded.get("job_id") or "").strip()


def _leased_message_ids(redis_client: Any, key: str, *, limit: int, page_size: int) -> tuple[set[str], bool]:
    leased: set[str] = set()
    start = "-"
    while len(leased) < limit:
        rows = redis_client.xpending_range(key, CONSUMER_GROUP, min=start, max="+", count=page_size) or []
        for row in rows:
            leased.add(_text(row.get("message_id") or row.get(b"message_id")))
        if len(rows) < page_size:
            return leased, True
        start = "(" + _text(rows[-1].get("message_id") or rows[-1].get(b"message_id"))
    return leased, False


def scan_queue_job_ids(
    redis_client: Any,
    queue_name: str,
    *,
    wanted: Iterable[str] | None = None,
    track_unleased: bool = False,
    max_entries: int | None = None,
    page_size: int = QUEUE_SCAN_PAGE_SIZE,
) -> QueueJobIds:
    """Read the job ids of a queue (its routes and legacy list included) in bounded pages.

    ``wanted`` stops the read once every named job id was seen. ``max_entries`` (default
    ``SHAKERSCAN_QUEUE_SCAN_MAX_ENTRIES``, 20,000) caps the entries read; past it, and on any Redis
    error, the result is incomplete, never a proof of absence (``presence`` answers None). Callers
    deciding that work was lost (the lost-handoff sweep, the stale-parent and device reapers, the
    research reconciler) therefore leave such a job alone: while a backlog exceeds the bound, a
    lost handoff is neither resent nor flagged until the backlog drains below it.
    """
    limit = max(1, int(max_entries if max_entries is not None else QUEUE_SCAN_MAX_ENTRIES))
    page = max(1, int(page_size))
    remaining = {str(item) for item in wanted if item} if wanted is not None else None
    result = QueueJobIds(job_ids=set(), unleased_job_ids=set())
    if remaining is not None and not remaining:
        result.complete = False  # nothing asked for: nothing read
        return result

    def record(job_id: str, leased: bool) -> bool:
        """Record one entry; return False when the read should stop."""
        result.entries += 1
        if job_id:
            result.job_ids.add(job_id)
            if not leased:
                result.unleased_job_ids.add(job_id)
            if remaining is not None:
                remaining.discard(job_id)
        else:
            result.malformed += 1
        if remaining is not None and not remaining:
            result.complete = False
            return False
        if result.entries >= limit:
            result.complete = False
            return False
        return True

    try:
        variants = [queue_name, *_known_routes(redis_client, queue_name)]
    except Exception:
        result.complete = False
        result.error = True
        return result
    for variant in variants:
        try:
            if _has_streams(redis_client):
                key = stream_key(variant)
                leased: set[str] = set()
                if track_unleased:
                    try:
                        leased, leased_complete = _leased_message_ids(
                            redis_client, key, limit=limit, page_size=page)
                    except Exception as exc:
                        if not _is_nogroup_error(exc):
                            raise
                        leased_complete = True  # no group yet: nothing is leased
                    result.leased_complete = result.leased_complete and leased_complete
                start = "-"
                while True:
                    rows = redis_client.xrange(key, min=start, max="+", count=page) or []
                    for message_id, payload in [(mid, payload) for _s, mid, payload in _decode_messages([(key, rows)])]:
                        if not record(_payload_job_id(payload), message_id in leased):
                            return result
                    if len(rows) < page:
                        break
                    start = "(" + _text(rows[-1][0])
            offset = 0
            while True:
                values = redis_client.lrange(variant, offset, offset + page - 1) or []
                for value in values:
                    if not record(_payload_job_id(_text(value)), False):
                        return result
                if len(values) < page:
                    break
                offset += page
        except Exception:
            result.complete = False
            result.error = True
            return result
    return result
