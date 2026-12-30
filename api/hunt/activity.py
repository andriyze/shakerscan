"""What changed for a Hunt since it last looked, so a planner can wait instead of polling.

A capability call already holds until its action settles (or hands back ``running``), and a
permission request can be waited on by id. What a planner with several things in flight lacked is one
read that returns as soon as *anything* it is waiting for changes: one of its actions settling, a
person deciding one of its permission requests, or a lead on its target moving (another Hunt
claiming or settling it).

``activity_since`` is that read, as ids and states only: no text from the target, a planner or an
operator. The cursor is opaque. It restarts slightly before the time of the read, so a row committed
late is not missed, and carries what was already reported inside that overlap, so a row is normally
reported once. A burst larger than a page can repeat a row; it never skips one. Reading it grants nothing and changes nothing.
"""
from __future__ import annotations

import base64
import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

SETTLED_STATES = ("completed", "partial", "failed", "blocked", "cancelled")
IN_FLIGHT_STATES = ("reserved", "running")
#: A row whose timestamp is its transaction's start can commit this long after a read and still be seen.
OVERLAP = timedelta(seconds=5)
#: Below the MCP client's default request timeout, so a wait ends before the client gives up.
MAX_WAIT_SECONDS = 15
MAX_ITEMS = 50
MAX_CURSOR_CHARS = 8192


class ActivityQueryError(ValueError):
    """A filter this read does not take, or a cursor it did not issue."""


_END = uuid.UUID(int=(1 << 128) - 1)
_FEEDS = ("actions", "permissions", "leads")
_Position = tuple[datetime, uuid.UUID]


def _marker(token: str) -> str:
    # Fixed-size overlap markers keep three full pages within the MCP wire limit.
    return hashlib.sha256(token.encode()).hexdigest()[:32]


def _is_hex_marker(token: str) -> bool:
    return len(token) == 32 and all(ch in "0123456789abcdef" for ch in token)


def encode_cursor(after: datetime, seen: list[str], *, positions: dict[str, _Position] | None = None,
                  baseline: tuple[datetime, str] | None = None,
                  action_id: uuid.UUID | None = None) -> str:
    data: dict[str, Any] = {"t": after.isoformat(), "s": seen}
    if baseline:
        data["b"] = [baseline[0].isoformat(), baseline[1]]
    if positions is not None:
        data["p"] = {key: [at.isoformat(), str(row_id)] for key, (at, row_id) in positions.items()}
    if action_id is not None:
        data["a"] = str(action_id)
    raw = json.dumps(data, separators=(",", ":")).encode()
    if baseline and len(raw) > MAX_CURSOR_CHARS * 3 // 4:
        # Leave room for in-flight transactions even with three full feeds.
        normalized = [item if _is_hex_marker(item) else _marker(item) for item in seen]
        data["s"] = []
        data["markers"] = base64.b64encode(bytes.fromhex("".join(normalized))).decode()
        raw = json.dumps(data, separators=(",", ":")).encode()
    elif positions is None and len(raw) > MAX_CURSOR_CHARS * 3 // 4:
        return encode_cursor(after, [_marker(token) for token in seen], positions={}, action_id=action_id)
    cursor = base64.urlsafe_b64encode(raw).decode().rstrip("=")
    if len(cursor) > MAX_CURSOR_CHARS:
        raise ActivityQueryError("Activity cursor exceeded its size limit")
    return cursor


def _read_cursor(
    cursor: Any,
) -> tuple[datetime, frozenset[str], dict[str, _Position], tuple[datetime, str] | None, uuid.UUID | None]:
    if not isinstance(cursor, str) or not cursor or len(cursor) > MAX_CURSOR_CHARS:
        raise ActivityQueryError("after must be the cursor a previous activity read returned")
    try:
        data = json.loads(base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)))
        after = datetime.fromisoformat(data["t"])
        if after.tzinfo is None or not isinstance(data["s"], list):
            raise ValueError
        seen = frozenset(str(item) for item in data["s"])
        if "markers" in data:
            packed = base64.b64decode(data["markers"], validate=True)
            if len(packed) % 16 or len(packed) > 16 * MAX_ITEMS * len(_FEEDS):
                raise ValueError
            seen = frozenset(packed[i:i + 16].hex() for i in range(0, len(packed), 16))
        baseline = None
        if "b" in data:
            stamp, snapshot = data["b"]
            at = datetime.fromisoformat(stamp)
            low, high, active = snapshot.split(":")
            ids = active.split(",") if active else []
            if at.tzinfo is None or not all(n.isascii() and n.isdecimal() and len(n) <= 20
                                            for n in [low, high, *ids]):
                raise ValueError
            xmin, xmax, *xip = map(int, [low, high, *ids])
            # pg_snapshot rejects reserved transaction IDs in every epoch.
            if xmin > xmax or xmax >= 2**64 or any(x % 2**32 < 3 for x in (xmin, xmax, *xip)):
                raise ValueError
            if any(not xmin <= x < xmax for x in xip) or any(a >= b for a, b in zip(xip, xip[1:])):
                raise ValueError
            baseline = (at, snapshot)
        positions = {}
        for key, (stamp, row_id) in data.get("p", {}).items():
            at = datetime.fromisoformat(stamp)
            if key not in _FEEDS or at.tzinfo is None:
                raise ValueError
            positions[key] = (at, uuid.UUID(row_id))
        scoped_action = uuid.UUID(data["a"]) if "a" in data and data["a"] is not None else None
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise ActivityQueryError("after must be the cursor a previous activity read returned") from None
    return after, seen, positions, baseline, scoped_action


def decode_cursor(cursor: Any) -> tuple[datetime, frozenset[str]]:
    after, seen, _, _, _ = _read_cursor(cursor)
    return after, seen


def parse_filters(filters: Mapping[str, Any] | None) -> tuple[str | None, int, uuid.UUID | None]:
    supplied = dict(filters or {})
    unknown = set(supplied) - {"after", "wait_seconds", "action_id"}
    if unknown:
        raise ActivityQueryError("Unsupported activity filters: " + ", ".join(sorted(unknown)))
    wait = supplied.get("wait_seconds", 0)
    if isinstance(wait, bool) or not isinstance(wait, int) or not 0 <= wait <= MAX_WAIT_SECONDS:
        raise ActivityQueryError(f"wait_seconds is an integer from 0 to {MAX_WAIT_SECONDS}")
    after = supplied.get("after")
    scoped_cursor_action = None
    if after is not None:
        _, _, _, _, scoped_cursor_action = _read_cursor(after)
    try:
        action_id = uuid.UUID(supplied["action_id"]) if "action_id" in supplied else None
    except (ValueError, TypeError, AttributeError):
        raise ActivityQueryError("action_id must be a UUID") from None
    if scoped_cursor_action is not None and action_id != scoped_cursor_action:
        raise ActivityQueryError("after cursor is scoped to a specific action_id")
    # Waiting without an after cursor takes a baseline at the first read.
    return after, wait, action_id


def _after_snapshot(param: str) -> str:
    """SQL for a row not visible at the baseline. Only bind placeholders go into param."""
    # xmin stores just the low 32 bits. For rows in the overlap, the nearest
    # epoch to the snapshot's xmax recovers the full xid even across a wrap.
    # Reserved XIDs (including FrozenTransactionId) never acquire an epoch.
    # Keep arithmetic unsigned-range safe at the first and last epoch.
    return f"""({param}::text IS NULL OR (
        SELECT xid >= 3 AND NOT pg_visible_in_snapshot(
            (xid + 4294967296 * greatest(0, least(4294967295,
                round((pg_snapshot_xmax(snap)::text::numeric - xid) / 4294967296))))::text::xid8,
            snap)
        FROM (SELECT xmin::text::bigint AS xid, {param}::text::pg_snapshot AS snap) AS baseline
    ))"""


async def activity_since(conn: Any, run: Mapping[str, Any], after: str | None, *,
                         action_id: uuid.UUID | None = None) -> dict[str, Any]:
    """This Hunt's settled actions, decided permission requests and its target's moved leads since ``after``."""
    hunt = uuid.UUID(str(run["id"]))
    owner = f"hunt:{run['id']}"
    target = run.get("device_target_id") or run.get("target_id")
    # Every commit visible in the baseline must precede its retirement time.
    snapshot = await conn.fetchval("SELECT pg_current_snapshot()::text") if after is None else None
    now = await conn.fetchval("SELECT clock_timestamp()")
    in_flight = int(await conn.fetchval(
        "SELECT count(*) FROM hunt_actions WHERE hunt_run_id=$1 AND status = ANY($2::text[])",
        hunt, list(IN_FLIGHT_STATES)) or 0)
    actions: list[dict[str, Any]] = []
    permissions: list[dict[str, Any]] = []
    leads: list[dict[str, Any]] = []
    reported: list[str] = []
    horizon = now - OVERLAP
    if after is None:
        # One MVCC snapshot covers any number of already settled rows. A time
        # cutoff alone would also suppress transactions still open at this read.
        return _response(now, in_flight, encode_cursor(horizon, [], baseline=(now, snapshot), action_id=action_id),
                         actions, permissions, leads, [])
    since, seen, positions, baseline, cursor_action = _read_cursor(after)
    if cursor_action is not None and action_id != cursor_action:
        raise ActivityQueryError("after cursor is scoped to a specific action_id")
    snapshot = baseline[1] if baseline else None
    more_feeds: list[str] = []

    def page(feed, rows, column):
        # Seek independently so a busy feed never advances a quieter feed's watermark.
        # No position passes the horizon, even on overflow: a transaction still open can commit a
        # row that sorts before this page's last one. Past a full page inside the overlap, the rest
        # follows as the horizon moves (at most OVERLAP later).
        start = positions.get(feed, (since, _END))
        if len(rows) > MAX_ITEMS:
            rows = rows[:MAX_ITEMS]
            last = rows[-1]
            positions[feed] = min((last[column], uuid.UUID(str(last["id"]))), (horizon, _END))
            more_feeds.append(feed)
        else:
            positions[feed] = max(start, (horizon, _END))
        return rows

    def fresh(token, at, row_id, feed):
        marker = _marker(token)
        if (at, uuid.UUID(str(row_id))) > positions[feed]:
            reported.append(marker)
        # Accept pre-upgrade cursors containing plain tokens.
        return marker not in seen and token not in seen

    rows = await conn.fetch(
            f"""SELECT id, capability_name, status, COALESCE(completed_at, started_at) AS at
               FROM hunt_actions
               WHERE hunt_run_id=$1 AND status = ANY($2::text[])
                 AND ($7::uuid IS NULL OR id=$7)
                 AND {_after_snapshot('$3')}
                 AND (COALESCE(completed_at, started_at), id) > ($4::timestamptz, $5::uuid)
               ORDER BY at, id LIMIT $6""", hunt, list(SETTLED_STATES), snapshot,
            *positions.get("actions", (since, _END)), MAX_ITEMS + 1, action_id)
    for row in page("actions", rows, "at"):
        token = f"a:{row['id']}"
        if fresh(token, row["at"], row["id"], "actions"):
            actions.append({"action_id": str(row["id"]), "capability": row["capability_name"],
                            "status": row["status"], "at": row["at"].isoformat()})
    if action_id is None:
        rows = await conn.fetch(
            f"""SELECT id, kind, status, COALESCE(updated_at, decided_at) AS settled_at
               FROM hunt_permission_requests
               WHERE hunt_run_id=$1 AND decided_at IS NOT NULL
                 AND {_after_snapshot('$2')}
                 AND (COALESCE(updated_at, decided_at), id) > ($3::timestamptz, $4::uuid)
               ORDER BY settled_at, id LIMIT $5""",
            hunt, snapshot, *positions.get("permissions", (since, _END)), MAX_ITEMS + 1)
        for row in page("permissions", rows, "settled_at"):
            token = f"p:{row['id']}:{row['status']}"
            if fresh(token, row["settled_at"], row["id"], "permissions"):
                permissions.append({"request_id": str(row["id"]), "kind": row["kind"], "status": row["status"],
                                    "at": row["settled_at"].isoformat()})
        if target is not None:
            rows = await conn.fetch(
                f"""SELECT id, status, version, claim_owner, claim_lease_expires_at, updated_at
                   FROM hypotheses
                   WHERE target_id=$1 AND (updated_at, id) > ($3::timestamptz, $4::uuid)
                     AND {_after_snapshot('$2')}
                     AND NOT (metadata_json ? 'hunt_withheld')
                   ORDER BY updated_at, id LIMIT $5""", uuid.UUID(str(target)), snapshot,
                *positions.get("leads", (since, _END)), MAX_ITEMS + 1)
            for row in page("leads", rows, "updated_at"):
                token = f"l:{row['id']}:{row['version']}"
                held = bool(row["claim_owner"] == owner and row["claim_lease_expires_at"]
                            and row["claim_lease_expires_at"] > now)
                if fresh(token, row["updated_at"], row["id"], "leads"):
                    leads.append({"hypothesis_id": str(row["id"]), "status": row["status"],
                                  "version": row["version"], "held_by_this_hunt": held,
                                  "at": row["updated_at"].isoformat()})
    else:
        positions = {"actions": positions["actions"]}
    cursor_time = min(at for at, _ in positions.values())
    if baseline and cursor_time > baseline[0]:
        baseline = None
    cursor = encode_cursor(cursor_time, reported, positions=positions, baseline=baseline, action_id=action_id)
    return _response(now, in_flight, cursor, actions, permissions, leads, more_feeds)


def _response(now, in_flight, cursor, actions, permissions, leads, more_feeds):
    changed = bool(actions or permissions or leads)
    return {"kind": "activity", "supported": True, "changed": changed,
            "more": bool(more_feeds), "more_feeds": more_feeds, "actions": actions,
            "permission_requests": permissions, "leads": leads, "in_flight_actions": in_flight,
            "cursor": cursor, "as_of": now.astimezone(timezone.utc).isoformat(),
            "rows": [], "count": 0, "has_more": False, "next_cursor": None,
            "next": ("Pass cursor as filter.after (with wait_seconds up to "
                     f"{MAX_WAIT_SECONDS}) to wait for the next change.")}
