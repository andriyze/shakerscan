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


def encode_cursor(after: datetime, seen: list[str], *, positions: dict[str, _Position] | None = None) -> str:
    data = {"t": after.isoformat(), "s": seen}
    if positions is not None:
        data["p"] = {key: [at.isoformat(), str(row_id)] for key, (at, row_id) in positions.items()}
    raw = json.dumps(data, separators=(",", ":")).encode()
    if positions is None and len(raw) > MAX_CURSOR_CHARS * 3 // 4:
        return encode_cursor(after, [_marker(token) for token in seen], positions={})
    cursor = base64.urlsafe_b64encode(raw).decode().rstrip("=")
    if len(cursor) > MAX_CURSOR_CHARS:
        raise ActivityQueryError("Activity cursor exceeded its size limit")
    return cursor


def _read_cursor(cursor: Any) -> tuple[datetime, frozenset[str], dict[str, _Position]]:
    if not isinstance(cursor, str) or not cursor or len(cursor) > MAX_CURSOR_CHARS:
        raise ActivityQueryError("after must be the cursor a previous activity read returned")
    try:
        data = json.loads(base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)))
        after = datetime.fromisoformat(data["t"])
        if after.tzinfo is None or not isinstance(data["s"], list):
            raise ValueError
        seen = frozenset(str(item) for item in data["s"])
        positions = {}
        for key, (stamp, row_id) in data.get("p", {}).items():
            at = datetime.fromisoformat(stamp)
            if key not in _FEEDS or at.tzinfo is None:
                raise ValueError
            positions[key] = (at, uuid.UUID(row_id))
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise ActivityQueryError("after must be the cursor a previous activity read returned") from None
    return after, seen, positions


def decode_cursor(cursor: Any) -> tuple[datetime, frozenset[str]]:
    after, seen, _ = _read_cursor(cursor)
    return after, seen


def parse_filters(filters: Mapping[str, Any] | None) -> tuple[str | None, int]:
    supplied = dict(filters or {})
    unknown = set(supplied) - {"after", "wait_seconds"}
    if unknown:
        raise ActivityQueryError("Unsupported activity filters: " + ", ".join(sorted(unknown)))
    wait = supplied.get("wait_seconds", 0)
    if isinstance(wait, bool) or not isinstance(wait, int) or not 0 <= wait <= MAX_WAIT_SECONDS:
        raise ActivityQueryError(f"wait_seconds is an integer from 0 to {MAX_WAIT_SECONDS}")
    after = supplied.get("after")
    if after is not None:
        decode_cursor(after)
    # A wait without after waits from now (the server takes the baseline read itself): agents kept
    # asking to wait first and were refused until they read a cursor.
    return after, wait


async def activity_since(conn: Any, run: Mapping[str, Any], after: str | None) -> dict[str, Any]:
    """This Hunt's settled actions, decided permission requests and its target's moved leads since ``after``."""
    hunt = uuid.UUID(str(run["id"]))
    owner = f"hunt:{run['id']}"
    target = run.get("device_target_id") or run.get("target_id")
    now = await conn.fetchval("SELECT clock_timestamp()")
    in_flight = int(await conn.fetchval(
        "SELECT count(*) FROM hunt_actions WHERE hunt_run_id=$1 AND status = ANY($2::text[])",
        hunt, list(IN_FLIGHT_STATES)) or 0)
    actions: list[dict[str, Any]] = []
    permissions: list[dict[str, Any]] = []
    leads: list[dict[str, Any]] = []
    reported: list[str] = []
    horizon = now - OVERLAP
    baseline = after is None
    since, seen, positions = (horizon, frozenset(), {}) if baseline else _read_cursor(after)
    more = False

    def page(feed, rows, column):
        # Seek independently so a busy feed never advances a quieter feed's watermark.
        # No position passes the horizon, even on overflow: a transaction still open can commit a
        # row that sorts before this page's last one. Past a full page inside the overlap, the rest
        # follows as the horizon moves (at most OVERLAP later), and a busy baseline can report rows
        # that settled just before it.
        nonlocal more
        start = positions.get(feed, (since, _END))
        if len(rows) > MAX_ITEMS:
            rows = rows[:MAX_ITEMS]
            last = rows[-1]
            positions[feed] = min((last[column], uuid.UUID(str(last["id"]))), (horizon, _END))
            more = not baseline
        else:
            positions[feed] = max(start, (horizon, _END))
        return rows

    def fresh(token, at, feed):
        marker = _marker(token)
        if at >= positions[feed][0]:
            reported.append(marker)
        # Accept pre-upgrade cursors containing plain tokens.
        return not baseline and marker not in seen and token not in seen

    order = "DESC" if baseline else "ASC"
    rows = await conn.fetch(
            f"""SELECT id, capability_name, status, COALESCE(completed_at, started_at) AS at
               FROM hunt_actions
               WHERE hunt_run_id=$1 AND status = ANY($2::text[])
                 AND (COALESCE(completed_at, started_at), id) > ($3::timestamptz, $4::uuid)
               ORDER BY at {order}, id {order} LIMIT $5""", hunt, list(SETTLED_STATES),
            *positions.get("actions", (since, _END)), MAX_ITEMS + 1)
    for row in page("actions", rows, "at"):
        token = f"a:{row['id']}"
        if fresh(token, row["at"], "actions"):
            actions.append({"action_id": str(row["id"]), "capability": row["capability_name"],
                            "status": row["status"], "at": row["at"].isoformat()})
    rows = await conn.fetch(
        f"""SELECT id, kind, status, decided_at, COALESCE(updated_at, decided_at) AS settled_at
           FROM hunt_permission_requests
           WHERE hunt_run_id=$1 AND decided_at IS NOT NULL
             AND (COALESCE(updated_at, decided_at), id) > ($2::timestamptz, $3::uuid)
           ORDER BY settled_at {order}, id {order} LIMIT $4""",
        hunt, *positions.get("permissions", (since, _END)), MAX_ITEMS + 1)
    for row in page("permissions", rows, "settled_at"):
        token = f"p:{row['id']}:{row['status']}"
        if fresh(token, row["settled_at"], "permissions"):
            permissions.append({"request_id": str(row["id"]), "kind": row["kind"], "status": row["status"],
                                "at": row["decided_at"].isoformat()})
    if target is not None:
        rows = await conn.fetch(
            f"""SELECT id, status, version, claim_owner, claim_lease_expires_at, updated_at
               FROM hypotheses
               WHERE target_id=$1 AND (updated_at, id) > ($2::timestamptz, $3::uuid)
                 AND NOT (metadata_json ? 'hunt_withheld')
               ORDER BY updated_at {order}, id {order} LIMIT $4""", uuid.UUID(str(target)),
            *positions.get("leads", (since, _END)), MAX_ITEMS + 1)
        for row in page("leads", rows, "updated_at"):
            token = f"l:{row['id']}:{row['version']}"
            held = bool(row["claim_owner"] == owner and row["claim_lease_expires_at"]
                        and row["claim_lease_expires_at"] > now)
            if fresh(token, row["updated_at"], "leads"):
                leads.append({"hypothesis_id": str(row["id"]), "status": row["status"],
                              "version": row["version"], "held_by_this_hunt": held,
                              "at": row["updated_at"].isoformat()})
    cursor_time = min(at for at, _ in positions.values())
    changed = bool(actions or permissions or leads)
    return {"kind": "activity", "supported": True, "changed": changed, "more": more, "actions": actions,
            "permission_requests": permissions, "leads": leads, "in_flight_actions": in_flight,
            "cursor": encode_cursor(cursor_time, reported, positions=positions), "as_of": now.astimezone(timezone.utc).isoformat(),
            "rows": [], "count": 0, "has_more": False, "next_cursor": None,
            "next": ("Pass cursor as filter.after (with wait_seconds up to "
                     f"{MAX_WAIT_SECONDS}) to wait for the next change.")}
