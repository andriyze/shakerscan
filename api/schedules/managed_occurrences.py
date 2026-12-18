"""Durable managed scheduler intent. Opt-in; not a standalone scheduler replacement."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from uuid import UUID, uuid4
from .target_state import lock_active_schedule_target

SCHEMA = """
CREATE TABLE IF NOT EXISTS managed_schedule_occurrences (
    id UUID PRIMARY KEY,
    schedule_id UUID NOT NULL,
    gateway_origin TEXT NOT NULL,
    payload JSONB NOT NULL,
    due_at TIMESTAMPTZ NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending','accepted','denied')),
    lease_id UUID,
    lease_until TIMESTAMPTZ,
    scan_id UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX IF NOT EXISTS managed_schedule_one_pending
ON managed_schedule_occurrences(schedule_id) WHERE state='pending';
"""


async def initialize(pool):
    async with pool.acquire() as conn:
        await conn.execute(SCHEMA)


DISPATCHABLE_PER_TICK = 200


async def fetch_dispatchable(pool, *, now, limit=DISPATCHABLE_PER_TICK):
    """Include unresolved active intent even if its next cadence was edited.

    Paused schedules are not dispatched: a retry may still create work at the
    gateway. Their pending receipts require a future read-only reconciliation path.
    """
    # Two index-friendly halves (due by next_run_at; holding a pending occurrence) instead of one
    # OR that scanned every schedule, most overdue first, bounded per tick.
    async with pool.acquire() as conn:
        return list(await conn.fetch(
            """SELECT s.*, t.url AS target_url FROM schedules s
            JOIN targets t ON t.id=s.target_id
            WHERE s.is_active=true AND t.is_active=true AND s.id IN (
                SELECT id FROM schedules WHERE is_active=true AND next_run_at <= $1
                UNION
                SELECT o.schedule_id FROM managed_schedule_occurrences o WHERE o.state='pending'
            )
            AND NOT EXISTS (SELECT 1 FROM managed_schedule_occurrences held
                WHERE held.schedule_id=s.id AND held.state='pending' AND held.lease_until > $1)
            ORDER BY s.next_run_at NULLS FIRST, s.id
            LIMIT $2""",
            now, max(1, int(limit)),
        ))


async def defer_invalid(pool, schedule, now):
    """Quarantine a rejected revision for one interval, preserving edits and pending intent."""
    async with pool.acquire() as conn, conn.transaction():
        await conn.fetchrow("SELECT id FROM schedules WHERE id=$1 FOR UPDATE", schedule["id"])
        pending = await conn.fetchval("""UPDATE managed_schedule_occurrences
            SET lease_until=$2 WHERE schedule_id=$1 AND state='pending'
            AND (lease_until IS NULL OR lease_until <= $3) RETURNING id""",
            schedule["id"], now + timedelta(minutes=15), now)
        if not pending:
            await conn.execute("""UPDATE schedules SET next_run_at=$2
                WHERE id=$1 AND is_active AND next_run_at=$3 AND updated_at IS NOT DISTINCT FROM $4
                AND NOT EXISTS (SELECT 1 FROM managed_schedule_occurrences
                    WHERE schedule_id=$1 AND state='pending')""",
                schedule["id"], now + timedelta(minutes=15), schedule["next_run_at"], schedule["updated_at"])


async def claim(pool, schedule_id, gateway_origin, validated_payload, *, now):
    """Freeze a validated, opaque-reference-only public Scan request once.

    An unresolved occurrence keeps its original payload and gateway across config
    edits and retries. Callers must use the returned fields, not their new input.
    No token or raw target credential belongs in validated_payload. It may be a
    synchronous validation factory accepting the locked current schedule, invoked
    only for a new occurrence, never to
    reinterpret already-persisted intent after an edit.
    """
    schedule_id = UUID(str(schedule_id))
    if now.tzinfo is None:
        raise ValueError("An aware UTC-compatible timestamp is required")
    async with pool.acquire() as conn, conn.transaction():
        target = await lock_active_schedule_target(conn, schedule_id)
        if target is None:
            return None
        schedule = await conn.fetchrow(
            "SELECT * FROM schedules WHERE id=$1 FOR UPDATE",
            schedule_id,
        )
        if not schedule or not schedule["is_active"]:
            return None
        row = await conn.fetchrow(
            "SELECT * FROM managed_schedule_occurrences WHERE schedule_id=$1 AND state='pending'",
            schedule_id,
        )
        if row and row["gateway_origin"] != gateway_origin:
            raise ValueError("Pending occurrence requires original gateway reconciliation")
        if row and row["lease_until"] and row["lease_until"] > now:
            return None
        created = row is None
        if not row:
            if not schedule["next_run_at"] or schedule["next_run_at"] > now:
                return None
            if callable(validated_payload):
                current = dict(schedule)
                current["target_url"] = target['url']
                payload = validated_payload(current)
            else:
                payload = validated_payload
            row = await conn.fetchrow(
                """INSERT INTO managed_schedule_occurrences
                (id,schedule_id,gateway_origin,payload,due_at,state)
                VALUES($1,$2,$3,$4,$5,'pending') RETURNING *""",
                uuid4(),
                schedule_id,
                gateway_origin,
                json.dumps(payload),
                schedule["next_run_at"],
            )
        row = await conn.fetchrow(
            """UPDATE managed_schedule_occurrences SET lease_id=$1,lease_until=$2
            WHERE id=$3 RETURNING *""",
            uuid4(),
            now + timedelta(minutes=2),
            row["id"],
        )
        result = dict(row)
        result["new_occurrence"] = created
        # Cadence must come from the same locked row as the claim, not the
        # earlier dispatchable-list snapshot. Never persist this mutable view.
        result["schedule"] = dict(schedule)
        if isinstance(result["payload"], str):
            result["payload"] = json.loads(result["payload"])
        return result


async def settle(
    pool, occurrence_id, lease_id, *, state, next_run_at=None, scan_id=None,
):
    """Commit receipt and cadence together; uncertain outcomes remain pending.

    A stale lease cannot settle work claimed by another process. Deleting a
    schedule does not delete this durable receipt. Never fall back to local enqueue.
    """
    if state not in {"retry", "accepted", "denied"}:
        raise ValueError("Invalid occurrence outcome")
    if state != "retry" and (
        not isinstance(next_run_at, datetime) or next_run_at.tzinfo is None
    ):
        raise ValueError("Terminal outcomes require the next scheduled time")
    if state == "accepted" and not scan_id:
        raise ValueError("Accepted admission requires a scan ID")
    identifier = UUID(str(scan_id)) if scan_id else None
    async with pool.acquire() as conn, conn.transaction():
        owner = await conn.fetchval(
            "SELECT schedule_id FROM managed_schedule_occurrences WHERE id=$1",
            UUID(str(occurrence_id)),
        )
        if owner is None:
            return False
        # Same lock order as claim: schedule first, then occurrence.
        await conn.fetchrow("SELECT id FROM schedules WHERE id=$1 FOR UPDATE", owner)
        row = await conn.fetchrow(
            """UPDATE managed_schedule_occurrences
            SET state=$1,scan_id=$2,lease_id=NULL,lease_until=NULL
            WHERE id=$3 AND lease_id=$4 AND state='pending'
            RETURNING schedule_id,due_at""",
            "pending" if state == "retry" else state,
            identifier,
            UUID(str(occurrence_id)),
            UUID(str(lease_id)),
        )
        if not row:
            return False
        if state != "retry":
            # Timing edits replace next_run_at; a rename changes only updated_at.
            # Fence on the occurrence due time so unrelated edits cannot cause
            # the same cadence slot to be admitted again on the next tick.
            await conn.execute(
                """UPDATE schedules SET next_run_at=CASE
                    WHEN is_active=true AND next_run_at IS NOT DISTINCT FROM $4
                    THEN $1 ELSE next_run_at END,
                updated_at=NOW(),
                last_run_at=CASE WHEN $3 THEN NOW() ELSE last_run_at END
                WHERE id=$2""",
                next_run_at,
                row["schedule_id"],
                state == "accepted",
                row["due_at"],
            )
        return True
