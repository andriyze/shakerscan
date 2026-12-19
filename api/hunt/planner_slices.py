"""Budget slices and fair long-action shares for the planner slots of one Hunt (RFC phase 3).

Several planner slots share one Hunt budget (``planner_slots``). Without a bound, one busy
sub-planner can use up what the others needed. Two bounds, both narrowing only:

* **A slice** is a ceiling on some ledger dimensions for one sub-planner slot, set by the lead
  planner. Admission checks the slot's settled-plus-held use against it in the same transaction,
  under the Hunt row lock, that checks the Hunt's own ceiling. Each slice dimension is at most the
  Hunt's ceiling, and the slices of all slots together never exceed it. A slice is a ceiling, not
  a reservation: budget no slice holds back stays shared, and the Hunt's ceiling still binds
  every call. Raising the Hunt's budget is still only a person's ``budget.raise``.
* **A fair share** of the Hunt's long in-flight slots (``agent_job_concurrency``): while two or
  more planner slots have long work in flight, each holds at most an equal share of what the
  engine leaves free, so one slot queueing many verifiers cannot starve the others. A single
  planner is never affected.

The lead also shapes a slot in two more narrowing ways. **Principal affinity** (a slice's
``principals``) limits which identities the slot's calls may use, so two sub-planners do not
share one signed-in session whose refresh or CSRF tokens either would rotate under the other.
**Closing** a slot (``POST .../planner-slots/{slot}/close``) gives its leads back to the board
at once instead of after their claim lease, and admits nothing more from it: a crashed or
finished sub-planner leaves no lead locked, and a stale session cannot come back under that name
(the lead starts another slot instead).

Refusals here reserve and record nothing; the same idempotency key can be sent again. The lead is
not authenticated on a local engine (a slot is self-named), so a slice is coordination between
cooperating planners, never a security boundary: the Hunt's own ceilings and approvals are.
"""
from __future__ import annotations

from collections.abc import Mapping
import json
from typing import Any
import uuid

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field, StrictInt

from .planner_slots import (
    ENGINE, LEAD, SLOT_PATTERN as SLOT_NAME, PlannerSlotError, current_slot, parse_slot, require_lead,
)

#: Created at startup with the other Hunt tables (``targets/asset_migration.py``) and in init.sql.
PLANNER_SLICE_SCHEMA_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS hunt_planner_slices (
        hunt_run_id UUID NOT NULL REFERENCES hunt_runs(id) ON DELETE CASCADE,
        slot TEXT NOT NULL CHECK (slot ~ '^[a-z][a-z0-9_-]{0,31}$' AND slot NOT IN ('lead', 'engine')),
        limits_json JSONB NOT NULL CHECK (jsonb_typeof(limits_json) = 'object'),
        revision INTEGER NOT NULL CHECK (revision > 0),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        PRIMARY KEY (hunt_run_id, slot)
    )
    """,
    "ALTER TABLE hunt_planner_slices ADD COLUMN IF NOT EXISTS principals TEXT[]",
    "ALTER TABLE hunt_planner_slices ADD COLUMN IF NOT EXISTS closed_at TIMESTAMPTZ",
)
MAX_SLOT_PRINCIPALS = 8

#: What a reservation counts toward its slot: what it holds while live, what it settled after.
_RESERVATION_USE_SQL = """
    SELECT key, SUM(value::numeric)::bigint AS used
    FROM budget_reservations r
    JOIN hunt_actions a ON a.id::text = r.action_id AND a.hunt_run_id = $1
    CROSS JOIN LATERAL jsonb_each_text(
        CASE WHEN r.status IN ('requested', 'reserved', 'running') THEN r.requested_json
             ELSE r.actual_json END) AS use(key, value)
    WHERE r.owner_kind = 'hunt' AND r.owner_id = $1::text AND a.planner_slot = $2
      AND use.value ~ '^[0-9]+(\\.[0-9]+)?$'
    GROUP BY key
"""


class SliceError(ValueError):
    """A slice the Hunt's budget cannot hold, or a dimension it does not have."""


def validate_slice(
    limits: Mapping[str, Any], *, hunt_limits: Mapping[str, int], other_slices: Mapping[str, Mapping[str, int]],
) -> dict[str, int]:
    """A slice as stored: known ledger dimensions, whole numbers, within the Hunt's ceiling together
    with every other slot's slice. Empty limits leave the slot bound by the Hunt's budget alone."""
    unknown = sorted(set(limits) - set(hunt_limits))
    if unknown:
        raise SliceError("unknown ledger dimensions: " + ", ".join(unknown)
                         + "; this Hunt's are " + ", ".join(sorted(hunt_limits)))
    clean: dict[str, int] = {}
    for key, value in limits.items():
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise SliceError(f"{key} is a whole number of at least 0")
        taken = sum(int(other.get(key) or 0) for other in other_slices.values())
        if taken + value > int(hunt_limits[key]):
            raise SliceError(
                f"{key}: {value} with the other slots' {taken} exceeds this Hunt's {hunt_limits[key]}; "
                "slices only divide the Hunt's budget, and a person raises the budget itself")
        clean[key] = value
    return clean


def validate_principals(principals: list[str] | None) -> list[str] | None:
    """A slot's principal affinity as stored: the signed-in principal slots it may use, normalized.

    Requests with no identity touch no session, so they are always allowed and ``anonymous`` is
    not stored; an empty list keeps the slot to anonymous requests."""
    if principals is None:
        return None
    try:
        from agent_tools import normalize_principal_slot
    except ModuleNotFoundError:  # package import layout
        from api.agent_tools import normalize_principal_slot
    clean: list[str] = []
    for value in principals:
        name = normalize_principal_slot(value)
        if not SLOT_NAME.fullmatch(name):
            raise SliceError(f"principal {value!r} is not a principal slot name")
        if name != "anonymous" and name not in clean:
            clean.append(name)
    if len(clean) > MAX_SLOT_PRINCIPALS:
        raise SliceError(f"principals names at most {MAX_SLOT_PRINCIPALS} principal slots")
    return clean


def call_principals(capability: str, values: Mapping[str, Any], principal_slot: str | None) -> set[str]:
    """The signed-in identities one admitted call uses, as admission resolved them."""
    used = {str(principal_slot or "anonymous")} - {"anonymous"}
    if capability == "authz.verify" and values.get("primary_principal"):
        used |= {"primary", "secondary"}
    return used


def slice_shortages(
    slice_limits: Mapping[str, int], used: Mapping[str, int], charges: Mapping[str, Any],
) -> dict[str, dict[str, int]]:
    """The slice dimensions this charge would take past their ceiling."""
    shortages: dict[str, dict[str, int]] = {}
    for key, limit in slice_limits.items():
        charge = int(charges.get(key) or 0)
        if charge and int(used.get(key) or 0) + charge > int(limit):
            shortages[key] = {"limit": int(limit), "used": int(used.get(key) or 0), "charge": charge}
    return shortages


def long_share(*, caller: str, planner_slots_in_flight: list[str], allowed: int, engines: int) -> int | None:
    """How many long actions ``caller`` may hold while other planner slots also have long work in
    flight; None when it is the only planner slot (no share applies)."""
    slots = set(planner_slots_in_flight) | {caller}
    if len(slots) < 2:
        return None
    planner_capacity = max(1, int(allowed) - int(engines))
    return max(1, planner_capacity // len(slots))


async def load_slices(conn: Any, hunt_id: Any) -> dict[str, dict[str, int]]:
    rows = await conn.fetch("SELECT slot, limits_json FROM hunt_planner_slices WHERE hunt_run_id=$1",
                            uuid.UUID(str(hunt_id)))
    return {str(row["slot"]): {str(k): int(v) for k, v in _loads(row["limits_json"]).items()} for row in rows}


async def load_slot_rows(conn: Any, hunt_id: Any) -> dict[str, dict[str, Any]]:
    """Every shaped slot of the Hunt: its slice limits, principals (None for any) and close time."""
    rows = await conn.fetch(
        "SELECT slot, limits_json, principals, closed_at FROM hunt_planner_slices WHERE hunt_run_id=$1",
        uuid.UUID(str(hunt_id)))
    return {str(row["slot"]): {
        "limits": {str(k): int(v) for k, v in _loads(row["limits_json"]).items()},
        "principals": list(row["principals"]) if row["principals"] is not None else None,
        "closed_at": row["closed_at"].isoformat() if row["closed_at"] is not None else None,
    } for row in rows}


async def slot_used(conn: Any, hunt_id: Any, slot: str) -> dict[str, int]:
    rows = await conn.fetch(_RESERVATION_USE_SQL, uuid.UUID(str(hunt_id)), slot)
    return {str(row["key"]): int(row["used"] or 0) for row in rows}


async def require_slice(conn: Any, run: Mapping[str, Any], charges: Mapping[str, Any],
                        principals: set[str] | frozenset[str] = frozenset()) -> None:
    """Refuse a sub-planner's call when its slot is closed, uses a principal outside the slot's
    affinity, or would exceed its slice. Runs in admission's transaction after the Hunt row is
    locked, so two calls of one slot cannot both take its last unit."""
    slot = current_slot()
    if slot in {LEAD, ENGINE}:
        return
    from .engine_context import is_engine_work
    if is_engine_work():
        return
    row = await conn.fetchrow(
        "SELECT limits_json, principals, closed_at FROM hunt_planner_slices WHERE hunt_run_id=$1 AND slot=$2",
        uuid.UUID(str(run["id"])), slot)
    if row is None:
        return
    from .permission_reasons import HuntRefusal
    if row["closed_at"] is not None:
        raise HuntRefusal(
            "planner_slot_closed",
            f"The lead planner closed slot {slot}; it admits nothing more in this Hunt and its leads went "
            "back to the board. Nothing was reserved or recorded. Stop, or ask the lead for another slot.",
            extra={"planner_slot": slot, "closed_at": row["closed_at"].isoformat()})
    allowed = row["principals"]
    outside = sorted(set(principals) - set(allowed)) if allowed is not None else []
    if outside:
        raise HuntRefusal(
            "planner_slot_principal_outside_affinity",
            f"Slot {slot} works as " + (", ".join(allowed) or "anonymous only") + "; this call uses "
            + ", ".join(outside)
            + ". Nothing was reserved or recorded. Another slot covers that identity, so its session state "
            "is not shared: hand the work to the lead, or ask it to widen this slot's principals.",
            extra={"planner_slot": slot, "slot_principals": list(allowed), "call_principals": sorted(principals)})
    limits = {str(k): int(v) for k, v in _loads(row["limits_json"]).items()}
    shortages = slice_shortages(limits, await slot_used(conn, run["id"], slot), charges)
    if not shortages:
        return
    raise HuntRefusal(
        "planner_slot_slice_exhausted",
        f"Planner slot {slot} has used its slice of " + ", ".join(sorted(shortages)) + ". Nothing was "
        "reserved or recorded, and the Hunt's own budget is unchanged. The lead planner can widen this "
        "slot's slice within the Hunt's budget (PUT /hunts/{id}/planner-slots/{slot}/slice); send this "
        "call again with the same idempotency_key after it does, or work on with cheaper capabilities.",
        extra={"planner_slot": slot, "slice_shortages": shortages},
    )


def _loads(value: Any) -> dict[str, Any]:
    if isinstance(value, str):
        value = json.loads(value)
    return dict(value) if isinstance(value, Mapping) else {}


router = APIRouter()


class SliceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    limits: dict[str, StrictInt] = Field(default_factory=dict, description="Ledger dimension ceilings for this slot")
    principals: list[str] | None = Field(
        default=None, max_length=MAX_SLOT_PRINCIPALS,
        description=("Signed-in principal slots this planner slot's calls may use; [] keeps it to anonymous "
                     "requests, omitted allows any"))
    expected_revision: int | None = Field(default=None, ge=0,
                                          description="The slice revision read, 0 for none; omit to overwrite")


def _lead_only(slot_name: str) -> str:
    require_lead("set, remove or close a planner slot")
    try:
        slot = parse_slot(slot_name)
    except PlannerSlotError as exc:
        raise HTTPException(status_code=422, detail={"error": "invalid_planner_slot", "message": str(exc)}) from exc
    if slot == LEAD:
        raise HTTPException(status_code=422, detail={
            "error": "lead_has_no_slice", "message": "The lead works within the Hunt's own budget; slice a sub-planner"})
    return slot


async def _locked_run(conn: Any, hunt_id: str) -> dict[str, Any]:
    from .run_service import hunt_run_or_404
    from .permission_grants import hunt_finished
    run = dict(await hunt_run_or_404(conn, hunt_id, for_update=True))
    if hunt_finished(run):
        raise HTTPException(status_code=409, detail={"error": "hunt_finished",
                                                     "message": "A finished Hunt's slices are read-only"})
    return run


def _pool() -> Any:
    from .interaction_router import _pool as pool
    return pool()


@router.put("/hunts/{hunt_id}/planner-slots/{slot_name}/slice", tags=["Hunt"])
async def set_planner_slice(hunt_id: str, slot_name: str, request: SliceRequest) -> dict[str, Any]:
    """Set a sub-planner slot's budget slice (lead planner only). It narrows that slot; it grants nothing."""
    slot = _lead_only(slot_name)
    from .start_contract import hunt_ledger_limits
    async with _pool().acquire() as conn:
        async with conn.transaction():
            run = await _locked_run(conn, hunt_id)
            hunt_limits = hunt_ledger_limits(_loads(run.get("budget_json")))
            slices = await load_slices(conn, run["id"])
            current = await conn.fetchval(
                "SELECT revision FROM hunt_planner_slices WHERE hunt_run_id=$1 AND slot=$2", run["id"], slot)
            await _refuse_closed(conn, run["id"], slot)
            if request.expected_revision is not None and request.expected_revision != int(current or 0):
                raise HTTPException(status_code=409, detail={
                    "error": "slice_revision_conflict", "current_revision": int(current or 0),
                    "message": "The slice changed since it was read; read it again and retry"})
            slices.pop(slot, None)
            try:
                limits = validate_slice(request.limits, hunt_limits=hunt_limits, other_slices=slices)
                principals = validate_principals(request.principals)
                if not limits and principals is None:
                    raise SliceError("a slice names at least one ledger dimension or its principals")
            except SliceError as exc:
                raise HTTPException(status_code=422, detail={"error": "invalid_slice", "message": str(exc)}) from exc
            revision = int(current or 0) + 1
            await conn.execute(
                """INSERT INTO hunt_planner_slices(hunt_run_id, slot, limits_json, principals, revision, updated_at)
                   VALUES ($1, $2, $3::jsonb, $5, $4, NOW())
                   ON CONFLICT (hunt_run_id, slot)
                   DO UPDATE SET limits_json=EXCLUDED.limits_json, principals=EXCLUDED.principals,
                                 revision=EXCLUDED.revision, updated_at=NOW()""",
                run["id"], slot, json.dumps(limits), revision, principals)
            used = await slot_used(conn, run["id"], slot)
    return {"hunt_id": hunt_id, "slot": slot, "limits": limits, "principals": principals, "revision": revision,
            "used": {key: used.get(key, 0) for key in limits}, "authority_granted": False}


@router.delete("/hunts/{hunt_id}/planner-slots/{slot_name}/slice", tags=["Hunt"])
async def delete_planner_slice(hunt_id: str, slot_name: str) -> dict[str, Any]:
    """Remove a slot's slice (lead planner only): the slot is bound by the Hunt's budget alone."""
    slot = _lead_only(slot_name)
    async with _pool().acquire() as conn:
        async with conn.transaction():
            run = await _locked_run(conn, hunt_id)
            await _refuse_closed(conn, run["id"], slot)
            removed = await conn.execute("DELETE FROM hunt_planner_slices WHERE hunt_run_id=$1 AND slot=$2",
                                         run["id"], slot)
    return {"hunt_id": hunt_id, "slot": slot, "removed": removed.endswith(" 1")}


async def _refuse_closed(conn: Any, hunt_id: Any, slot: str) -> None:
    closed = await conn.fetchval(
        "SELECT closed_at FROM hunt_planner_slices WHERE hunt_run_id=$1 AND slot=$2", hunt_id, slot)
    if closed is not None:
        raise HTTPException(status_code=409, detail={
            "error": "planner_slot_closed", "closed_at": closed.isoformat(),
            "message": f"Slot {slot} is closed for this Hunt; start the next sub-planner under another slot name"})


@router.post("/hunts/{hunt_id}/planner-slots/{slot_name}/close", tags=["Hunt"])
async def close_planner_slot(hunt_id: str, slot_name: str) -> dict[str, Any]:
    """Close a sub-planner slot (lead planner only): its claimed and testing leads go back to the board
    now, and it admits nothing more in this Hunt. Its actions already in flight settle as usual.
    Closing again changes nothing. It grants nothing."""
    slot = _lead_only(slot_name)
    from .hypothesis_release import release_slot_claims
    async with _pool().acquire() as conn:
        async with conn.transaction():
            run = await _locked_run(conn, hunt_id)
            closed_at = await conn.fetchval(
                """INSERT INTO hunt_planner_slices(hunt_run_id, slot, limits_json, revision, closed_at, updated_at)
                   VALUES ($1, $2, '{}'::jsonb, 1, NOW(), NOW())
                   ON CONFLICT (hunt_run_id, slot) DO UPDATE
                   SET closed_at=COALESCE(hunt_planner_slices.closed_at, NOW()),
                       revision=hunt_planner_slices.revision + CASE WHEN hunt_planner_slices.closed_at IS NULL
                                                                    THEN 1 ELSE 0 END,
                       updated_at=NOW()
                   RETURNING closed_at""", run["id"], slot)
            released = await release_slot_claims(conn, run["id"], slot, reason="planner_slot_closed")
            from .activity import IN_FLIGHT_STATES
            from .planner_slots import ACTION_SLOT_SQL
            in_flight = int(await conn.fetchval(
                f"""SELECT count(*) FROM hunt_actions WHERE hunt_run_id=$1 AND {ACTION_SLOT_SQL} = $2
                    AND status = ANY($3::text[])""", run["id"], slot, list(IN_FLIGHT_STATES)) or 0)
    return {"hunt_id": hunt_id, "slot": slot, "closed_at": closed_at.isoformat(), "leads_released": released,
            "actions_in_flight": in_flight, "authority_granted": False}


__all__ = [
    "MAX_SLOT_PRINCIPALS", "PLANNER_SLICE_SCHEMA_STATEMENTS", "SliceError", "call_principals", "close_planner_slot",
    "delete_planner_slice", "load_slices", "load_slot_rows", "long_share",
    "require_slice", "router", "set_planner_slice", "slice_shortages", "slot_used", "validate_principals", "validate_slice",
]
