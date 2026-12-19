"""Planner slots: which planner session inside one Hunt made a call.

Several planner sessions (a lead and its sub-planners) may drive one Hunt at once
(docs/hunt-parallel-planners-rfc.md). A slot is **attribution and lead-claim ownership, never
authority**: every call from every slot goes through the same admission, scope, approvals, budget
reservation and proof path as a single planner's call. Naming a slot therefore grants nothing, which
is why a planner may name its own slot on a local engine, the same way it names an idempotency key.

* ``lead`` is the default. A call that names no slot is the lead's, so a single-planner Hunt
  behaves exactly as before: its lead claims keep the owner ``hunt:<id>``.
* ``engine`` is reserved for the engine's own discovery and sweep (``engine_context``); a planner
  cannot name it.
* Any other slot (``s1``, ``authz``, ...) claims leads as ``hunt:<id>/<slot>``, so the shared
  compare-and-set claim keeps two slots of one Hunt off the same lead. Authorship of what a Hunt
  writes stays the Hunt's (``hunt:<id>``): retraction, masking and endorsement are per Hunt.

The slot reaches a request as the ``X-ShakerScan-Planner-Slot`` header, or as the
``shakerscan.planner_slot`` scope key an authenticated ingress sets (which then wins: the planner
gateway removes every ``x-shakerscan-*`` header it forwards).
"""
from __future__ import annotations

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
import json
import re
from typing import Any
import uuid

from .engine_context import is_engine_work

LEAD = "lead"
ENGINE = "engine"
SLOT_HEADER = b"x-shakerscan-planner-slot"
SCOPE_KEY = "shakerscan.planner_slot"
SLOT_PATTERN = re.compile(r"[a-z][a-z0-9_-]{0,31}")
#: The same pattern, for the column's CHECK constraint.
SLOT_SQL_PATTERN = "^[a-z][a-z0-9_-]{0,31}$"
_HUNT_PREFIX = "hunt:"

_SLOT: ContextVar[str | None] = ContextVar("hunt_planner_slot", default=None)


class PlannerSlotError(ValueError):
    """A slot name that is malformed or reserved."""


def parse_slot(value: Any) -> str:
    """A planner-named slot, validated. ``engine`` is the server's own and never accepted."""
    if not isinstance(value, str):
        raise PlannerSlotError("planner slot is a string")
    slot = value.strip().lower()
    if not SLOT_PATTERN.fullmatch(slot):
        raise PlannerSlotError(
            "planner slot is 1-32 characters: a lowercase letter, then lowercase letters, digits, '_' or '-'")
    if slot == ENGINE:
        raise PlannerSlotError("planner slot 'engine' is reserved for the engine's own work")
    return slot


def current_slot() -> str:
    """The slot of the planner call being served (``lead`` when it named none)."""
    return _SLOT.get() or LEAD


def is_sub_planner() -> bool:
    """Whether the call being served is a sub-planner's (not the lead's, not the engine's own work)."""
    return not is_engine_work() and current_slot() != LEAD


def require_lead(what: str) -> None:
    """Refuse a sub-planner a Hunt-wide decision that only the lead makes (403 ``planner_slot_not_lead``).

    Finishing, cancelling or resuming the Hunt, and asking a person for a larger budget, act on every
    slot and on the engine's own work at once; a sub-planner that finished its own leads would
    otherwise end its siblings' work. A slot grants nothing either way: this only keeps such a
    decision with the one planner that sees the whole Hunt.
    """
    if is_sub_planner():
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail={
            "error": "planner_slot_not_lead", "planner_slot": current_slot(),
            "message": (f"Only the lead planner may {what}. A sub-planner settles or releases its own "
                        "leads, records what it found, and leaves Hunt-wide decisions to the lead.")})


def action_slot() -> str:
    """The slot an action is recorded under: the engine's own work is always ``engine``."""
    return ENGINE if is_engine_work() else current_slot()


async def record_action_slot(conn: Any, action_id: Any) -> None:
    """Attribute a just-recorded action to the sub-planner slot that made it, in the same transaction.

    The lead (``planner_slot`` NULL) and the engine (its ``input_summary.engine_work`` marker) need
    no write, so a single-planner Hunt records exactly what it did before slots existed.
    """
    slot = current_slot()
    if slot == LEAD or is_engine_work():
        return
    await conn.execute("UPDATE hunt_actions SET planner_slot=$2 WHERE id=$1", action_id, slot)


#: The slot of a ``hunt_actions`` row in SQL (unqualified column names): the sub-planner column,
#: else the engine marker, else the lead.
ACTION_SLOT_SQL = (
    "COALESCE(planner_slot, CASE WHEN input_summary->>'engine_work' = 'true' THEN 'engine' ELSE 'lead' END)"
)


@contextmanager
def planner_slot(slot: str | None) -> Iterator[None]:
    token = _SLOT.set(slot)
    try:
        yield
    finally:
        _SLOT.reset(token)


def claim_owner(hunt_id: Any, slot: str | None = None) -> str:
    """The lead-board claim owner for a slot of a Hunt; the lead keeps the Hunt's plain owner."""
    slot = slot or current_slot()
    base = f"{_HUNT_PREFIX}{hunt_id}"
    return base if slot == LEAD else f"{base}/{slot}"


def owner_hunt(owner: Any) -> str | None:
    """``hunt:<id>`` of a claim owner, without its slot; None for an owner that is not a Hunt."""
    text = str(owner or "")
    if not text.startswith(_HUNT_PREFIX):
        return None
    return text.split("/", 1)[0]


def owner_slot(owner: Any) -> str | None:
    """The slot of a Hunt claim owner (``lead`` for the plain Hunt owner)."""
    text = str(owner or "")
    if not text.startswith(_HUNT_PREFIX):
        return None
    return text.split("/", 1)[1] if "/" in text else LEAD


def slot_from_scope(scope: Mapping[str, Any]) -> str | None:
    """The slot an ASGI request names: an ingress-set scope key first, else the header.

    Raises :class:`PlannerSlotError` for a malformed or reserved name.
    """
    asserted = scope.get(SCOPE_KEY)
    if asserted:
        return parse_slot(asserted)
    for name, value in scope.get("headers") or ():
        if name.lower() == SLOT_HEADER:
            try:
                return parse_slot(value.decode("latin-1"))
            except UnicodeDecodeError as exc:  # pragma: no cover - latin-1 decodes every byte
                raise PlannerSlotError("planner slot is not text") from exc
    return None


class PlannerSlotMiddleware:
    """Binds the planner slot a ``/hunts/...`` request names for the duration of that request."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or not str(scope.get("path") or "").startswith("/hunts/"):
            await self.app(scope, receive, send)
            return
        try:
            slot = slot_from_scope(scope)
        except PlannerSlotError as exc:
            body = json.dumps({"detail": {"error": "invalid_planner_slot", "message": str(exc)}}).encode()
            await send({"type": "http.response.start", "status": 422,
                        "headers": [(b"content-type", b"application/json"),
                                    (b"content-length", str(len(body)).encode())]})
            await send({"type": "http.response.body", "body": body})
            return
        with planner_slot(slot):
            await self.app(scope, receive, send)


def configure_planner_slots(app: Any) -> None:
    app.add_middleware(PlannerSlotMiddleware)


async def slot_report(conn: Any, run: Mapping[str, Any]) -> dict[str, Any]:
    """``query kind=slots``: per slot, its actions by status, live lead claims, last activity and,
    for a sliced sub-planner, each slice dimension's limit, use and remainder.

    Computed from ``hunt_actions`` and the lead board only; actions recorded before slots existed
    count as the lead's, and engine work is read from its ``engine_work`` marker. It grants
    nothing and is not proof.
    """
    hunt = uuid.UUID(str(run["id"]))
    slots: dict[str, dict[str, Any]] = {}

    def entry(slot: str) -> dict[str, Any]:
        return slots.setdefault(slot, {"slot": slot, "actions": {}, "action_count": 0,
                                       "leads_held": 0, "last_activity_at": None})

    rows = await conn.fetch(
        f"""SELECT {ACTION_SLOT_SQL} AS slot, status, count(*) AS n,
                   max(COALESCE(completed_at, started_at)) AS last_at
            FROM hunt_actions WHERE hunt_run_id=$1
            GROUP BY 1, 2""", hunt)
    for row in rows:
        item = entry(str(row["slot"]))
        item["actions"][str(row["status"])] = int(row["n"])
        item["action_count"] += int(row["n"])
        last = row["last_at"]
        if last is not None and (item["last_activity_at"] is None or last.isoformat() > item["last_activity_at"]):
            item["last_activity_at"] = last.isoformat()
    target = run.get("device_target_id") or run.get("target_id")
    if target is not None:
        base = claim_owner(run["id"], LEAD)
        claims = await conn.fetch(
            """SELECT claim_owner, count(*) AS n FROM hypotheses
               WHERE target_id=$1 AND claim_lease_expires_at > NOW()
                 AND (claim_owner=$2 OR starts_with(claim_owner, $2 || '/'))
               GROUP BY claim_owner""", uuid.UUID(str(target)), base)
        for row in claims:
            entry(owner_slot(row["claim_owner"]) or LEAD)["leads_held"] = int(row["n"])
    from .planner_slices import load_slot_rows, slot_used
    for slot, row in (await load_slot_rows(conn, run["id"])).items():
        used = await slot_used(conn, run["id"], slot)
        item = entry(slot)
        item["slice"] = {key: {"limit": limit, "used": used.get(key, 0),
                               "remaining": max(0, limit - used.get(key, 0))}
                         for key, limit in sorted(row["limits"].items())}
        if row["principals"] is not None:
            item["principals"] = row["principals"]
        if row["closed_at"] is not None:
            item["closed_at"] = row["closed_at"]
    from .target_pressure import target_pressure
    ordered = sorted(slots.values(), key=lambda item: (item["slot"] != LEAD, item["slot"] != ENGINE, item["slot"]))
    return {"kind": "slots", "supported": True, "slots": ordered, "count": len(ordered),
            "target_pressure": await target_pressure(conn, hunt),
            "rows": [], "has_more": False, "next_cursor": None,
            "note": "Attribution only: a slot grants no authority and its counts are not proof."}


__all__ = [
    "ACTION_SLOT_SQL", "ENGINE", "LEAD", "PlannerSlotError", "PlannerSlotMiddleware", "SCOPE_KEY", "SLOT_HEADER",
    "SLOT_PATTERN", "SLOT_SQL_PATTERN", "action_slot", "claim_owner", "configure_planner_slots",
    "current_slot", "is_sub_planner", "owner_hunt", "owner_slot", "parse_slot", "planner_slot", "record_action_slot",
    "require_lead", "slot_from_scope", "slot_report",
]
