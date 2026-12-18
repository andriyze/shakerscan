"""Read, decide and revoke Hunt permission requests.

There is no create route: requests come only from server refusals. The planner ingress
(``hunt/planner_gateway.py``) delegates the reads only, and no MCP tool decides. On OSS the
decision and revoke routes are protected by the engine's existing API authentication alone: the
trust boundary is the host, so any local process that can reach the API could decide. In
Enterprise the gateway is the only caller of the decision route and sets ``decided_by`` to the
person who passed step-up (PR G1).
"""
from __future__ import annotations

import asyncio
from typing import Any, Literal
import uuid

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field

try:
    from list_contract import ListSpec, Page, SortKey, SqlParams, count_total, snapshot_time
except ModuleNotFoundError:  # package import layout
    from ..list_contract import ListSpec, Page, SortKey, SqlParams, count_total, snapshot_time

from .permission_grants import HuntEndedRefusal, decide, revoke_grant, withdraw_request
from .permission_store import (
    REQUEST_STATUSES,
    expire_due,
    expire_due_everywhere,
    hunts_to_reconcile,
    reconcile_hunt_host_encoding,
    list_events,
    list_grants,
    list_requests,
    load_preauthorizations,
    load_request,
    public_preauthorization,
    public_request,
    reconcile_host_encoding_if_needed,
)

router = APIRouter()
MAX_WAIT_SECONDS = 25
_POLL_SECONDS = 0.5


class PermissionDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Literal["allow", "deny"]
    scope: Literal["hunt", "target"] = "hunt"
    subject_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    choice: dict[str, int] = Field(default_factory=dict, max_length=4)
    idempotency_key: str = Field(min_length=8, max_length=200, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$")
    # Set by the Enterprise gateway to the person who passed step-up; on OSS, who confirmed.
    decided_by: str = Field(default="local-operator", min_length=1, max_length=200)
    decision_via: Literal["terminal_stepup", "approver_session", "ui_session", "local_confirm", "chat_confirm"] = "local_confirm"


class PermissionRevokeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revoked_by: str = Field(default="local-operator", min_length=1, max_length=200)


_pool_provider: Any = None


def configure_permission_router(pool_provider: Any) -> None:
    global _pool_provider
    _pool_provider = pool_provider


def _pool() -> Any:
    pool = _pool_provider() if _pool_provider is not None else None
    if pool is None:
        raise HTTPException(status_code=503, detail="database pool is not ready")
    return pool


def _uuid(value: str, label: str) -> uuid.UUID:
    try:
        return uuid.UUID(str(value))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid {label}") from exc


async def _hunt_exists(conn: Any, hunt_id: uuid.UUID) -> None:
    if await conn.fetchval("SELECT 1 FROM hunt_runs WHERE id=$1", hunt_id) is None:
        raise HTTPException(status_code=404, detail="Hunt not found")


@router.get("/hunts/{hunt_id}/permission-requests", tags=["Hunt"])
async def list_hunt_permission_requests(hunt_id: str, status: str | None = Query(None)):
    """Every permission request of this Hunt, with server-rendered title, effect and choices."""
    hunt_uuid = _uuid(hunt_id, "hunt id")
    if status is not None and status not in REQUEST_STATUSES:
        raise HTTPException(status_code=422, detail=f"status must be one of {', '.join(REQUEST_STATUSES)}")
    async with _pool().acquire() as conn:
        await _hunt_exists(conn, hunt_uuid)
        async with conn.transaction():
            await expire_due(conn, hunt_uuid)
        await reconcile_host_encoding_if_needed(conn, hunt_uuid)
        from .saved_logins import safe_hunt_view
        run = await conn.fetchrow("SELECT * FROM hunt_runs WHERE id=$1", hunt_uuid)
        return {"hunt_id": str(hunt_uuid), "requests": await list_requests(conn, hunt_uuid, status=status),
                # The saved logins this Hunt may sign in with, and how many logins are left.
                "saved_logins": (await safe_hunt_view(conn, dict(run)))["attached"]}


@router.get("/hunts/{hunt_id}/permission-requests/{request_id}", tags=["Hunt"])
async def get_hunt_permission_request(
    hunt_id: str, request_id: str,
    wait_seconds: int = Query(0, ge=0, le=MAX_WAIT_SECONDS),
):
    """One request; with ``wait_seconds`` it returns as soon as a pending request changes."""
    hunt_uuid, request_uuid = _uuid(hunt_id, "hunt id"), _uuid(request_id, "request id")
    deadline = asyncio.get_running_loop().time() + wait_seconds
    async with _pool().acquire() as conn:
        # Once, before reading: a legacy proposal is replaced before a person can approve it.
        await reconcile_host_encoding_if_needed(conn, hunt_uuid)
    while True:
        async with _pool().acquire() as conn:
            async with conn.transaction():
                await expire_due(conn, hunt_uuid)
            row = await load_request(conn, hunt_uuid, request_uuid)
        if row is None:
            raise HTTPException(status_code=404, detail="Permission request not found in this Hunt")
        if row["status"] != "pending" or asyncio.get_running_loop().time() >= deadline:
            return {**public_request(row), "waited": wait_seconds > 0}
        await asyncio.sleep(_POLL_SECONDS)


@router.post("/hunts/{hunt_id}/permission-requests/{request_id}/decision", tags=["Hunt"])
async def decide_hunt_permission_request(hunt_id: str, request_id: str, body: PermissionDecisionRequest):
    """A person's allow or deny (in-chat by default; out-of-band when strict mode is enabled)."""
    from .start_contract import out_of_band_approvals_required
    if body.decision_via == "chat_confirm" and out_of_band_approvals_required():
        raise HTTPException(
            status_code=403,
            detail={
                "error": "out_of_band_approval_required",
                "message": (
                    "Strict out-of-band approvals are enabled on this instance; approve via the "
                    f"Web UI or run `shakerscan approve {request_id}` in your terminal."
                ),
            },
        )
    hunt_uuid, request_uuid = _uuid(hunt_id, "hunt id"), _uuid(request_id, "request id")
    async with _pool().acquire() as conn:
        try:
            async with conn.transaction():
                return await decide(conn, hunt_uuid, request_uuid, body.model_dump())
        except HuntEndedRefusal as refusal:
            # The 409 rolled back the withdrawal decide() made; keep it, so the request does not
            # stay pending and repeat this on every retry.
            async with conn.transaction():
                await withdraw_request(conn, hunt_uuid, request_uuid, actor=refusal.actor, source="hunt_ended")
            raise


@router.get("/hunts/{hunt_id}/permission-grants", tags=["Hunt"])
async def list_hunt_permission_grants(hunt_id: str):
    hunt_uuid = _uuid(hunt_id, "hunt id")
    async with _pool().acquire() as conn:
        await _hunt_exists(conn, hunt_uuid)
        return {"hunt_id": str(hunt_uuid), "grants": await list_grants(conn, hunt_uuid)}


@router.post("/hunts/{hunt_id}/permission-grants/{grant_id}/revoke", tags=["Hunt"])
async def revoke_hunt_permission_grant(hunt_id: str, grant_id: str, body: PermissionRevokeRequest):
    hunt_uuid, grant_uuid = _uuid(hunt_id, "hunt id"), _uuid(grant_id, "grant id")
    async with _pool().acquire() as conn:
        async with conn.transaction():
            return await revoke_grant(conn, hunt_uuid, grant_uuid, revoked_by=body.revoked_by)


@router.get("/hunts/{hunt_id}/preauthorization", tags=["Hunt"])
async def get_hunt_preauthorization(hunt_id: str):
    hunt_uuid = _uuid(hunt_id, "hunt id")
    async with _pool().acquire() as conn:
        await _hunt_exists(conn, hunt_uuid)
        # The withheld legacy bounds and their re-approval request appear together.
        await reconcile_host_encoding_if_needed(conn, hunt_uuid)
        rows = await load_preauthorizations(conn, hunt_uuid)
        return {"hunt_id": str(hunt_uuid), "preauthorizations": [public_preauthorization(row) for row in rows]}


@router.get("/hunts/{hunt_id}/permission-events", tags=["Hunt"])
async def list_hunt_permission_events(hunt_id: str, limit: int = Query(500, ge=1, le=2000)):
    """The append-only audit: every request, decision, grant, use, expiry and revocation."""
    hunt_uuid = _uuid(hunt_id, "hunt id")
    async with _pool().acquire() as conn:
        await _hunt_exists(conn, hunt_uuid)
        return {"hunt_id": str(hunt_uuid), "events": await list_events(conn, hunt_uuid, limit=limit)}


# The cross-Hunt feed (GET /hunts/permission-requests, registered in run_router.py ahead of
# /hunts/{hunt_id}): one read for a terminal that watches every open Hunt, instead of one list of
# open Hunts per status plus one list of requests per Hunt. Every column public_request reads is
# selected; a caller cannot choose a projection (fields= is refused).
_FEED_COLUMNS = (
    "id", "hunt_run_id", "kind", "reason_code", "status", "subject_json", "subject_digest",
    "display_json", "action_id", "capability_name", "created_at", "expires_at", "decided_at",
    "decided_by", "decision_via", "decision_scope", "grant_id",
)
PERMISSION_REQUEST_FEED = ListSpec(
    scope="hunt_permission_requests",
    sorts={"created_at": SortKey("r.created_at", "datetime")},
    default_sort="created_at",
    fields={name: f"r.{name}" for name in _FEED_COLUMNS},
    id_expr="r.id",
    # Moved by a trigger on every change: raised, decided, expired, withdrawn, and display-only
    # changes (merged counters, a withheld auto-grant note).
    # A request from before the column (2.10) reads as its last known change.
    since_expr="COALESCE(r.updated_at, r.decided_at, r.created_at)",
    table="hunt_permission_requests",
)


async def list_permission_request_feed(page: Page, *, status: str | None, hunt_id: str | None) -> dict[str, Any]:
    """Permission requests across Hunts (or of one), oldest first, as a ``list/v1`` page.

    ``since`` (the previous page's ``generated_at``) returns the requests raised or decided at or
    after it, so a watcher polls deltas; items are upserts. Due requests are expired and legacy
    proposals reconciled first, as the per-Hunt read does."""
    if page.fields is not None:
        raise HTTPException(status_code=400, detail={
            "error": "fields_unsupported", "message": "this list always returns whole requests",
        })
    if status is not None and status not in REQUEST_STATUSES:
        raise HTTPException(status_code=422, detail=f"status must be one of {', '.join(REQUEST_STATUSES)}")
    hunt_uuid = _uuid(hunt_id, "hunt id") if hunt_id else None
    plan = PERMISSION_REQUEST_FEED.plan(page, filters={
        "status": status, "hunt_id": str(hunt_uuid) if hunt_uuid else None,
    })
    params = SqlParams()
    where: list[str] = []
    if status is not None:
        where.append(f"r.status = {params.add(status)}")
    if hunt_uuid is not None:
        where.append(f"r.hunt_run_id = {params.add(hunt_uuid)}")
    where += plan.filter_clauses(params)
    count_values = params.snapshot()
    page_where = where + plan.keyset_clauses(params)
    async with _pool().acquire() as conn:
        if hunt_uuid is not None:
            await _hunt_exists(conn, hunt_uuid)
        async with conn.transaction():
            await expire_due_everywhere(conn, hunt_id=hunt_uuid)
        for hunt in await hunts_to_reconcile(conn, hunt_id=hunt_uuid):
            await reconcile_hunt_host_encoding(conn, hunt)
        generated_at = await snapshot_time(conn)  # before the page query (list_contract)
        rows = await conn.fetch(
            f"SELECT {plan.select_list} FROM hunt_permission_requests r"
            + (f" WHERE {' AND '.join(page_where)}" if page_where else "")
            + f" ORDER BY {plan.order_by} LIMIT {plan.fetch_limit}",
            *params.values,
        )
        total, total_kind = await count_total(
            conn, page.count, from_sql="hunt_permission_requests r", where=where, values=count_values,
            table=PERMISSION_REQUEST_FEED.table,
        )
    return plan.envelope(rows, total=total, total_kind=total_kind, transform=public_request,
                         generated_at=generated_at)


__all__ = [
    "PERMISSION_REQUEST_FEED", "PermissionDecisionRequest", "PermissionRevokeRequest",
    "configure_permission_router", "list_permission_request_feed", "router",
]
