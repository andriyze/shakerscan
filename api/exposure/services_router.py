"""Read-only, paginated Service Intelligence API under Exposure."""
from __future__ import annotations

import asyncio
import re
from typing import Literal
import uuid

from fastapi import APIRouter, HTTPException, Query, Request, Response

try:
    from list_compat import mark_deprecated, v1_page, wants_list_v1
    from list_contract import CURSOR_MAX_LENGTH
except ModuleNotFoundError:  # package import layout
    from ..list_compat import mark_deprecated, v1_page, wants_list_v1
    from ..list_contract import CURSOR_MAX_LENGTH
from .advisory_lookup import CVE_ID_PATTERN, lookup_advisory
from .intel_sources import load_intel_sources
from .service_actions import canonical_registry
from .service_intel import load_service_intelligence
from .service_store import service_page, service_page_v1, target_exposure

router = APIRouter()


@router.get("/exposure/services")
async def exposure_services(
    request: Request,
    target_kind: Literal["all", "web", "device"] = "all",
    target_id: list[uuid.UUID] | None = Query(
        None, description="A web target or device id; repeat it for several, at most 500.",
    ),
    root_domain: str | None = Query(None, max_length=253, pattern=r"^[A-Za-z0-9.-]+$"),
    search: str = Query("", max_length=200),
    limit: int = Query(10, ge=1, le=25),
    offset: int = Query(0, ge=0, le=1_000_000),
    cursor: str | None = Query(None, max_length=CURSOR_MAX_LENGTH),
    count: Literal["none", "estimate", "exact"] | None = None,
    advisory_id: str | None = Query(
        None, pattern=CVE_ID_PATTERN, max_length=24,
        description="One CVE: each target adds advisory_evaluation, that CVE evaluated for every listener (no candidate cap).",
    ),
    scan_id: uuid.UUID | None = Query(
        None, description="Only the listeners this Scan observed, on the Scan's own target.",
    ),
    response: Response = None,
):
    """Existing service evidence, candidate CVEs and advisory activities.

    Pagination is over targets. Search matches target name/locator, not a capped
    global service list. No request parameter can grant scan/credential authority.
    list/v1 (``cursor``/``count``): keyset pages of targets (kind, then id), at most 25 per page.
    ``advisory_id`` keeps the same pagination; every target on the page, observed or not, carries
    ``observed`` and that CVE's ``advisory_evaluation``.
    """
    # A direct call (not through FastAPI) receives the ``Query(...)`` default: no filter.
    target_ids = (list(dict.fromkeys(target_id)) if isinstance(target_id, list) and target_id
                  else [target_id] if isinstance(target_id, uuid.UUID) else None)
    if target_ids and len(target_ids) > 500:
        raise HTTPException(status_code=422, detail="target_id: at most 500 values")
    pool = getattr(request.app.state, "db_pool", None)
    if pool is None:
        raise HTTPException(status_code=503, detail="Database is not ready")
    # A direct call (not through FastAPI) receives the ``Query(...)`` defaults: no filter.
    advisory = advisory_id if isinstance(advisory_id, str) else None
    scan = scan_id if isinstance(scan_id, uuid.UUID) else None
    snapshot, matcher = await asyncio.to_thread(load_service_intelligence)
    registry = canonical_registry()
    v1 = wants_list_v1(cursor=cursor, count=count, fields=None, since=None)
    async with pool.acquire() as conn:
        async with conn.transaction(isolation="repeatable_read", readonly=True):
            if scan is not None:
                target_kind, target_ids = await _scan_scope(conn, scan, target_kind, target_ids)
            scoped = {"advisory_id": advisory, "scan_id": str(scan) if scan else None}
            if v1:
                page = v1_page(limit=limit, cursor=cursor, sort=None, fields=None, count=count, since=None,
                               default_limit=10)
                return await service_page_v1(
                    conn, page, target_kind=target_kind, target_id=target_ids, root_domain=root_domain,
                    search=search, snapshot=snapshot, matcher=matcher, registry=registry, **scoped,
                )
            mark_deprecated(response)
            return await service_page(
                conn, target_kind=target_kind, target_id=target_ids, root_domain=root_domain,
                search=search, limit=limit, offset=offset,
                snapshot=snapshot, matcher=matcher, registry=registry, **scoped,
            )


async def _scan_scope(conn, scan_id: uuid.UUID, target_kind: str,
                      target_ids: list[uuid.UUID] | None) -> tuple[str, list[uuid.UUID]]:
    """A Scan names its own target; a filter that names another one is a contradiction, not empty."""
    row = await conn.fetchrow("SELECT target_id, device_target_id FROM scans WHERE id=$1", scan_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    kind, owner = ("device", row["device_target_id"]) if row["device_target_id"] else ("web", row["target_id"])
    if owner is None:
        raise HTTPException(status_code=404, detail="Scan has no target")
    owner = owner if isinstance(owner, uuid.UUID) else uuid.UUID(str(owner))
    if target_kind not in ("all", kind) or (target_ids and owner not in target_ids):
        raise HTTPException(status_code=422, detail="scan_id belongs to another target")
    return kind, [owner]


@router.get("/exposure/advisories/{cve_id}")
async def exposure_advisory(
    request: Request,
    cve_id: str,
):
    """One CVE in the loaded offline advisory snapshot: its affected ranges and exploitation context.

    A CVE the snapshot does not hold is 200 with ``in_snapshot: false``, which is not evidence that it
    does not apply. The operator's intelligence sources apply as they do to candidates: publisher-declared
    ranges are withheld (and counted) unless enabled, and a briefing is shown only when enabled.
    """
    # Checked here rather than with fastapi.Path, which test doubles of fastapi do not provide.
    if len(cve_id) > 24 or not re.fullmatch(CVE_ID_PATTERN, cve_id):
        raise HTTPException(status_code=422, detail="cve_id must be a CVE id: CVE-YYYY-NNNN (4 to 19 digits)")
    pool = getattr(request.app.state, "db_pool", None)
    if pool is None:
        raise HTTPException(status_code=503, detail="Database is not ready")
    snapshot, _ = await asyncio.to_thread(load_service_intelligence)
    async with pool.acquire() as conn:
        async with conn.transaction(isolation="repeatable_read", readonly=True):
            sources = await load_intel_sources(conn)
    return lookup_advisory(snapshot, cve_id, sources)


@router.get("/exposure/targets/{target_id}")
async def exposure_target(
    request: Request,
    target_id: uuid.UUID,
    target_kind: Literal["all", "web", "device"] = "all",
):
    """One target's exposure: listeners, components and every advisory naming a component, each
    evaluated on its own with its affected or excluding range. No candidate cap; the evidence window
    is that of ``GET /exposure/services``. A connected device shares its host target's id: both are
    returned unless ``target_kind`` picks one.
    """
    pool = getattr(request.app.state, "db_pool", None)
    if pool is None:
        raise HTTPException(status_code=503, detail="Database is not ready")
    snapshot, matcher = await asyncio.to_thread(load_service_intelligence)
    registry = canonical_registry()
    async with pool.acquire() as conn:
        async with conn.transaction(isolation="repeatable_read", readonly=True):
            body = await target_exposure(conn, target_id=target_id, target_kind=target_kind,
                                         snapshot=snapshot, matcher=matcher, registry=registry)
    if body is None:
        raise HTTPException(status_code=404, detail="Target not found")
    return body
