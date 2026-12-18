"""Read-only, paginated Service Intelligence API under Exposure."""
from __future__ import annotations

import asyncio
import contextlib
from datetime import date
import logging
import os
import re
import tempfile
from typing import Literal
import urllib.parse
import uuid

import httpx
from fastapi import APIRouter, HTTPException, Query, Request, Response

try:
    from list_compat import direct, mark_deprecated, v1_page, wants_list_v1
    from list_contract import CURSOR_MAX_LENGTH
    from request_guards import reraise_statement_timeout
except ModuleNotFoundError:  # package import layout
    from ..list_compat import direct, mark_deprecated, v1_page, wants_list_v1
    from ..list_contract import CURSOR_MAX_LENGTH
    from ..request_guards import reraise_statement_timeout
from .advisory_lookup import CVE_ID_PATTERN, catalog_page, list_briefings, lookup_advisory
from .intel_sources import disabled as disabled_intel_sources, load_intel_sources, read_source_status
from .service_actions import canonical_registry
from . import service_intel
from .service_intel import load_service_intelligence, snapshot_summary
from .service_store import service_page, service_page_v1, target_exposure, warm_rank

router = APIRouter()
logger = logging.getLogger(__name__)

MAX_INTEL_BUNDLE_UPLOAD_BYTES = 36 * 1024 * 1024
#: Advisory-lock key serialising POST /exposure/intel/install and /sync across API processes.
INTEL_INSTALL_LOCK = "shakerscan:intel_bundle_install"
#: Official GitHub Releases URL for on-demand operator sync (never user-supplied).
OFFICIAL_INTEL_BUNDLE_URL = (
    "https://github.com/andriyze/shakerscan/releases/download/"
    "intel-latest/shakerscan-intel-latest.tar.gz"
)
_INTEL_SYNC_ALLOWED_HOSTS = frozenset({
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
})
_INTEL_SYNC_MAX_REDIRECTS = 5
_INTEL_SYNC_TIMEOUT_SECONDS = 45.0
#: The whole download, redirects included. The per-read timeout above restarts on every chunk, so
#: without this a slow sender could hold the request (and its staging file) open indefinitely.
_INTEL_SYNC_TOTAL_SECONDS = 180.0


def _intel_bundle_modules():
    try:
        from scanner_tools import device_advisories, intel_bundle
    except ModuleNotFoundError:  # package import layout
        from scanner.scanner_tools import device_advisories, intel_bundle
    return device_advisories, intel_bundle


async def health_service_intelligence(pool, *, sources: dict[str, bool] | None = None) -> dict:
    """Compact snapshot freshness & optional intelligence source flags for ``GET /health``."""
    try:
        snapshot, _ = await asyncio.to_thread(load_service_intelligence)
        summary = snapshot_summary(snapshot)
    except Exception:
        summary = {"status": "unavailable", "generated_at": None, "source": None, "record_count": 0}
    if sources is None:
        sources = disabled_intel_sources()
        if pool is not None:
            try:
                async with pool.acquire() as conn:
                    sources = await load_intel_sources(conn)
            except Exception as exc:
                reraise_statement_timeout(exc)
    return {
        "status": summary.get("status"),
        "generated_at": summary.get("generated_at"),
        "source": summary.get("source"),
        "record_count": summary.get("record_count", 0),
        "sources": sources,
    }


@router.get("/exposure/services")
async def exposure_services(
    request: Request,
    target_kind: Literal["all", "web", "device"] = "all",
    target_id: list[uuid.UUID] | None = Query(
        None, description="A web target or device id; repeat it for several, at most 500.",
    ),
    root_domain: str | None = Query(None, max_length=253, pattern=r"^[A-Za-z0-9.-]+$"),
    search: str = Query("", max_length=200),
    limit: int = Query(10, ge=1, le=200),
    offset: int = Query(0, ge=0, le=1_000_000),
    cursor: str | None = Query(None, max_length=CURSOR_MAX_LENGTH),
    count: Literal["none", "estimate", "exact"] | None = None,
    advisory_id: str | None = Query(
        None, pattern=CVE_ID_PATTERN, max_length=24,
        description="One CVE: each target adds advisory_evaluation, that CVE evaluated for every listener (no candidate cap).",
    ),
    advisory_status: list[Literal["affected", "unresolved", "not_affected", "not_observed"]] | None = Query(
        None, description="With advisory_id: keep targets matching any of these rollup statuses.",
    ),
    intel: list[Literal["briefed", "kev"]] | None = Query(
        None, description="Keep targets with at least one CISA KEV or curated briefing candidate.",
    ),
    sort: Literal["default", "risk"] = Query(
        "default", description="Page target order: default (kind, id) or risk (KEV -> briefed -> critical/high -> services).",
    ),
    include_candidates: bool = Query(
        True, description="Include per-service advisory candidates; set false for lightweight host/service inventory.",
    ),
    candidate_detail: Literal["full", "summary"] = Query(
        "full", description="full returns every per-service CVE candidate; summary keeps listener_groups and severity_counts intact while omitting candidate bodies for fast list views.",
    ),
    scan_id: uuid.UUID | None = Query(
        None, description="Only the listeners this Scan observed, on the Scan's own target.",
    ),
    response: Response = None,
):
    """Existing service evidence, candidate CVEs and advisory activities.

    Pagination is over targets. Search matches target name/locator, not a capped
    global service list. No request parameter can grant scan/credential authority.
    list/v1 (``cursor``/``count``): keyset pages of targets (kind, then id), at most 200 per page.
    ``advisory_id`` keeps the same pagination; every target on the page, observed or not, carries
    ``observed`` and that CVE's ``advisory_evaluation``.
    """
    # A direct call (not through FastAPI) receives the ``Query(...)`` default: no filter.
    raw_target_id = direct(target_id)
    target_ids = (list(dict.fromkeys(raw_target_id)) if isinstance(raw_target_id, list) and raw_target_id
                  else [raw_target_id] if isinstance(raw_target_id, uuid.UUID) else None)
    if target_ids and len(target_ids) > 500:
        raise HTTPException(status_code=422, detail="target_id: at most 500 values")
    pool = getattr(request.app.state, "db_pool", None)
    if pool is None:
        raise HTTPException(status_code=503, detail="Database is not ready")
    # A direct call (not through FastAPI) receives the ``Query(...)`` defaults: no filter.
    raw_advisory = direct(advisory_id)
    advisory = raw_advisory if isinstance(raw_advisory, str) else None
    raw_scan = direct(scan_id)
    scan = raw_scan if isinstance(raw_scan, uuid.UUID) else None
    raw_adv_status = direct(advisory_status)
    adv_status = list(dict.fromkeys(raw_adv_status)) if isinstance(raw_adv_status, list) and raw_adv_status else None
    if adv_status and not advisory:
        raise HTTPException(status_code=422, detail="advisory_status requires advisory_id")
    raw_intel = direct(intel)
    intel_filter = list(dict.fromkeys(raw_intel)) if isinstance(raw_intel, list) and raw_intel else None
    raw_sort = direct(sort)
    sort_mode = raw_sort if raw_sort in ("default", "risk") else "default"
    inc_candidates = bool(direct(include_candidates))
    raw_cand_detail = direct(candidate_detail)
    cand_detail = raw_cand_detail if raw_cand_detail in ("full", "summary") else "full"
    snapshot, matcher = await asyncio.to_thread(load_service_intelligence)
    registry = canonical_registry()
    v1 = wants_list_v1(cursor=cursor, count=count, fields=None, since=None)
    async with pool.acquire() as conn:
        async with conn.transaction(isolation="repeatable_read", readonly=True):
            await conn.execute("SET LOCAL jit = off")
            if scan is not None:
                target_kind, target_ids = await _scan_scope(conn, scan, target_kind, target_ids)
            scoped: dict = {"advisory_id": advisory, "scan_id": str(scan) if scan else None}
            if not inc_candidates:
                scoped["include_candidates"] = False
            if cand_detail != "full":
                scoped["candidate_detail"] = cand_detail
            if adv_status is not None:
                scoped["advisory_status"] = adv_status
            if intel_filter is not None:
                scoped["intel"] = intel_filter
            if sort_mode != "default":
                scoped["sort"] = sort_mode
            if adv_status or intel_filter or sort_mode == "risk":
                # Ranked requests can serve a preview while missing summaries are warmed.
                scoped["pool"] = pool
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


@router.get("/exposure/briefings")
async def exposure_briefings(
    request: Request,
    include_catalog: bool = Query(
        False,
        description="Return snapshot briefing catalog metadata even while per-target curated_briefings matching is disabled.",
    ),
):
    """Active curated vulnerability briefings (e.g. Cloudflare Zero Wire) in the loaded snapshot.

    Returns snapshot freshness metadata, operator intelligence-source flags, and every active
    briefing grouped by ``briefing.id`` with its CVEs, severities, affected products, and
    bundled checks so dashboards and Enterprise integrations never need hardcoded CVE lists.
    """
    pool = getattr(request.app.state, "db_pool", None)
    if pool is None:
        raise HTTPException(status_code=503, detail="Database is not ready")
    snapshot, _ = await asyncio.to_thread(load_service_intelligence)
    async with pool.acquire() as conn:
        async with conn.transaction(isolation="repeatable_read", readonly=True):
            sources = await load_intel_sources(conn)
    return list_briefings(snapshot, sources, include_catalog=bool(direct(include_catalog)))


@router.get("/exposure/advisories")
async def exposure_advisories(
    request: Request,
    search: str = Query("", max_length=160),
    product: str = Query("", max_length=120),
    severity: Literal["critical", "high", "medium", "low", "unknown"] | None = None,
    published_from: date | None = None,
    published_to: date | None = None,
    offset: int = Query(0, ge=0),
    limit: int = Query(25, ge=1, le=100),
):
    """Browse distinct CVEs in the offline snapshot by publication date, newest first."""
    if published_from and published_to and published_from > published_to:
        raise HTTPException(422, "Publication start date must precede or equal the end date")
    pool = getattr(request.app.state, "db_pool", None)
    if pool is None:
        raise HTTPException(503, "Database is not ready")
    snapshot, _ = await asyncio.to_thread(load_service_intelligence)
    if snapshot.get("status") != "available":
        raise HTTPException(503, "No verified advisory snapshot is available")
    async with pool.acquire() as conn:
        sources = await load_intel_sources(conn)
    return await asyncio.to_thread(
        catalog_page, snapshot, sources, search=search, product=product, severity=severity,
        published_from=published_from.isoformat() if published_from else None,
        published_to=published_to.isoformat() if published_to else None, offset=offset, limit=limit,
    )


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
            await conn.execute("SET LOCAL jit = off")
            body = await target_exposure(conn, target_id=target_id, target_kind=target_kind,
                                         snapshot=snapshot, matcher=matcher, registry=registry)
    if body is None:
        raise HTTPException(status_code=404, detail="Target not found")
    return body


@router.get("/exposure/intel/status")
async def exposure_intel_status(request: Request):
    """Snapshot in force, signed external bundle state, trusted key IDs, high-water mark, and intel source toggles."""
    device_advisories, intel_bundle = _intel_bundle_modules()
    loaded = await asyncio.to_thread(
        device_advisories.load_verified_snapshot,
        os.environ.get("DEVICE_INTEL_DB_PATH"),
        os.environ.get("DEVICE_INTEL_DB_SHA256"),
    )
    sources = disabled_intel_sources()
    sources_status = "unavailable"
    db_high_water = 0
    pool = getattr(request.app.state, "db_pool", None)
    if pool is not None:
        try:
            async with pool.acquire() as conn:
                sources, sources_status = await read_source_status(conn)
                try:
                    db_high_water = await intel_bundle.database_high_water(conn)
                except Exception as exc:
                    reraise_statement_timeout(exc)
                    db_high_water = 0
        except Exception as exc:
            reraise_statement_timeout(exc)
    effective_high_water = max(db_high_water, intel_bundle.read_high_water())
    bundle = await asyncio.to_thread(
        intel_bundle.bundle_status,
        not_older_than=device_advisories.BUNDLED_SNAPSHOT_GENERATED_AT,
        minimum_version=effective_high_water,
    )
    return {
        "in_force": {
            key: loaded.get(key)
            for key in ("status", "source", "snapshot_sha256", "record_count", "generated_at")
        },
        "bundle": bundle,
        "trusted_key_ids": sorted(intel_bundle.accepted_signers()),
        "high_water_version": effective_high_water,
        "sources_status": sources_status,
        "sources": sources,
    }


async def _activate_intel_bundle_archive(pool, archive_path: str) -> dict:
    _, intel_bundle = _intel_bundle_modules()
    async with pool.acquire() as conn:
        # One install at a time across API processes: the lock is held from reading the
        # high-water floor until the new version is recorded, so two uploads cannot both pass
        # the rollback check against the same floor.
        transaction = getattr(conn, "transaction", None)
        async with transaction() if transaction is not None else contextlib.nullcontext():
            if transaction is not None:
                await conn.execute("SELECT pg_advisory_xact_lock(hashtext($1))", intel_bundle.INSTALL_LOCK)
            # Re-verify opt-in inside the advisory lock to close TOCTOU if the setting was disabled mid-upload/sync.
            sources = await load_intel_sources(conn)
            if not bool(sources.get("external_bundle_updates")):
                raise HTTPException(
                    status_code=403,
                    detail={
                        "error": "external_intel_updates_disabled",
                        "message": (
                            "External vulnerability-intelligence bundle downloads and uploads are disabled by default. "
                            "Enable 'External intelligence bundle downloads & uploads' in Settings -> Threat intelligence or run: "
                            "shakerscan api PUT /settings/automation '{\"intel_external_bundle_updates\":true}'"
                        ),
                    },
                )
            await conn.execute(intel_bundle.HIGH_WATER_SCHEMA_SQL)
            floor = await intel_bundle.database_high_water(conn)
            try:
                result = await asyncio.to_thread(
                    intel_bundle.install_bundle, archive_path, floor=floor,
                )
            except intel_bundle.BundleError as exc:
                raise HTTPException(
                    status_code=422,
                    detail={
                        "error": "intel_bundle_refused",
                        "reason": exc.reason,
                        "message": f"Signed intelligence bundle refused: {exc.reason}",
                    },
                ) from None
            await intel_bundle.record_database_high_water(
                conn, result["bundle_version"], result.get("key_id"),
            )

    service_intel.invalidate_service_intelligence_cache()
    try:  # re-rank against the new snapshot in the background; never fails the install
        snapshot, matcher = await asyncio.to_thread(load_service_intelligence)
        warm_rank(pool, snapshot, matcher)
    except Exception as exc:
        logger.warning("exposure rank warm-up not started: %s", type(exc).__name__)
    return {
        "status": "installed",
        "bundle_version": result.get("bundle_version"),
        "generated_at": result.get("generated_at"),
        "key_id": result.get("key_id"),
        "record_count": result.get("record_count"),
        "replaced_version": result.get("replaced_version"),
        "snapshot_sha256": result.get("snapshot_sha256"),
    }


def _validate_official_sync_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower()
    try:
        port = parsed.port
    except ValueError:
        port = -1
    if (
        parsed.scheme != "https"
        or host not in _INTEL_SYNC_ALLOWED_HOSTS
        or port not in (None, 443)
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise HTTPException(
            status_code=502,
            detail={
                "error": "intel_bundle_sync_refused",
                "message": "Official bundle sync refused a redirect outside GitHub Releases.",
            },
        )
    return url


async def _download_official_intel_bundle(dest_path: str) -> int:
    url = _validate_official_sync_url(OFFICIAL_INTEL_BUNDLE_URL)
    try:
        async with httpx.AsyncClient(timeout=_INTEL_SYNC_TIMEOUT_SECONDS, follow_redirects=False) as client:
            for _hop in range(_INTEL_SYNC_MAX_REDIRECTS + 1):
                async with client.stream(
                    "GET",
                    url,
                    headers={"User-Agent": "shakerscan-intel-sync/1.0", "Accept": "application/octet-stream"},
                ) as response:
                    if response.status_code in (301, 302, 303, 307, 308):
                        location = response.headers.get("location") or ""
                        if not location:
                            raise HTTPException(
                                status_code=502,
                                detail={
                                    "error": "intel_bundle_sync_failed",
                                    "message": "GitHub Releases returned an empty redirect.",
                                },
                            )
                        url = _validate_official_sync_url(urllib.parse.urljoin(url, location))
                        continue
                    if response.status_code != 200:
                        raise HTTPException(
                            status_code=502,
                            detail={
                                "error": "intel_bundle_sync_failed",
                                "message": (
                                    f"Could not download the latest signed bundle from GitHub Releases "
                                    f"(HTTP {response.status_code}). Upload a .tar.gz bundle manually instead."
                                ),
                            },
                        )
                    total = 0
                    with open(dest_path, "wb") as handle:
                        async for chunk in response.aiter_bytes(65536):
                            if not chunk:
                                continue
                            total += len(chunk)
                            if total > MAX_INTEL_BUNDLE_UPLOAD_BYTES:
                                raise HTTPException(
                                    status_code=413,
                                    detail=f"Intelligence bundle exceeds {MAX_INTEL_BUNDLE_UPLOAD_BYTES} bytes",
                                )
                            handle.write(chunk)
                    if total == 0:
                        raise HTTPException(
                            status_code=502,
                            detail={
                                "error": "intel_bundle_sync_failed",
                                "message": "Downloaded intelligence bundle was empty.",
                            },
                        )
                    return total
    except HTTPException:
        raise
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=502,
            detail={
                "error": "intel_bundle_sync_failed",
                "message": (
                    f"Could not reach GitHub Releases to download the latest signed bundle "
                    f"({type(exc).__name__}). For air-gapped hosts, upload a .tar.gz bundle manually."
                ),
            },
        ) from None
    raise HTTPException(
        status_code=502,
        detail={
            "error": "intel_bundle_sync_failed",
            "message": "Too many redirects while downloading the official signed bundle.",
        },
    )


async def _require_external_bundle_updates_enabled(pool) -> None:
    """Fail closed unless a person explicitly enabled external intelligence bundle updates."""
    enabled = False
    async with pool.acquire() as conn:
        sources = await load_intel_sources(conn)
        enabled = bool(sources.get("external_bundle_updates"))
    if not enabled:
        raise HTTPException(
            status_code=403,
            detail={
                "error": "external_intel_updates_disabled",
                "message": (
                    "External vulnerability-intelligence bundle downloads and uploads are disabled by default. "
                    "Enable 'External intelligence bundle downloads & uploads' in Settings -> Threat intelligence or run: "
                    "shakerscan api PUT /settings/automation '{\"intel_external_bundle_updates\":true}'"
                ),
            },
        )


@router.post("/exposure/intel/install")
async def exposure_intel_install(request: Request):
    """Verify and activate an uploaded Ed25519-signed offline intelligence bundle (.tar.gz).

    Disabled by default: requires explicit operator opt-in (``intel_external_bundle_updates``).
    Signature, SHA-256, freshness, and monotonic high-water rollback checks are enforced before
    atomic activation; the active snapshot reloads on the next request with no container restart.
    """
    pool = getattr(request.app.state, "db_pool", None)
    if pool is None:
        raise HTTPException(status_code=503, detail="Database is not ready")
    await _require_external_bundle_updates_enabled(pool)

    async def _receive_upload(dest_path: str) -> int:
        received = 0
        with open(dest_path, "wb") as handle:
            async for chunk in request.stream():
                if not chunk:
                    continue
                received += len(chunk)
                if received > MAX_INTEL_BUNDLE_UPLOAD_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Intelligence bundle exceeds {MAX_INTEL_BUNDLE_UPLOAD_BYTES} bytes",
                    )
                await asyncio.to_thread(handle.write, chunk)
        return received

    with tempfile.TemporaryDirectory(prefix="shakerscan-intel-upload-") as staging_dir:
        archive_path = os.path.join(staging_dir, "bundle.tar.gz")
        try:
            total = await asyncio.wait_for(_receive_upload(archive_path), _INTEL_SYNC_TOTAL_SECONDS)
        except asyncio.TimeoutError:
            raise HTTPException(
                status_code=408,
                detail=f"Intelligence bundle upload timed out after {int(_INTEL_SYNC_TOTAL_SECONDS)} seconds",
            ) from None
        if total == 0:
            raise HTTPException(
                status_code=422,
                detail="Request body must contain a signed intelligence bundle (.tar.gz)",
            )
        return await _activate_intel_bundle_archive(pool, archive_path)


@router.post("/exposure/intel/sync")
async def exposure_intel_sync(request: Request):
    """On-demand operator action: download the latest signed bundle from GitHub Releases and verify it.

    Disabled by default: requires explicit operator opt-in (``intel_external_bundle_updates``).
    Only runs when explicitly invoked by a person (never automatically in the background). Downloads
    strictly from the hardcoded GitHub Releases ``intel-latest`` URL and runs the downloaded archive
    through the same Ed25519 signature, SHA-256, freshness, and rollback-floor checks as manual upload.
    """
    pool = getattr(request.app.state, "db_pool", None)
    if pool is None:
        raise HTTPException(status_code=503, detail="Database is not ready")
    await _require_external_bundle_updates_enabled(pool)

    with tempfile.TemporaryDirectory(prefix="shakerscan-intel-sync-") as staging_dir:
        archive_path = os.path.join(staging_dir, "bundle.tar.gz")
        try:
            await asyncio.wait_for(_download_official_intel_bundle(archive_path), _INTEL_SYNC_TOTAL_SECONDS)
        except asyncio.TimeoutError:
            raise HTTPException(
                status_code=502,
                detail={
                    "error": "intel_bundle_sync_failed",
                    "message": (
                        f"Downloading the latest signed bundle from GitHub Releases took longer than "
                        f"{int(_INTEL_SYNC_TOTAL_SECONDS)} seconds. Upload a .tar.gz bundle manually instead."
                    ),
                },
            ) from None
        return await _activate_intel_bundle_archive(pool, archive_path)
