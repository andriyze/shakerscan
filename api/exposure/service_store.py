"""Bounded read model over existing target, device and Scan evidence stores."""
from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import logging
from typing import Any
import uuid

try:
    from list_contract import ListSpec, Page, SortKey, SqlParams, count_total, snapshot_time
except ModuleNotFoundError:  # package import layout
    from ..list_contract import ListSpec, Page, SortKey, SqlParams, count_total, snapshot_time
from .advisory_lookup import advisory_evaluation, advisory_header, full_advisories
from .hunt_service_sources import hunt_service_sources
from .service_actions import hunt_handoff, service_activities
from .intel_sources import load_intel_sources
from .service_intel import enrich_service, load_service_intelligence, snapshot_summary
from .service_rank import WARMER, rank_or_schedule, rank_summaries, summary_of
from .service_sources import (
    DEVICE_SOURCES_SQL, MAX_FINDINGS, MAX_SERVICES, MAX_SOURCES, SCAN_SOURCES_SQL,
    device_source, findings_sql, validated_scan_source,
)
from .service_rows import attach_verification, listener_groups, severity_counts, verification_records
from .service_inventory import SCHEMA_VERSION, attach_findings, build_inventory, origin, text


# The filtered inventory without the device locator-change time, which only the page's rows need
# (``page_targets_sql``): the count and the page order never compute it per skipped row.
FILTERED_TARGETS_SQL = """
WITH inventory_targets AS (
 SELECT id, 'web'::text AS kind, COALESCE(name,url) AS label, url AS locator,
        root_domain, NULL::integer AS locator_generation, NULL::timestamptz AS created_at
 FROM targets WHERE is_active=true AND COALESCE(discovery_source,'') <> 'model-intake'
 UNION ALL
 SELECT d.id, 'device', d.name, d.primary_locator, NULL::text, d.locator_generation, d.created_at
 FROM device_targets d WHERE d.is_active=true
)
SELECT * FROM inventory_targets
WHERE ($1::text='all' OR kind=$1) AND ($2::uuid[] IS NULL OR id=ANY($2::uuid[]))
 AND ($3::text IS NULL OR lower(root_domain)=$3 OR
      (kind='device' AND (lower(locator)=$3 OR right(lower(locator),length($3)+1)='.'||$3)))
 AND ($4::text='' OR strpos(lower(label),$4)>0 OR strpos(lower(locator),$4)>0)
"""


logger = logging.getLogger(__name__)


def page_targets_sql(page_sql: str, extra: str = "") -> str:
    """The rows of ``page_sql`` (a query over ``FILTERED_TARGETS_SQL`` keeping its columns, in page
    order) with the device locator-change time, the columns ``target_inventory`` reads."""
    return f"""SELECT page.id, page.kind, page.label, page.locator, page.root_domain, page.locator_generation,
       CASE WHEN page.kind = 'device' THEN COALESCE(
           (SELECT max(changed_at) FROM device_locator_history h WHERE h.device_target_id=page.id),
           page.created_at) END AS locator_changed_at{extra}
FROM ({page_sql}) page"""


SERVICES_V1 = ListSpec(
    scope="exposure_services",
    sorts={
        "kind": SortKey("f.kind", "text"),
        "risk": SortKey("kev_rank", "int", then=(
            ("briefed_rank", "int"), ("critical_rank", "int"), ("high_rank", "int"),
            ("medium_rank", "int"), ("service_rank", "int"), ("kind", "text"),
        )),
    },
    default_sort="kind",
    fields={"id": "f.id"},
    id_expr="f.id",
)


TARGETS_SQL = FILTERED_TARGETS_SQL  # the filter (count and order), kept under its former name

async def target_inventory(conn: Any, target: dict[str, Any], snapshot: dict[str, Any], matcher: Any, registry: Any, *,
                           advisory_id: str | None = None, scan_id: str | None = None,
                           every_advisory: bool = False, include_candidates: bool = True,
                           intel_sources: dict[str, bool] | None = None) -> dict[str, Any]:
    """One target's listeners. ``scan_id`` keeps the listeners that Scan observed;
    ``advisory_id`` adds that one CVE's evaluation per listener; ``every_advisory`` adds every
    advisory naming each listener, each evaluated on its own (no candidate cap)."""
    target_id = uuid.UUID(str(target["id"]))
    sources = []
    warnings = []
    source_truncated = False
    if target["kind"] == "web":
        rows = await conn.fetch(SCAN_SOURCES_SQL, target_id, MAX_SOURCES + 1)
        source_truncated = len(rows) > MAX_SOURCES
        for raw in rows[:MAX_SOURCES]:
            row = dict(raw)
            try:
                source = await validated_scan_source(conn, row)
                if source:
                    sources.append(source)
            except ValueError:
                warnings.append(f"Evidence for scan {row['scan_id']} / {row['action_id']} could not be validated or exceeds the read budget.")
    else:
        rows = await conn.fetch(DEVICE_SOURCES_SQL, target_id, target["locator_changed_at"], MAX_SERVICES + 1)
        source_truncated = len(rows) > MAX_SERVICES
        sources.extend(device_source(dict(raw)) for raw in rows[:MAX_SERVICES])
    hunt_sources, hunt_warnings, hunt_truncated = await hunt_service_sources(conn, target)
    sources.extend(hunt_sources)
    warnings.extend(hunt_warnings)
    source_truncated = source_truncated or hunt_truncated
    services, rejected = build_inventory(target, sources)
    if len(services) > MAX_SERVICES:
        source_truncated = True
        services = services[:MAX_SERVICES]
    if scan_id is not None:
        services = [service for service in services
                    if any(item.get("scan_id") == scan_id for item in service.get("evidence") or ())]
    if rejected:
        warnings.append(f"{rejected} malformed or non-positive service observations were omitted.")
    if source_truncated:
        warnings.append("The retained-evidence window is truncated to recent observations; inspect its source Scans and Hunts for full history.")
    # The column name is server-selected, never user-supplied SQL.
    owner = "device_target_id" if target["kind"] == "device" else "target_id"
    try:
        from finding_routes.proof_sql import latest_retest_mode_sql, proof_state_sql
    except ModuleNotFoundError:  # package import in host-side tests
        from ..finding_routes.proof_sql import latest_retest_mode_sql, proof_state_sql
    fetchval = getattr(conn, "fetchval", None)
    has_verifications_table = (
        bool(await fetchval("SELECT to_regclass('finding_verifications') IS NOT NULL"))
        if callable(fetchval)
        else False
    )
    retest_mode_expr = (
        latest_retest_mode_sql(finding_id="f.id", verdict="f.last_verification_verdict")
        if has_verifications_table
        else "NULL::text"
    )
    proof_expr = proof_state_sql(
        evidence="f.evidence", severity="f.severity", verdict="f.last_verification_verdict",
        retest_mode=retest_mode_expr,
    )
    finding_rows = await conn.fetch(findings_sql(owner, proof_expr), target_id, MAX_FINDINGS + 1)
    unlinked = attach_findings(target, services, [dict(row) for row in finding_rows[:MAX_FINDINGS]])
    if intel_sources is None:
        intel_sources = await load_intel_sources(conn)
    for service in services:
        if include_candidates or every_advisory:
            enrich_service(service, snapshot, matcher, intel_sources)
        else:
            service.setdefault("cve_candidates", [])
            service.setdefault("candidates_truncated", False)
            service.setdefault("advisory_changes", [])
            service.setdefault("advisory_follow_up", [])
            service.setdefault("intelligence_status", "omitted")
        service["activities"] = service_activities(target, service, registry)
        service["hunt_href"] = hunt_handoff(target, service)
        if every_advisory:
            service["advisories"] = full_advisories(service, snapshot, intel_sources)
    attach_verification(target, services, await verification_records(conn, target, services))
    groups = listener_groups(services)
    extra = {"advisory_evaluation": advisory_evaluation(services, snapshot, advisory_id, intel_sources)} if advisory_id else {}
    return {
        "id": str(target_id), "kind": target["kind"], "label": text(target["label"], 300),
        "locator": origin(target["locator"]) if target["kind"] == "web" else text(target["locator"], 253),
        "root_domain": text(target.get("root_domain"), 253) or None,
        "services": services, "source_count": len(sources), "sources_truncated": source_truncated,
        "warnings": warnings, "unlinked_findings_count": unlinked,
        "findings_truncated": len(finding_rows) > MAX_FINDINGS,
        # Noise control: one row per listener product/version, ordered by consequence; members
        # stay in "services" for inspection, and quiet (inconclusive, unlinked) rows are flagged.
        "listener_groups": groups, "severity_counts": severity_counts(groups),
        # A target with no retained service observation says so rather than reading as clean.
        "observed": bool(services), **extra,
    }


def _intelligence_fields(snapshot: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "intelligence": snapshot_summary(snapshot),
        "limitations": [
            "This view reads existing evidence only; it performs no scans, logins or exploit execution.",
            "Web history is bounded to 12 canonical Scan actions and 12 settled Hunt receipts per target. Hunt output without a validated durable receipt is not imported.",
            "A missing service, CVE match or linked finding does not establish a clean assessment.",
        ],
    }


def _target_ids(value: Any) -> list[uuid.UUID] | None:
    """One id or several: internal callers (Hunt service evidence) still pass a single UUID."""
    if value is None:
        return None
    if isinstance(value, (uuid.UUID, str)):
        return [value if isinstance(value, uuid.UUID) else uuid.UUID(value)]
    ids = list(dict.fromkeys(value))
    return ids or None


def _scoped(
    advisory_id: str | None,
    scan_id: str | None,
    *,
    include_candidates: bool = True,
) -> dict[str, Any]:
    """Only the filters a request set, so an unfiltered page calls target_inventory as before."""
    out: dict[str, Any] = {
        key: value for key, value in (("advisory_id", advisory_id), ("scan_id", scan_id)) if value
    }
    if not include_candidates:
        out["include_candidates"] = False
    return out


def _strip_service_candidates(items: list[dict[str, Any]]) -> None:
    """``include_candidates=false`` with ``intel=``/``sort=risk``: candidates were computed only to
    filter and rank. Drop them and rebuild the summaries derived from them (``listener_groups``,
    ``severity_counts``), so the page reads exactly as an ``include_candidates=false`` page."""
    for item in items:
        services = [service for service in item.get("services") or () if isinstance(service, dict)]
        for service in services:
            service["cve_candidates"] = []
            service["candidates_truncated"] = False
            service["advisory_changes"] = []
            service["advisory_follow_up"] = []
            service["intelligence_status"] = "omitted"
        if "listener_groups" in item:
            groups = listener_groups(services)
            item["listener_groups"] = groups
            item["severity_counts"] = severity_counts(groups)


def _omit_candidate_bodies(items: list[dict[str, Any]]) -> None:
    """``candidate_detail=summary``: keep ``listener_groups`` and ``severity_counts`` computed
    from full advisory matching, while omitting the multi-megabyte per-service ``cve_candidates``
    list until the operator opens one target's detail drawer."""
    for item in items:
        for service in item.get("services") or ():
            if isinstance(service, dict) and service.get("cve_candidates"):
                service["candidate_count"] = len(service["cve_candidates"])
                service["cve_candidates"] = []
                service["candidates_omitted"] = True


def _advisory_counts(summaries: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"affected": 0, "unresolved": 0, "not_affected": 0, "not_observed": 0}
    for summary in summaries:
        counts[summary["advisory_status"]] += 1
    return counts


def _rank_key(summary: dict[str, Any], sort: str) -> tuple[Any, ...]:
    """The order before the id tiebreaker. Ascending reads highest risk first: KEV, then briefed,
    then critical/high/medium listener rows, then the number of listeners."""
    if sort != "risk":
        return (str(summary["kind"]),)
    sev = summary.get("severity_counts") or {}
    return (
        -int(summary["kev"]), -int(summary["briefed"]), -int(sev.get("critical") or 0),
        -int(sev.get("high") or 0), -int(sev.get("medium") or 0), -int(summary["services"]),
        str(summary["kind"]),
    )


def _scope_key(params: tuple) -> tuple:
    return (params[0], tuple(params[1]) if params[1] else None, params[2], params[3])


async def _scope_rows(conn: Any, params: tuple) -> list[dict[str, Any]]:
    return [dict(row) for row in await conn.fetch(
        page_targets_sql(FILTERED_TARGETS_SQL) + " ORDER BY page.kind, page.id", *params)]


async def _ranked_scope(
    conn: Any, params: tuple, snapshot: dict[str, Any], matcher: Any, *,
    advisory_id: str | None, scan_id: str | None, advisory_status: list[str] | None,
    intel: list[str] | None, sort: str, pool: Any = None,
) -> tuple[list[tuple[tuple[Any, ...], dict[str, Any]]], dict[str, int] | None, dict[str, bool],
           dict[str, Any], list[dict[str, Any]]]:
    """Every target in scope, filtered and ordered on its intelligence before any page is cut.

    No scope cap: the evidence is read in a few batched statements per chunk of targets, each
    target's summary is cached, and only the page's own rows are read in full afterwards. With
    ``pool`` (the API route) a few missing summaries are computed now and a larger cold set is
    ranked in the background (``ranking`` then says ``warming``); without it (direct callers)
    every one is computed now.
    Returns ``(position, row)`` pairs of the ranked targets in ascending order, the advisory rollup
    over them (before ``advisory_status`` filters it), the operator's intelligence sources, the
    ``ranking`` state (``complete`` or ``warming``, ranked of total) and every row in scope in
    inventory order."""
    rows = await _scope_rows(conn, params)
    sources = await load_intel_sources(conn)
    if pool is None:
        summaries = await rank_summaries(conn, rows, snapshot, matcher, sources,
                                         advisory_id=advisory_id, scan_id=scan_id)
    else:
        summaries = await rank_or_schedule(
            conn, pool, rows, lambda reader: _scope_rows(reader, params), _scope_key(params), snapshot, matcher,
            sources, advisory_id=advisory_id, scan_id=scan_id)
    known = [index for index, summary in enumerate(summaries) if summary is not None]
    ranking = {"state": "complete" if len(known) == len(rows) else "warming", "ranked": len(known),
               "total": len(rows)}
    summaries, ranked_rows = [summaries[index] for index in known], [rows[index] for index in known]
    counts = _advisory_counts(summaries) if advisory_id else None
    ranked = [((*_rank_key(summaries[index], sort), uuid.UUID(str(ranked_rows[index]["id"]))), ranked_rows[index])
              for index in _selected(summaries, advisory_status=advisory_status, intel=intel)]
    ranked.sort(key=lambda entry: entry[0])
    return ranked, counts, sources, ranking, rows


def warm_rank(pool: Any, snapshot: dict[str, Any] | None = None, matcher: Any = None) -> Any:
    """Start (or join) the background rank of the whole active inventory; returns its task."""
    if snapshot is None:
        snapshot, matcher = load_service_intelligence()
    params = ("all", None, None, "")
    return WARMER.ensure(pool, (_scope_key(params), None, None), lambda conn: _scope_rows(conn, params),
                         snapshot, matcher)


def seconds_to_next_utc_day(now: datetime | None = None, *, margin: float = 60.0) -> float:
    """Seconds until ``margin`` past the next UTC midnight."""
    now = now or datetime.now(timezone.utc)
    midnight = datetime.combine(now.date() + timedelta(days=1), datetime.min.time(), tzinfo=timezone.utc)
    return (midnight - now).total_seconds() + margin


async def warm_rank_in_background(pool: Any, *, delay: float = 5.0, daily: bool = True) -> None:
    """The API lifespan's maintenance task: rank the inventory before the first Exposure view
    asks, then again just after each UTC midnight, when every summary's freshness day has passed
    (requests meanwhile are served the previous day's summaries). A failure is logged only;
    requests then rank on demand."""
    await asyncio.sleep(delay)
    while True:
        try:
            snapshot, matcher = await asyncio.to_thread(load_service_intelligence)
            task = warm_rank(pool, snapshot, matcher)
            if task is not None:
                await task
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # never stops the API
            logger.warning("exposure rank warm-up skipped: %s", type(exc).__name__)
        if not daily:
            return
        await asyncio.sleep(seconds_to_next_utc_day())


def _selected(summaries: list[dict[str, Any]], *, advisory_status: list[str] | None,
              intel: list[str] | None) -> list[int]:
    """The positions of the summaries an ``advisory_status``/``intel`` filter keeps."""
    wanted_status = set(advisory_status or ())
    wanted_intel = set(intel or ())
    return [
        index for index, summary in enumerate(summaries)
        if not (wanted_status and summary["advisory_status"] not in wanted_status)
        and not (wanted_intel and not (("kev" in wanted_intel and summary["kev"] > 0)
                                       or ("briefed" in wanted_intel and summary["briefed"] > 0)))
    ]


def _post_process_targets(
    items: list[dict[str, Any]], *, advisory_id: str | None, advisory_status: list[str] | None,
    intel: list[str] | None, sort: str,
) -> tuple[list[dict[str, Any]], dict[str, int] | None]:
    """Filter and order already-built inventories with the rules the estate rank applies."""
    summaries = [summary_of(item) for item in items]
    counts = _advisory_counts(summaries) if advisory_id else None
    kept = _selected(summaries, advisory_status=advisory_status, intel=intel)
    if sort == "risk":
        kept.sort(key=lambda index: (*_rank_key(summaries[index], sort), str(items[index].get("id"))))
    return [items[index] for index in kept], counts


def _ranked_cursor_row(position: tuple[Any, ...]) -> dict[str, Any]:
    *keys, target_id = position
    row = {"id": target_id, "__list_id": target_id, "__list_sort": keys[0]}
    row.update({f"__list_sort_{index}": value for index, value in enumerate(keys[1:], 1)})
    return row


async def _page_inventories(conn: Any, rows: list[dict[str, Any]], snapshot: dict[str, Any], matcher: Any,
                            registry: Any, sources: dict[str, bool], *, advisory_id: str | None,
                            scan_id: str | None, include_candidates: bool) -> list[dict[str, Any]]:
    """The page's rows in full. Candidates are read for the page as for the rank, then dropped when
    the request asked for none, so a ranked page never disagrees with its own order."""
    scoped = _scoped(advisory_id, scan_id)
    items = [await target_inventory(conn, row, snapshot, matcher, registry, intel_sources=sources, **scoped)
             for row in rows]
    if not include_candidates:
        _strip_service_candidates(items)
    return items


async def service_page_v1(conn: Any, page: Page, *, target_kind: str, target_id: list[uuid.UUID] | None,
                          root_domain: str | None, search: str, snapshot: dict[str, Any], matcher: Any,
                          registry: Any, advisory_id: str | None = None, scan_id: str | None = None,
                          include_candidates: bool = True, candidate_detail: str = "full",
                          advisory_status: list[str] | None = None,
                          intel: list[str] | None = None, sort: str = "default",
                          pool: Any = None) -> dict[str, Any]:
    """One list/v1 page of targets (keyset by kind, then id), each with its service inventory."""
    target_id = _target_ids(target_id)
    params = (target_kind, target_id, root_domain.lower().rstrip(".") if root_domain else None, search.lower().strip())
    ranked = bool(advisory_status or intel or sort == "risk")
    if sort == "risk":
        page = replace(page, sort="-risk" if (page.sort or "").startswith("-") else "risk")
    plan = SERVICES_V1.plan(page, filters={
        "target_kind": target_kind, "target_id": target_id,
        "root_domain": params[2], "search": params[3],
        "advisory_id": advisory_id, "advisory_status": advisory_status,
        "intel": intel, "sort": sort, "scan_id": scan_id,
    })
    if ranked:
        generated_at = await snapshot_time(conn)
        entries, status_counts, sources, ranking, rows = await _ranked_scope(
            conn, params, snapshot, matcher, advisory_id=advisory_id, scan_id=scan_id,
            advisory_status=advisory_status, intel=intel, sort=sort, pool=pool,
        )
        total = len(entries)
        if plan.descending:
            entries.reverse()
        total_kind = "exact"
        warming = ranking["state"] == "warming"
        if warming:
            # A preview cannot start or continue a traversal of the eventual ranked list: the first
            # page previews without a cursor, a continuation waits (see below).
            preview = [row for _position, row in entries] if intel or advisory_status else rows
            total = len(preview)
            total_kind = "at_least" if intel or advisory_status else "exact"
            page_rows = preview[:page.limit] if plan.position is None else []
            cursor_rows = []
        else:
            if plan.position is not None:
                after = tuple(plan.position)
                entries = [entry for entry in entries
                           if (entry[0] < after if plan.descending else entry[0] > after)]
            window = entries[:plan.fetch_limit]
            page_rows = [row for _position, row in window[:page.limit]]
            cursor_rows = [_ranked_cursor_row(position) for position, _row in window]
        body = plan.envelope(cursor_rows, total=total,
                             total_kind=total_kind if page.count != "none" else "none",
                             generated_at=generated_at)
        if warming and plan.position is not None:
            # Never the end of the list: the same cursor, to be asked again once ranking completes.
            body["has_more"], body["next_cursor"] = True, page.cursor
        body["items"] = await _page_inventories(
            conn, page_rows, snapshot, matcher, registry, sources,
            advisory_id=advisory_id, scan_id=scan_id, include_candidates=include_candidates,
        )
        if include_candidates and candidate_detail == "summary":
            _omit_candidate_bodies(body["items"])
        body.update(_intelligence_fields(snapshot), ranking=ranking)
        if advisory_id:
            body["advisory"] = advisory_header(snapshot, advisory_id, sources)
            body["advisory_status_counts"] = status_counts
        return body
    sql_params = SqlParams(params)
    keyset = plan.keyset_clauses(sql_params)
    inner = (f"SELECT f.*, {plan.keyset_select} FROM ({FILTERED_TARGETS_SQL}) f"
             + (f" WHERE {' AND '.join(keyset)}" if keyset else "")
             + f" ORDER BY {plan.order_by} LIMIT {plan.fetch_limit}")
    generated_at = await snapshot_time(conn)
    # The outer query keeps the inner page's order, ascending or descending, through its aliases.
    direction = "DESC" if plan.descending else "ASC"
    rows = await conn.fetch(
        page_targets_sql(inner, ", page.__list_sort, page.__list_id")
        + f" ORDER BY page.__list_sort {direction}, page.__list_id {direction}",
        *sql_params.values,
    )
    total, total_kind = await count_total(conn, page.count, from_sql=f"({FILTERED_TARGETS_SQL}) f",
                                          values=list(params))
    body = plan.envelope(rows, total=total, total_kind=total_kind, generated_at=generated_at)
    # One inventory per page row, in page order: a connected device and its host target share an
    # id, so the id alone does not name a row.
    scoped = _scoped(advisory_id, scan_id, include_candidates=include_candidates)
    intel_sources = await load_intel_sources(conn)
    items = [await target_inventory(conn, dict(row), snapshot, matcher, registry,
                                    intel_sources=intel_sources, **scoped)
             for row in rows[: page.limit]]
    if include_candidates and candidate_detail == "summary":
        _omit_candidate_bodies(items)
    body["items"] = items
    body.update(_intelligence_fields(snapshot))
    if advisory_id:
        body["advisory"] = advisory_header(snapshot, advisory_id, intel_sources)
        body["advisory_status_counts"] = _advisory_counts([summary_of(item) for item in items])
    return body


async def service_page(conn: Any, *, target_kind: str, target_id: list[uuid.UUID] | None, root_domain: str | None,
                       search: str, limit: int, offset: int, snapshot: dict[str, Any], matcher: Any, registry: Any,
                       advisory_id: str | None = None, scan_id: str | None = None,
                       include_candidates: bool = True, candidate_detail: str = "full",
                       advisory_status: list[str] | None = None,
                       intel: list[str] | None = None, sort: str = "default",
                       pool: Any = None) -> dict[str, Any]:
    target_id = _target_ids(target_id)
    params = (target_kind, target_id, root_domain.lower().rstrip(".") if root_domain else None, search.lower().strip())
    if advisory_status or intel or sort == "risk":
        entries, status_counts, sources, ranking, rows = await _ranked_scope(
            conn, params, snapshot, matcher, advisory_id=advisory_id, scan_id=scan_id,
            advisory_status=advisory_status, intel=intel, sort=sort, pool=pool,
        )
        warming = ranking["state"] == "warming"
        if warming and not (intel or advisory_status):
            ordered = rows  # not ranked yet: inventory order until ``ranking`` is complete
        else:
            ordered = [row for _position, row in entries]
        total = len(ordered)
        targets = await _page_inventories(
            conn, ordered[offset:offset + limit] if not warming or not offset else [],
            snapshot, matcher, registry, sources,
            advisory_id=advisory_id, scan_id=scan_id, include_candidates=include_candidates,
        )
        if include_candidates and candidate_detail == "summary":
            _omit_candidate_bodies(targets)
        fields = _intelligence_fields(snapshot)
        body = {
            "schema_version": fields["schema_version"], "targets": targets, "total_targets": total,
            # While warming the first page is a preview without a continuation; a later offset is
            # never the end of the list: no rows yet, ``has_more`` true, ask again when ranked.
            "limit": limit, "offset": offset,
            "has_more": bool(offset) if warming else offset + len(targets) < total,
            "intelligence": fields["intelligence"], "limitations": fields["limitations"],
            "ranking": ranking,
        }
        if advisory_id:
            body["advisory"] = advisory_header(snapshot, advisory_id, sources)
            body["advisory_status_counts"] = status_counts
        return body
    total = int(await conn.fetchval(f"SELECT count(*) FROM ({FILTERED_TARGETS_SQL}) filtered", *params) or 0)
    rows = await conn.fetch(
        page_targets_sql(FILTERED_TARGETS_SQL + " ORDER BY kind,id LIMIT $5 OFFSET $6") + " ORDER BY page.kind, page.id",
        *params, limit, offset,
    )
    scoped = _scoped(advisory_id, scan_id, include_candidates=include_candidates)
    intel_sources = await load_intel_sources(conn)
    targets = [await target_inventory(conn, dict(row), snapshot, matcher, registry,
                                      intel_sources=intel_sources, **scoped) for row in rows]
    if include_candidates and candidate_detail == "summary":
        _omit_candidate_bodies(targets)
    fields = _intelligence_fields(snapshot)
    body = {
        "schema_version": fields["schema_version"], "targets": targets, "total_targets": total,
        "limit": limit, "offset": offset, "has_more": offset + len(targets) < total,
        "intelligence": fields["intelligence"], "limitations": fields["limitations"],
    }
    if advisory_id:
        body["advisory"] = advisory_header(snapshot, advisory_id, intel_sources)
        body["advisory_status_counts"] = _advisory_counts([summary_of(item) for item in targets])
    return body


async def target_exposure(conn: Any, *, target_id: uuid.UUID, target_kind: str, snapshot: dict[str, Any],
                          matcher: Any, registry: Any) -> dict[str, Any] | None:
    """One target's whole exposure: its listeners and components, with every advisory naming a
    component evaluated on its own. None when no active target has this id. A connected device and
    its host target share an id, so both inventories are returned unless ``target_kind`` picks one."""
    rows = await conn.fetch(
        page_targets_sql(FILTERED_TARGETS_SQL + " ORDER BY kind,id") + " ORDER BY page.kind, page.id",
        target_kind, [target_id], None, "",
    )
    if not rows:
        return None
    targets = [await target_inventory(conn, dict(row), snapshot, matcher, registry, every_advisory=True)
               for row in rows]
    fields = _intelligence_fields(snapshot)
    return {"schema_version": fields["schema_version"], "targets": targets,
            "intelligence": fields["intelligence"], "limitations": fields["limitations"]}
