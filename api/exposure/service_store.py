"""Bounded read model over existing target, device and Scan evidence stores."""
from __future__ import annotations

from dataclasses import replace
from typing import Any
import uuid

from fastapi import HTTPException

try:
    from list_contract import ListSpec, Page, SortKey, SqlParams, count_total, snapshot_time
except ModuleNotFoundError:  # package import layout
    from ..list_contract import ListSpec, Page, SortKey, SqlParams, count_total, snapshot_time
from .advisory_lookup import advisory_evaluation, advisory_header, full_advisories
from .hunt_service_sources import hunt_service_sources
from .service_actions import hunt_handoff, service_activities
from .intel_sources import load_intel_sources
from .service_intel import enrich_service, snapshot_summary
from .service_rows import attach_verification, listener_groups, severity_counts, verification_records
from .service_inventory import SCHEMA_VERSION, attach_findings, build_inventory, object_value, origin, text

MAX_SOURCES = 12
MAX_SOURCE_BYTES = 2 * 1024 * 1024
MAX_SERVICES = 500
MAX_FINDINGS = 300
# An estate-wide rank evaluates each target's retained evidence and advisory
# matches. Reject overly broad scopes before reading those inventories.
MAX_RANKED_TARGETS = 200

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

SCAN_SOURCES_SQL = """
SELECT a.action_id,a.capability_name,a.action_digest,a.result_digest,a.result_json,
       a.status,a.worker_id,a.finished_at,s.id AS scan_id
FROM scan_capability_actions a JOIN scans s ON s.id=a.scan_id
WHERE s.target_id=$1 AND s.device_target_id IS NULL
  AND (a.capability_name IN ('ports.discover','service.fingerprint','web.probe','web.identify')
       OR (a.capability_name='http.request' AND a.action_id='baseline.http'))
  AND a.status IN ('success','partial','timed_out','failed','cancelled')
ORDER BY a.finished_at DESC NULLS LAST,a.scan_id,a.action_id
LIMIT $2
"""
DEVICE_SOURCES_SQL = """
SELECT ds.id,ds.scan_id,ds.transport,ds.port,ds.state,ds.service_name,ds.product,
       ds.version,ds.cpe,ds.encrypted,ds.web_origin,ds.first_seen_at,ds.last_seen_at,
       ds.metadata_json->>'address' AS observed_address,
       ds.metadata_json->>'detection_method' AS detection_method,
       ds.metadata_json->'identity' AS protocol_identity,
       s.target_url AS scanned_locator,s.created_at AS scan_created_at,s.status AS scan_status,
       CASE WHEN s.target_url=d.primary_locator AND s.created_at >= $2
            THEN d.locator_generation ELSE NULL END AS observation_generation
FROM device_services ds JOIN device_targets d ON d.id=ds.device_target_id
LEFT JOIN scans s ON s.id=ds.scan_id AND s.device_target_id=ds.device_target_id
WHERE ds.device_target_id=$1
ORDER BY ds.transport,ds.port,ds.id LIMIT $3
"""


def _adapter_identity(value: Any) -> dict[str, Any]:
    identity = object_value(value)
    if identity.get("status") != "identified":
        return {}
    return {key: identity.get(key) for key in (
        "protocol", "version_reported", "version_basis", "authentication", "authentication_proof",
    )}


async def validated_scan_source(conn: Any, row: dict[str, Any]) -> dict[str, Any] | None:
    """Use the canonical result and manifest validators, not unchecked JSON."""
    try:
        from runtime.observation_store import PostgresObservationManifestStore, ObservationStoreError
        from scan.capability_result import CapabilityResultReference
    except ModuleNotFoundError:
        from ..runtime.observation_store import PostgresObservationManifestStore, ObservationStoreError
        from ..scan.capability_result import CapabilityResultReference
    payload = object_value(row.get("result_json"))
    if not payload:
        return None
    try:
        result = CapabilityResultReference.from_dict(payload)
        if (result.action_id != row["action_id"] or result.capability_name != row["capability_name"]
                or result.action_digest != row["action_digest"] or result.result_digest != row["result_digest"]
                or result.status.value != row["status"]):
            raise ValueError("action result identity mismatch")
        reference = result.observation_manifest_ref
        if reference is None:
            return None
        if reference.size_bytes > MAX_SOURCE_BYTES or reference.count > MAX_SERVICES * 4:
            raise ValueError("source exceeds service-view read budget")
        observations = await PostgresObservationManifestStore().load(
            conn, reference=reference, scan_id=str(row["scan_id"]), action_id=row["action_id"],
        )
        if observations is None:
            raise ValueError("source manifest unavailable")
        allowed = {
            "ports.discover": {"open_port"}, "service.fingerprint": {"open_port", "service"},
            "web.probe": {"http_fingerprint"}, "http.request": {"http_observation"},
            "web.identify": {"http_component"},
        }[row["capability_name"]]
        return {
            "ref": f"scan:{row['scan_id']}:{row['action_id']}",
            "scan_id": str(row["scan_id"]), "action_id": row["action_id"],
            "sha256": reference.sha256, "observed_at": row.get("finished_at"),
            "status": row["status"], "vantage": row.get("worker_id"),
            "observations": [item for item in observations if item.get("kind") in allowed],
        }
    except (ValueError, TypeError, KeyError, ObservationStoreError) as exc:
        # Preserve a stable reason without publishing private payloads or SQL.
        raise ValueError("service_source_invalid_or_over_budget") from exc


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
        for raw in rows[:MAX_SERVICES]:
            row = dict(raw)
            sources.append({
                "ref": f"device-service:{row['id']}", "scan_id": str(row["scan_id"]) if row.get("scan_id") else None,
                "observed_at": row["last_seen_at"], "status": row.get("scan_status") or "unknown",
                "locator_generation": row.get("observation_generation"),
                "observations": [{
                    **{key: row.get(key) for key in ("transport", "port", "state", "service_name", "product", "version", "cpe", "encrypted", "web_origin", "detection_method")},
                    # The protocol adapter's separate claims (protocol, reported build string,
                    # authentication and its proof); the inventory allowlists them again.
                    **_adapter_identity(row.get("protocol_identity")),
                    "kind": "device_service", "address": row.get("observed_address") or row.get("scanned_locator"),
                }],
            })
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
    finding_rows = await conn.fetch(
        f"""SELECT f.id,f.{owner},f.url,f.title,f.severity,f.status,f.last_verification_verdict,
                   {proof_expr} AS proof_state,
                   jsonb_build_object('service_id',f.evidence->>'service_id',
                     'pinned_address',f.evidence->>'pinned_address','connect_address',f.evidence->>'connect_address') AS evidence
            FROM findings f WHERE f.{owner}=$1 AND f.status='active'
            ORDER BY CASE f.severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END,
                     f.last_seen_at DESC, f.id LIMIT $2""", target_id, MAX_FINDINGS + 1,
    )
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


def _target_advisory_status(item: dict[str, Any]) -> str:
    if not item.get("observed"):
        return "not_observed"
    evaluation = item.get("advisory_evaluation")
    if not isinstance(evaluation, dict):
        return "unresolved"
    counts = evaluation.get("status_counts") or {}
    if int(counts.get("affected") or 0) > 0:
        return "affected"
    if int(counts.get("unresolved") or 0) > 0:
        return "unresolved"
    return "not_affected"


def _target_intel_counts(item: dict[str, Any]) -> tuple[int, int]:
    kev = 0
    briefed = 0
    for service in item.get("services") or ():
        if not isinstance(service, dict):
            continue
        for cand in service.get("cve_candidates") or ():
            if not isinstance(cand, dict):
                continue
            if cand.get("known_exploited"):
                kev += 1
            if cand.get("briefing"):
                briefed += 1
    return kev, briefed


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


def _risk_sort_key(item: dict[str, Any]) -> tuple[Any, ...]:
    kev, briefed = _target_intel_counts(item)
    sev = item.get("severity_counts") or {}
    return (
        -kev,
        -briefed,
        -int(sev.get("critical") or 0),
        -int(sev.get("high") or 0),
        -int(sev.get("medium") or 0),
        -len(item.get("services") or ()),
        str(item.get("kind") or ""),
        str(item.get("id") or ""),
    )


def _post_process_targets(
    items: list[dict[str, Any]],
    *,
    advisory_id: str | None,
    advisory_status: list[str] | None,
    intel: list[str] | None,
    sort: str,
) -> tuple[list[dict[str, Any]], dict[str, int] | None]:
    counts: dict[str, int] | None = None
    if advisory_id:
        counts = {"affected": 0, "unresolved": 0, "not_affected": 0, "not_observed": 0}
        for item in items:
            counts[_target_advisory_status(item)] += 1
        if advisory_status:
            wanted = set(advisory_status)
            items = [item for item in items if _target_advisory_status(item) in wanted]
    if intel:
        wanted_intel = set(intel)
        filtered: list[dict[str, Any]] = []
        for item in items:
            kev, briefed = _target_intel_counts(item)
            if ("kev" in wanted_intel and kev > 0) or ("briefed" in wanted_intel and briefed > 0):
                filtered.append(item)
        items = filtered
    if sort == "risk":
        items = sorted(items, key=_risk_sort_key)
    return items, counts


async def _ranked_inventory(
    conn: Any, params: tuple, snapshot: dict[str, Any], matcher: Any, registry: Any, *,
    advisory_id: str | None, scan_id: str | None, advisory_status: list[str] | None,
    intel: list[str] | None, sort: str,
) -> tuple[list[dict[str, Any]], dict[str, int] | None, dict[str, bool]]:
    rows = await conn.fetch(
        page_targets_sql(FILTERED_TARGETS_SQL + f" ORDER BY kind,id LIMIT {MAX_RANKED_TARGETS + 1}")
        + " ORDER BY page.kind,page.id",
        *params,
    )
    if len(rows) > MAX_RANKED_TARGETS:
        raise HTTPException(422, detail=(
            f"Risk ranking and intelligence filters require a scope of at most {MAX_RANKED_TARGETS} targets. "
            "Narrow the target selection, domain, or search."
        ))
    sources = await load_intel_sources(conn)
    scoped = _scoped(advisory_id, scan_id)
    items = [
        await target_inventory(conn, dict(row), snapshot, matcher, registry, intel_sources=sources, **scoped)
        for row in rows
    ]
    items, counts = _post_process_targets(
        items, advisory_id=advisory_id, advisory_status=advisory_status, intel=intel, sort=sort,
    )
    return items, counts, sources


def _ranked_position(item: dict[str, Any], sort: str) -> tuple:
    keys = _risk_sort_key(item)[:-1] if sort == "risk" else (item["kind"],)
    return (*keys, uuid.UUID(str(item["id"])))


def _ranked_cursor_row(item: dict[str, Any], sort: str) -> dict[str, Any]:
    *keys, target_id = _ranked_position(item, sort)
    row = {"id": target_id, "__list_id": target_id, "__list_sort": keys[0]}
    row.update({f"__list_sort_{index}": value for index, value in enumerate(keys[1:], 1)})
    return row


async def service_page_v1(conn: Any, page: Page, *, target_kind: str, target_id: list[uuid.UUID] | None,
                          root_domain: str | None, search: str, snapshot: dict[str, Any], matcher: Any,
                          registry: Any, advisory_id: str | None = None, scan_id: str | None = None,
                          include_candidates: bool = True, advisory_status: list[str] | None = None,
                          intel: list[str] | None = None, sort: str = "default") -> dict[str, Any]:
    """One list/v1 page of targets (keyset by kind, then id), each with its service inventory."""
    target_id = _target_ids(target_id)
    params = (target_kind, target_id, root_domain.lower().rstrip(".") if root_domain else None, search.lower().strip())
    ranked = bool(advisory_status or intel or sort == "risk")
    if sort == "risk":
        page = replace(page, sort="risk")
    plan = SERVICES_V1.plan(page, filters={
        "target_kind": target_kind, "target_id": target_id,
        "root_domain": params[2], "search": params[3],
        "advisory_id": advisory_id, "advisory_status": advisory_status,
        "intel": intel, "sort": sort, "scan_id": scan_id,
    })
    if ranked:
        generated_at = await snapshot_time(conn)
        items, status_counts, sources = await _ranked_inventory(
            conn, params, snapshot, matcher, registry, advisory_id=advisory_id, scan_id=scan_id,
            advisory_status=advisory_status, intel=intel, sort=sort,
        )
        total = len(items)
        if plan.position is not None:
            items = [item for item in items if _ranked_position(item, sort) > plan.position]
        page_items = items[:plan.fetch_limit]
        body = plan.envelope(
            [_ranked_cursor_row(item, sort) for item in page_items],
            total=total,
            total_kind="exact" if page.count != "none" else "none",
            generated_at=generated_at,
        )
        body["items"] = page_items[:page.limit]
        if not include_candidates:
            _strip_service_candidates(body["items"])
        body.update(_intelligence_fields(snapshot))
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
    need_candidates = include_candidates or bool(intel) or sort == "risk"
    scoped = _scoped(advisory_id, scan_id, include_candidates=need_candidates)
    intel_sources = await load_intel_sources(conn)
    items = [await target_inventory(conn, dict(row), snapshot, matcher, registry,
                                    intel_sources=intel_sources, **scoped)
             for row in rows[: page.limit]]
    items, status_counts = _post_process_targets(
        items, advisory_id=advisory_id, advisory_status=advisory_status, intel=intel, sort=sort,
    )
    if not include_candidates and need_candidates:
        _strip_service_candidates(items)
    body["items"] = items
    body.update(_intelligence_fields(snapshot))
    if advisory_id:
        body["advisory"] = advisory_header(snapshot, advisory_id, intel_sources)
        if status_counts is not None:
            body["advisory_status_counts"] = status_counts
    return body


async def service_page(conn: Any, *, target_kind: str, target_id: list[uuid.UUID] | None, root_domain: str | None,
                       search: str, limit: int, offset: int, snapshot: dict[str, Any], matcher: Any, registry: Any,
                       advisory_id: str | None = None, scan_id: str | None = None,
                       include_candidates: bool = True, advisory_status: list[str] | None = None,
                       intel: list[str] | None = None, sort: str = "default") -> dict[str, Any]:
    target_id = _target_ids(target_id)
    params = (target_kind, target_id, root_domain.lower().rstrip(".") if root_domain else None, search.lower().strip())
    if advisory_status or intel or sort == "risk":
        targets, status_counts, sources = await _ranked_inventory(
            conn, params, snapshot, matcher, registry, advisory_id=advisory_id, scan_id=scan_id,
            advisory_status=advisory_status, intel=intel, sort=sort,
        )
        total = len(targets)
        targets = targets[offset:offset + limit]
        if not include_candidates:
            _strip_service_candidates(targets)
        fields = _intelligence_fields(snapshot)
        body = {
            "schema_version": fields["schema_version"], "targets": targets, "total_targets": total,
            "limit": limit, "offset": offset, "has_more": offset + len(targets) < total,
            "intelligence": fields["intelligence"], "limitations": fields["limitations"],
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
    need_candidates = include_candidates or bool(intel) or sort == "risk"
    scoped = _scoped(advisory_id, scan_id, include_candidates=need_candidates)
    intel_sources = await load_intel_sources(conn)
    targets = [await target_inventory(conn, dict(row), snapshot, matcher, registry,
                                      intel_sources=intel_sources, **scoped) for row in rows]
    raw_count = len(targets)
    targets, status_counts = _post_process_targets(
        targets, advisory_id=advisory_id, advisory_status=advisory_status, intel=intel, sort=sort,
    )
    if not include_candidates and need_candidates:
        _strip_service_candidates(targets)
    fields = _intelligence_fields(snapshot)
    body = {
        "schema_version": fields["schema_version"], "targets": targets, "total_targets": total,
        "limit": limit, "offset": offset, "has_more": offset + raw_count < total,
        "intelligence": fields["intelligence"], "limitations": fields["limitations"],
    }
    if advisory_id:
        body["advisory"] = advisory_header(snapshot, advisory_id, intel_sources)
        if status_counts is not None:
            body["advisory_status_counts"] = status_counts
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
