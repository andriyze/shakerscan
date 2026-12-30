"""Summarise what a Hunt already knows about its target before it probes anything.

A Hunt's context pack described the target, the policy and the budget, but said nothing about
the durable knowledge the deployment had already accumulated for that same target: the endpoint
inventory built by prior DAST/ASM scans, the findings those scans produced, and which of those
findings are already deterministically verified. All of it was reachable through
``POST /hunts/{id}/query``, but an agent planning from the context pack had no way to know it was
there, so it re-derived the attack surface from scratch and could re-hunt a bug the deployment
had already proven.

This module produces a compact, secret-free census of that knowledge, embedded in the context
pack as ``prior_knowledge``. It is a signpost, not a data dump: counts and the query needed to
read the rows, so the agent can decide to spend a query instead of a crawl. ``untested`` marks
the frontier worth spending budget on; ``already_verified`` marks work that is finished.
"""

from __future__ import annotations

from typing import Any, Mapping


SCHEMA_VERSION = "hunt-prior-knowledge/v1"

#: Query kinds the census advertises, per plane. Current knowledge notes are interpretations.
#: The legacy notes query remains available for old receipts.
#: Every entry is a ``HuntQueryRequest.kind`` (tests/test_hunt_prior_knowledge.py checks both).
WEB_QUERY_KINDS: tuple[str, ...] = (
    "summary", "attempts", "endpoints", "endpoint_groups", "findings", "candidates",
    "principals", "hypotheses", "interpretations", "negative_results", "changes", "continue",
    "traffic", "traffic_body", "coverage", "coverage_gaps", "receipts", "scans", "collections",
    "graph_nodes", "graph_edges", "service_intelligence", "activity",
)
#: Network Hunts share the web/API target row but do not support the web coverage map (`coverage`).
NETWORK_QUERY_KINDS: tuple[str, ...] = tuple(k for k in WEB_QUERY_KINDS if k != "coverage")
#: A device has no HTTP endpoint inventory, principal graph or web coverage ledger: only the kinds
#: ``query_knowledge_page`` answers for a device (``knowledge_scope.DEVICE_KINDS`` and the
#: asset-scoped reports) are listed, so no advertised kind answers ``supported: false``.
DEVICE_QUERY_KINDS: tuple[str, ...] = (
    "summary", "attempts", "services", "findings", "candidates", "hypotheses", "interpretations",
    "negative_results", "changes", "continue", "traffic", "traffic_body", "scans", "collections",
    "service_intelligence", "activity",
)

# A Hunt that re-derives a surface the deployment already inventoried spends its budget twice.
_GUIDANCE = (
    "Query responses are pages, not totals: follow next_cursor with unchanged kind/filter while "
    "has_more is true; use row IDs for exact follow-up. "
    "Prior scans already populated this target's knowledge base. Query it with "
    "POST /hunts/{hunt_id}/query before spending crawl or discovery budget. "
    "For an opt-in grouped overview use kind='endpoint_groups'. Equal status codes never merge "
    "literal routes; grouping_inferred means identifier-shaped grouping, not a proven handler. "
    "Method, auth_state, param_shape, param_location and content_type remain distinct. "
    "sample_count counts distinct sampled paths per variant; member_count and sample_ids retain all input rows "
    "and prior_results retain duplicate evidence. Representative IDs drill into kind='endpoints' "
    "with filter.id. Active leads and unexplored groups alternate ahead of settled work. "
    "Filters apply before grouping. inventory_truncated means the overview is incomplete: narrow "
    "filters or page the raw endpoints. If a grouped cursor reports changed inventory, restart "
    "without the cursor; do not treat the error as an empty page. "
    "kind='endpoints' still returns the individual samples ranked by priority_score with "
    "param_shape, auth_state and "
    "test_status; kind='findings' returns what earlier runs already reported, including which "
    "are deterministically verified. Endpoints marked untested are the unexplored frontier; "
    "findings whose last_verification_verdict is 'exploited' have prior proof. Avoid redundant "
    "reproduction unless the operator requests a retest, the target changed, a different principal "
    "matters, or an attack-chain hypothesis needs it. Query kind='service_intelligence' before "
    "repeating port/service discovery; "
    "it exposes retained service evidence for the same target and may reveal protocol-specific "
    "methodology signals; filter view='candidates' lists one row per listener and CVE candidate, known "
    "exploited first, with the check that exists and its verify state. Narrow with the filter object: "
    "endpoints and endpoint_groups accept id, test_status, "
    "auth_state, method and path_contains; findings accept status, severity and verified_only."
)


def _counts(rows: Any, key: str) -> dict[str, int]:
    """Fold asyncpg count-by rows into a plain label -> count mapping."""
    out: dict[str, int] = {}
    for row in rows or []:
        label = str(dict(row).get(key) or "unknown")
        out[label] = int(dict(row).get("count") or 0)
    return out


def unavailable(reason: str) -> dict[str, Any]:
    """Return a census that states it could not be built.

    The census is advisory: a Hunt must still launch when the knowledge base cannot be read. It
    must not, however, silently look like an empty one -- an agent told there are zero endpoints
    would skip the query entirely and crawl from scratch, which is the exact waste this block
    exists to prevent. ``available`` separates "nothing known yet" from "could not ask".
    """
    return {
        "schema_version": SCHEMA_VERSION,
        "available": False,
        "reason": reason,
        "guidance": (
            "This census could not be built, which does not mean the knowledge base is empty. "
            "Query it directly with POST /hunts/{hunt_id}/query before assuming the target is "
            "unexplored."
        ),
    }


async def web_prior_knowledge(conn: Any, target_id: Any, *, target_kind: str = "web") -> dict[str, Any]:
    """Census the durable knowledge held for one web/API/network target."""
    endpoints_by_state = await conn.fetch(
        "SELECT auth_state, count(*) AS count FROM target_endpoints "
        "WHERE target_id=$1 AND COALESCE(test_status, '') <> 'gone' GROUP BY auth_state",
        target_id,
    )
    endpoints_by_status = await conn.fetch(
        "SELECT test_status, count(*) AS count FROM target_endpoints "
        "WHERE target_id=$1 AND COALESCE(test_status, '') <> 'gone' GROUP BY test_status",
        target_id,
    )
    findings_by_severity = await conn.fetch(
        "SELECT severity, count(*) AS count FROM findings "
        "WHERE target_id=$1 AND status='active' GROUP BY severity",
        target_id,
    )
    verified = await conn.fetchval(
        "SELECT count(*) FROM findings WHERE target_id=$1 AND status='active' "
        "AND last_verification_verdict='exploited'",
        target_id,
    )
    last_scan = await conn.fetchrow(
        "SELECT id, completed_at FROM scans WHERE target_id=$1 AND status='completed' "
        "ORDER BY completed_at DESC NULLS LAST LIMIT 1",
        target_id,
    )
    candidates_open = await conn.fetchval(
        "SELECT count(*) FROM investigation_candidates WHERE target_id=$1 "
        "AND COALESCE(status,'') NOT IN ('verified', 'refuted', 'expired')",
        target_id,
    )
    by_status = _counts(endpoints_by_status, "test_status")
    by_severity = _counts(findings_by_severity, "severity")
    return _pack(
        endpoint_total=sum(_counts(endpoints_by_state, "auth_state").values()),
        endpoints_by_auth_state=_counts(endpoints_by_state, "auth_state"),
        endpoints_by_test_status=by_status,
        untested=by_status.get("untested", 0) + by_status.get("stale", 0),
        findings_by_severity=by_severity,
        findings_active=sum(by_severity.values()),
        already_verified=int(verified or 0),
        open_candidates=int(candidates_open or 0),
        last_scan=last_scan,
        target_kind=target_kind,
    )


async def device_prior_knowledge(conn: Any, device_target_id: Any) -> dict[str, Any]:
    """Census the durable knowledge held for one connected-device target."""
    services = await conn.fetchval(
        "SELECT count(*) FROM device_services WHERE device_target_id=$1 AND state='open'",
        device_target_id,
    )
    findings_by_severity = await conn.fetch(
        "SELECT severity, count(*) AS count FROM findings "
        "WHERE target_id IN (SELECT id FROM targets WHERE id=$1 OR asset_owner_id=$1) AND status='active' GROUP BY severity",
        device_target_id,
    )
    verified = await conn.fetchval(
        "SELECT count(*) FROM findings WHERE target_id IN (SELECT id FROM targets WHERE id=$1 OR asset_owner_id=$1) AND status='active' "
        "AND last_verification_verdict='exploited'",
        device_target_id,
    )
    last_scan = await conn.fetchrow(
        "SELECT id, completed_at FROM scans WHERE target_id IN (SELECT id FROM targets WHERE id=$1 OR asset_owner_id=$1) AND status='completed' "
        "ORDER BY completed_at DESC NULLS LAST LIMIT 1",
        device_target_id,
    )
    candidates_open = await conn.fetchval(
        "SELECT count(*) FROM investigation_candidates "
        "WHERE target_id IN (SELECT id FROM targets WHERE id=$1 OR asset_owner_id=$1) "
        "AND COALESCE(status,'') NOT IN ('verified', 'refuted', 'expired')",
        device_target_id,
    )
    by_severity = _counts(findings_by_severity, "severity")
    pack = _pack(
        endpoint_total=0,
        endpoints_by_auth_state={},
        endpoints_by_test_status={},
        untested=0,
        findings_by_severity=by_severity,
        findings_active=sum(by_severity.values()),
        already_verified=int(verified or 0),
        open_candidates=int(candidates_open or 0),
        last_scan=last_scan,
    )
    pack.pop("endpoints", None)
    pack["open_services"] = int(services or 0)
    pack["query_kinds"] = list(DEVICE_QUERY_KINDS)
    return pack


def _pack(
    *,
    endpoint_total: int,
    endpoints_by_auth_state: Mapping[str, int],
    endpoints_by_test_status: Mapping[str, int],
    untested: int,
    findings_by_severity: Mapping[str, int],
    findings_active: int,
    already_verified: int,
    open_candidates: int,
    last_scan: Any,
    target_kind: str = "web",
) -> dict[str, Any]:
    """Shape one census. Counts only -- never rows, URLs, payloads or secret material."""
    completed_at = None
    scan_id = None
    if last_scan is not None:
        row = dict(last_scan)
        scan_id = str(row.get("id")) if row.get("id") else None
        completed_at = row.get("completed_at")
        completed_at = completed_at.isoformat() if hasattr(completed_at, "isoformat") else None
    return {
        "schema_version": SCHEMA_VERSION,
        "available": True,
        "guidance": _GUIDANCE,
        "endpoints": {
            "total": endpoint_total,
            "untested": untested,
            "by_auth_state": dict(endpoints_by_auth_state),
            "by_test_status": dict(endpoints_by_test_status),
        },
        "findings": {
            "active": findings_active,
            "already_verified": already_verified,
            "by_severity": dict(findings_by_severity),
        },
        "open_candidates": open_candidates,
        "last_completed_scan": {"id": scan_id, "completed_at": completed_at},
        "query_kinds": list(NETWORK_QUERY_KINDS if target_kind == "network" else WEB_QUERY_KINDS),
    }


async def safe_prior_knowledge(
    conn: Any, target_id: Any, *, device: bool = False, target_kind: str = "web",
) -> dict[str, Any]:
    """Build a census, degrading to an explicit ``unavailable`` block rather than failing a Hunt."""
    try:
        if device:
            return await device_prior_knowledge(conn, target_id)
        return await web_prior_knowledge(conn, target_id, target_kind=target_kind)
    except Exception as exc:  # noqa: BLE001 - advisory context must never block a Hunt launch
        # The type, not the message: this lands in a planner-visible context pack.
        return unavailable(type(exc).__name__)


__all__ = [
    "DEVICE_QUERY_KINDS",
    "SCHEMA_VERSION",
    "WEB_QUERY_KINDS",
    "device_prior_knowledge",
    "safe_prior_knowledge",
    "unavailable",
    "web_prior_knowledge",
]
