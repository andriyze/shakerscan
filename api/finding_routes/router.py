"""Finding list, detail, triage, retest, and cleanup routes.

Extracted verbatim from the api.py monolith. Owns the finding surface: the
filtered list (including agent candidates merged in as pseudo-findings), the
detail and evidence views, status triage, deletion, bulk update, bulk cleanup,
manual creation, and the deterministic/AI retest queue.

Collaborators that are still hubs inside api.py — the approval gate and policy
check, the command-result ledger, effective AI settings, the Redis client, and
the Continuous-ASM defaults for a newly registered target — are injected by the
composition root and resolved lazily, so the dependency direction stays
app -> router and existing test patches of those names keep working.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import re
from typing import Any, Callable, Literal, Mapping, Optional
import uuid

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field, model_validator

try:
    from api_utils import (
        SEVERITY_ORDER, _clean_string_list, _direct_query_value, _int_or_none, _iso_or_none,
        _optional_uuid, _row_value, _uuid_or_400, utc_now, utc_now_iso,
    )
    import asm_inventory
    import family_proof
    from targets.insert_race import fetch_target_upsert
    from scan_verification_state import scan_time_verification_fields as _scan_time_verification_fields
    from evidence_storage import hydrate_evidence_content, public_evidence_object
    from evidence_triage import redact_finding_evidence as _redact_finding_evidence
    from retest_contract import (
        RETEST_IDENTITY_MESSAGE, RETEST_REASON_IDENTITY, SUPPORTED_RETEST_TYPES, auth_context_to_headers,
        build_replay_commands, candidate_evidence_principals,
        build_retest_job_payload, extract_auth_context, infer_type_from_title_tool,
        normalize_retest_type, parse_json_field, retest_sends_active_requests,
        retest_identity_message, retest_identity_refusal, retest_refusal_message, retest_refusal_reason,
        validate_retest_job_payload,
    )
    from serialization import _decode_json_value, _json_object, _str_list, row_to_dict
    from scan.retest_authority import (
        REPLAY_OUT_OF_SCOPE, REPLAY_URL_UNRESOLVED, REPLAY_URL_UNRESOLVED_MESSAGE, admit_retest,
        admitted_authority_json,
    )
    from finding_detail import RELATED_SQL, build_finding_detail, related_findings, related_sql_args
    from finding_detail.evidence_commands import current_evidence_commands
    from proof_retest import PASSIVE_RETEST_CHECK_TYPES, passive_retest_type, proof_retest_request
    from exposure.finding_link import related_exposures
    from list_contract import DEFAULT_LIMIT, MAX_LIMIT, SqlParams, page_params
    from target_filter import parse_target_ids
    from target_cohort_sql import COHORT_VIEW_PATTERN, cohort_filter_sql, fill_url_classes, view_cohorts
    from targets.archive import assert_target_not_archived
except ModuleNotFoundError:  # package import in host-side tests
    from ..api_utils import (
        SEVERITY_ORDER, _clean_string_list, _direct_query_value, _int_or_none, _iso_or_none,
        _optional_uuid, _row_value, _uuid_or_400, utc_now, utc_now_iso,
    )
    from .. import asm_inventory, family_proof
    from ..targets.insert_race import fetch_target_upsert
    from ..scan_verification_state import scan_time_verification_fields as _scan_time_verification_fields
    from ..evidence_storage import hydrate_evidence_content, public_evidence_object
    from ..evidence_triage import redact_finding_evidence as _redact_finding_evidence
    from ..retest_contract import (
        RETEST_IDENTITY_MESSAGE, RETEST_REASON_IDENTITY, SUPPORTED_RETEST_TYPES, auth_context_to_headers,
        build_replay_commands, candidate_evidence_principals,
        build_retest_job_payload, extract_auth_context, infer_type_from_title_tool,
        normalize_retest_type, parse_json_field, retest_sends_active_requests,
        retest_identity_message, retest_identity_refusal, retest_refusal_message, retest_refusal_reason,
        validate_retest_job_payload,
    )
    from ..serialization import _decode_json_value, _json_object, _str_list, row_to_dict
    from ..scan.retest_authority import (
        REPLAY_OUT_OF_SCOPE, REPLAY_URL_UNRESOLVED, REPLAY_URL_UNRESOLVED_MESSAGE, admit_retest,
        admitted_authority_json,
    )
    from ..finding_detail import RELATED_SQL, build_finding_detail, related_findings, related_sql_args
    from ..finding_detail.evidence_commands import current_evidence_commands
    from ..proof_retest import PASSIVE_RETEST_CHECK_TYPES, passive_retest_type, proof_retest_request
    from ..exposure.finding_link import related_exposures
    from ..list_contract import DEFAULT_LIMIT, MAX_LIMIT, SqlParams, page_params
    from ..target_filter import parse_target_ids
    from ..target_cohort_sql import COHORT_VIEW_PATTERN, cohort_filter_sql, fill_url_classes, view_cohorts
    from ..targets.archive import assert_target_not_archived


from .hunt_scope import candidate_hunt_predicate
from .intel import annotate_finding_rows_async, read_intel_sources_safe
from .list_filters import (
    PROOF_STATES, SEVERITIES, FindingSourceType, FindingStatus, VerificationVerdict,
    host_in_domain_sql, parse_choice_list,
)
from .list_query import (
    LEGACY_ONLY_PARAMETERS, LIST_V1_PARAMETERS, PROOF_STATE_FILTER_SQL, PROOF_STATE_ROW_SQL,
    ROW_JOINS_SQL, UNDETERMINED_SQL, FindingFilters, _source_type_clause,
    legacy_order, legacy_page, resolved_proof_filter, row_select_sql, v1_page,
    without_jit,
)
from .list_groups import groups_page, parse_group_by
from .list_schema import severity_rank_ready
from .remediation import finding_remediation
from .retirement import retirement_fields
from .triage_sql import FINDING_UPDATE_SQL
from .owner_counts import (
    _refresh_web_active_finding_counts, _refresh_finding_owner_counts,
    _refresh_device_active_finding_counts,
)


router = APIRouter()

# GET /findings proof SQL (list_query.py): over a fetched row (latest retest from its LATERAL) and
# as a WHERE clause over findings alone. Both answer exactly what finding_proof_fields answers;
# tests/test_findings_proof_sql_postgres.py holds them together on real PostgreSQL.
FINDING_PROOF_STATE_SQL = PROOF_STATE_FILTER_SQL
FINDING_PROOF_ROW_STATE_SQL = PROOF_STATE_ROW_SQL
FINDING_PROOF_UNDETERMINED_SQL = UNDETERMINED_SQL
# One row per finding with its target and latest retest (every column, no filter): the row shape
# the proof projection reads.
FINDINGS_LIST_SELECT_SQL = f"SELECT {row_select_sql(details=True)}"
FINDINGS_LIST_FROM_SQL = f" FROM findings f {ROW_JOINS_SQL} WHERE 1=1 "

_pool_provider: Callable[[], Any] | None = None
_deps: dict[str, Callable[..., Any]] = {}


def configure_findings_router(
    pool_provider: Callable[[], Any], **collaborators: Callable[..., Any]
) -> None:
    """Bind the pool and the collaborators this domain needs.

    Collaborators are supplied as lazily-resolved callables rather than imported:
    several are hubs that still live in api.py, and late resolution also keeps
    existing test monkeypatches of those names effective.
    """
    global _pool_provider
    _pool_provider = pool_provider
    _deps.update(collaborators)


def _pool():
    pool = _pool_provider() if _pool_provider is not None else None
    if pool is None:
        raise HTTPException(status_code=503, detail="database pool is not ready")
    return pool


def _dep(name: str) -> Callable[..., Any]:
    call = _deps.get(name)
    if call is None:
        raise HTTPException(status_code=503, detail=f"{name} is not ready")
    return call


def get_redis():
    return _dep("get_redis")()


def _load_effective_ai_settings(*a: Any, **k: Any) -> Any:
    return _dep("load_effective_ai_settings")(*a, **k)


def _default_asm_enabled_for_new_web_target(*a: Any, **k: Any) -> Any:
    return _dep("asm_enabled_default")(*a, **k)


def _default_asm_config_for_new_web_target(*a: Any, **k: Any) -> Any:
    return _dep("asm_config_default")(*a, **k)


async def _validate_approval_receipt_for_action(*a: Any, **k: Any) -> Any:
    return await _dep("validate_approval_receipt")(*a, **k)


async def _require_approval_receipt_if_policy_enabled(*a: Any, **k: Any) -> Any:
    return await _dep("require_approval_receipt")(*a, **k)


async def _record_command_result(*a: Any, **k: Any) -> Any:
    return await _dep("record_command_result")(*a, **k)


async def _record_blocked_command_result(*a: Any, **k: Any) -> Any:
    return await _dep("record_blocked_command_result")(*a, **k)


def enqueue_job(*a: Any, **k: Any) -> Any:
    return _dep("enqueue_job")(*a, **k)


def _results_dir() -> Any:
    return _dep("results_dir")()


def _public_evidence_object_row(row: Any) -> dict[str, Any]:
    return public_evidence_object(row_to_dict(row), results_dir=_results_dir())


RETEST_QUEUE_NAME = os.environ.get("RETEST_QUEUE_NAME", "retest_jobs")

_FINDING_DETAIL_ONLY_FIELDS = {
    "description", "evidence", "request", "response", "ai_rationale",
    "ai_recommendations", "notes", "analyst_verdict_notes",
}


def _source_type_filter_sql(source_type: Optional[str]) -> str:
    """SQL fragment (`` AND ...``) for the findings `source_type` filter (first-class taxonomy).

    Values: dast / device / ai / ai_gate / ai_session / deep_hunt / autonomous /
    model_intake / asm / manual.
    model_intake, ASM, manual, and the AI sources filter separately from DAST;
    the UI exposes this same product taxonomy.
    """
    clause = _source_type_clause(source_type)
    return f" AND {clause}" if clause else ""


def _strip_pagination_for_count(query: str, params: list) -> tuple[str, list]:
    """Convert a SELECT…ORDER BY…LIMIT $N OFFSET $N+1 into a COUNT(*) query.

    Used by list endpoints that optimize the common case with COUNT(*) OVER()
    but still need a fallback `COUNT(*)` when the page is past the end of the
    result set (the window function returns no rows in that case).
    """
    # Remove ORDER BY ... LIMIT ... OFFSET ... — everything from ORDER BY on.
    order_by_idx = query.rfind("ORDER BY")
    body = query[:order_by_idx] if order_by_idx != -1 else query
    # Replace the SELECT … FROM with SELECT COUNT(*) FROM.
    from_idx = body.find("FROM")
    count_sql = "SELECT COUNT(*) " + body[from_idx:]
    # Drop the trailing LIMIT and OFFSET placeholders (always the last two args).
    return count_sql, params[:-2]


class FindingUpdate(BaseModel):
    # active, resolved, false_positive, accepted_risk. Omitted (or null) keeps the stored status:
    # a verdict-only edit must not write back a status the client saw before a retest or another
    # session changed it. Any other value is refused (422): it was stored as sent, and a finding
    # with an unknown status matched no status filter.
    status: Optional[FindingStatus] = None
    notes: Optional[str] = None
    # Omitted keeps the recorded verdict, a value records it, and an explicit null clears it
    # (the verdict and its time; its notes stay unless `notes` is sent). The status is always
    # the caller's: the server never derives one from the verdict.
    analyst_verdict: Optional[str] = Field(
        default=None,
        pattern="^(needs_review|true_positive|false_positive|duplicate|accepted_risk|retest_needed)$",
    )

    def verdict_change(self) -> str:
        """'set', 'clear' or 'keep' -- an explicit null is a request, an absent field is not."""
        if "analyst_verdict" not in self.model_fields_set:
            return "keep"
        return "clear" if self.analyst_verdict is None else "set"

    @model_validator(mode="after")
    def _changes_something(self) -> "FindingUpdate":
        if self.status is None and self.notes is None and self.verdict_change() == "keep":
            raise ValueError("send a status, notes or analyst_verdict")
        return self


class FindingRetestRequest(BaseModel):
    finding_type: Optional[str] = None  # xss, sqli, ssrf, path_traversal, open_redirect, cors
    target: Optional[str] = None
    original_url: Optional[str] = None
    param: Optional[str] = None
    payload: Optional[str] = None
    method: Optional[str] = None
    request_body: Optional[str] = None
    requested_by: Optional[str] = "api"
    approval_receipt_id: Optional[str] = Field(
        default=None,
        description="Optional durable approval receipt to validate and stamp on the queued retest job.",
    )


class FindingsBulkRetestRequest(BaseModel):
    finding_ids: Optional[list[str]] = None
    severity: Optional[str] = None
    status: Optional[FindingStatus] = None
    target_id: Optional[str] = None
    scan_id: Optional[str] = None
    root_domain: Optional[str] = None
    search: Optional[str] = None
    limit: int = Field(default=50, ge=1, le=200)
    finding_type: Optional[str] = None
    requested_by: Optional[str] = "api"
    mode: Optional[str] = None  # "ai" or "deterministic"; None = tiered
    approval_receipt_id: Optional[str] = Field(
        default=None,
        description="Optional durable approval receipt to validate and stamp on each queued retest job.",
    )


class ManualFindingCreate(BaseModel):
    """Create a finding from manual testing or AI session."""
    target: str  # Target URL (required for manual, optional for session)
    title: str
    severity: str  # critical, high, medium, low, info
    description: Optional[str] = None
    category: Optional[str] = None  # BOLA, XSS, SQLi, etc.
    cwe: Optional[str] = None  # CWE ID (e.g., "CWE-639")
    cvss_score: Optional[float] = None
    url: Optional[str] = None  # Specific vulnerable URL/endpoint
    evidence: Optional[str] = None  # Proof of vulnerability
    request: Optional[str] = None  # HTTP request that triggered it
    response: Optional[str] = None  # HTTP response showing vuln
    remediation: Optional[str] = None  # How to fix
    notes: Optional[str] = None


_CANDIDATE_OPEN_STATUSES = ("new", "verification_queued", "verifying")


def _candidate_to_pseudo_finding(row: dict[str, Any]) -> dict[str, Any]:
    """Finding-shaped view of an open web-plane investigation candidate.

    Candidates are non-authoritative hunt claims (SUSPECTED tier). Verified
    candidates never reach this path: promotion materializes a real findings row,
    so including them here would double-count.
    """
    locus = row.get("canonical_locus") or {}
    if isinstance(locus, str):
        locus = _decode_json_value(locus) or {}
    severity = str(row.get("claimed_severity") or "info")
    return {
        "id": str(row["id"]),
        "is_candidate": True,
        "source": "deep_hunt",
        "tool": "investigation_candidate",
        "status": "active",
        "severity": severity,
        "title": row.get("title"),
        "family": row.get("family"),
        "url": locus.get("route") or locus.get("url"),
        "target_id": str(row["target_id"]) if row.get("target_id") else None,
        "target_url": row.get("target_url"),
        "target_name": row.get("target_name"),
        "root_domain": row.get("root_domain"),
        "evidence_refs": row.get("evidence_refs") or [],
        "cvss_score": None,
        "first_seen_at": row.get("first_seen_at"),
        "last_seen_at": row.get("last_seen_at"),
        "verification_status": row.get("status"),
        "is_verified": False,
        # Agrees with proof_state: every open candidate is a suspected, unproven lead.
        "is_suspected": True,
        "proof_state": "suspected",
        "trust_tier": "suspected",
    }


def _merge_findings_and_candidates(
    findings_out: list[dict[str, Any]],
    candidate_items: list[dict[str, Any]],
    *,
    sort_by: Optional[str],
    sort_order: str,
    limit: int,
    offset: int,
) -> list[dict[str, Any]]:
    """Interleave candidate pseudo-findings with DB findings under the list's sort contract.

    Both inputs are already bounded to the offset+limit prefix window, so the merge
    stays cheap and the returned page honors the same pagination semantics as the
    findings-only listing.
    """
    def _sort_value(item: dict[str, Any]) -> Any:
        if sort_by == "cvss":
            try:
                return None if item.get("cvss_score") is None else float(item["cvss_score"])
            except (TypeError, ValueError):
                return None
        field = "first_seen_at" if sort_by == "first_seen" else "last_seen_at"
        return item.get(field)

    merged = list(findings_out) + list(candidate_items)
    reverse = sort_order == "desc"
    if sort_by == "priority":
        # Mirror list_query.legacy_order for priority: verified first, then severity
        # (critical first), then resurfaced, then newest last_seen_at.
        merged.sort(key=lambda item: str(item.get("last_seen_at") or ""), reverse=True)
        merged.sort(key=lambda item: int(item.get("resurfaced_count") or 0) > 0, reverse=reverse)
        merged.sort(
            key=lambda item: _FINDING_SEVERITY_ORDER.get(str(item.get("severity") or "").lower(), 6),
            reverse=not reverse,
        )
        merged.sort(key=lambda item: bool(item.get("is_verified")), reverse=reverse)
    elif sort_by in ("first_seen", "last_seen", "cvss"):
        # NULLS LAST in both directions: partition first, then order the valued rows.
        valued = [item for item in merged if _sort_value(item) is not None]
        nulls = [item for item in merged if _sort_value(item) is None]
        valued.sort(key=_sort_value, reverse=reverse)
        merged = valued + nulls
    else:
        # Default severity ordering mirrors the SQL clause: sort_order desc puts
        # critical first; the secondary last_seen tiebreak always runs newest-first.
        merged.sort(key=lambda item: str(item.get("last_seen_at") or ""), reverse=True)
        merged.sort(
            key=lambda item: _FINDING_SEVERITY_ORDER.get(str(item.get("severity") or "").lower(), 6),
            reverse=not reverse,
        )
    return merged[offset:offset + limit]


@router.get("/findings")
async def list_findings(
    request: Request,
    severity: Optional[str] = None,
    status: Optional[FindingStatus] = None,
    source_type: Optional[FindingSourceType] = None,
    target_id: Optional[list[str]] = Query(
        None, description=("A target id. Repeat the parameter (or separate ids with commas) for "
                           "the findings of several targets, at most 500."),
    ),
    ai_target_id: Optional[str] = None,
    device_target_id: Optional[str] = None,
    scan_id: Optional[str] = None,
    hunt_id: Optional[str] = None,
    root_domain: Optional[str] = None,
    verification_verdict: Optional[VerificationVerdict] = None,
    verification_mode: Optional[str] = Query(None, pattern="^(deterministic|ai_driven)$"),
    verified_only: bool = False,
    proof_state: Optional[str] = None,
    driven_by: Optional[str] = Query(None, pattern="^(autonomous_research)$"),
    research_campaign_id: Optional[str] = None,
    search: Optional[str] = None,
    seen_within_days: Optional[int] = Query(None, ge=1),
    # The complement of seen_within_days. A finding's status answers whether
    # someone triaged it, not whether it is still there, so a list needs to be
    # able to ask for the ones no recent scan observed.
    not_seen_within_days: Optional[int] = Query(None, ge=1),
    first_seen_within_days: Optional[int] = Query(None, ge=1),
    resolved_within_days: Optional[int] = Query(None, ge=1),
    updated_after: Optional[datetime] = Query(
        None, description="Findings created or updated at or after this ISO-8601 timestamp.",
    ),
    sort_by: Optional[str] = Query(None, pattern="^(severity|first_seen|last_seen|cvss|priority)$"),
    sort_order: Optional[str] = Query("desc", pattern="^(asc|desc)$"),
    include_candidates: bool = False,
    include_archived_targets: bool = False,
    cohort: Optional[str] = Query(None, pattern=COHORT_VIEW_PATTERN),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0, le=100_000),
    include_details: bool = False,
    include_retest: bool = False,
    # list/v1 (api/list_contract.py). Plain defaults: in-process callers pass only the legacy set.
    cursor: Optional[str] = None,
    sort: Optional[str] = None,
    fields: Optional[str] = None,
    count: Optional[Literal["none", "estimate", "exact"]] = None,
    since: Optional[datetime] = None,
    group_by: Optional[str] = None,
):
    """List findings with filtering and sorting.

    Two response shapes. Sending any list-contract parameter (``cursor``, ``sort``, ``fields``,
    ``count`` or ``since``) selects ``list/v1``: limit 1..200 (default 50), an opaque keyset
    cursor, ``{items, next_cursor, has_more, total?, total_kind, generated_at}`` and summary rows
    only. Without one the deprecated limit/offset shape answers as before (``{findings, total,
    limit, offset, ...}``, limit up to 500), for this minor line.

    Either way the page is chosen over ``findings`` alone (index order, LIMIT) and only that page's
    rows read their target, latest retest and proof projection.

    ``group_by=issue`` (list/v1 only) answers groups of repeats instead of rows, grouped in SQL over
    every match (``list_groups.py``).
    """
    # Reject unknown query parameters instead of silently ignoring them. A typo'd
    # filter (e.g. ?domain= instead of ?root_domain=) would otherwise return the
    # full, unfiltered result set with no indication the filter did nothing.
    allowed_params = {
        "severity", "status", "source_type", "target_id", "ai_target_id", "device_target_id",
        "scan_id", "hunt_id", "root_domain", "verification_verdict", "verification_mode",
        "verified_only", "proof_state", "driven_by", "research_campaign_id", "search",
        "seen_within_days", "not_seen_within_days", "first_seen_within_days",
        "resolved_within_days", "updated_after", "sort_by", "sort_order",
        "include_candidates", "include_archived_targets", "cohort", "include_details", "include_retest",
        "limit", "offset", "group_by",
        *LIST_V1_PARAMETERS,
    }
    unknown_params = sorted({k for k in request.query_params if k not in allowed_params})
    if unknown_params:
        hint = ""
        if any(p in ("domain", "last_seen") for p in unknown_params):
            hint = " (did you mean 'root_domain' / 'seen_within_days'?)"
        raise HTTPException(
            status_code=400,
            detail=(
                f"Unknown query parameter(s): {', '.join(unknown_params)}{hint}. "
                f"Allowed: {', '.join(sorted(allowed_params))}"
            ),
        )

    # Both take several comma-separated values: severity=critical,high, proof_state=verified.
    try:
        severities = parse_choice_list(severity, SEVERITIES, "severity")
        proof_states = parse_choice_list(proof_state, PROOF_STATES, "proof_state")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    # Apply the legacy switch to the same proof projection as the row badges,
    # including scan-time proof and the latest retest's verification mode.
    if verified_only:
        proof_states = ["verified"] if proof_states is None or "verified" in proof_states else []

    target_ids = parse_target_ids(target_id)
    filters = FindingFilters(
        severities=severities, status=status, source_type=source_type, target_id=target_ids,
        ai_target_id=ai_target_id, device_target_id=device_target_id, scan_id=scan_id,
        hunt_id=hunt_id, root_domain=root_domain, verification_verdict=verification_verdict,
        verification_mode=verification_mode, empty_proof_intersection=proof_states == [], driven_by=driven_by,
        research_campaign_id=research_campaign_id, search=search,
        seen_within_days=seen_within_days, not_seen_within_days=not_seen_within_days,
        first_seen_within_days=first_seen_within_days, resolved_within_days=resolved_within_days,
        updated_after=_direct_query_value(updated_after),
        include_archived_targets=bool(_direct_query_value(include_archived_targets)),
        cohort=_direct_query_value(cohort),
    )

    grouping = parse_group_by(group_by)
    if grouping or LIST_V1_PARAMETERS.intersection(request.query_params):
        legacy = sorted(LEGACY_ONLY_PARAMETERS.intersection(request.query_params))
        if legacy:
            raise HTTPException(status_code=400, detail=(
                f"{', '.join(legacy)} belong to the limit/offset list; with cursor/sort/fields/count/since/group_by "
                "use sort=-severity|severity|-last_seen|last_seen|-first_seen|first_seen|-cvss|cvss and "
                "next_cursor (candidates: GET /investigation/candidates; bodies: GET /findings/{id})"
            ))
        page_size = limit if "limit" in request.query_params else DEFAULT_LIMIT
        if page_size > MAX_LIMIT:
            raise HTTPException(status_code=422, detail=f"limit must be at most {MAX_LIMIT} with the list contract")
        page = page_params(limit=page_size, cursor=cursor, sort=sort, fields=fields,
                           count=count or "none", since=since)
        async with _pool().acquire() as conn, without_jit(conn):
            if filters.cohort and filters.cohort != "all":
                await fill_url_classes(conn)
            if grouping:
                return await groups_page(conn, page, filters=filters, proof_states=proof_states,
                                         project=finding_proof_fields, group_by=grouping,
                                         ranked=await severity_rank_ready(conn))
            return await v1_page(conn, page, filters=filters, proof_states=proof_states,
                                 project=finding_proof_fields, ranked=await severity_rank_ready(conn))

    sort_order = sort_order or "desc"
    # Open web-plane hunt candidates are an explicit compatibility opt-in. The default
    # findings contract remains authoritative findings only; candidates have their own
    # endpoint and UI. When requested, ordinary filters can still exclude them.
    candidates_included = (
        include_candidates
        and source_type in (None, "deep_hunt")
        and status in (None, "active")
        and not (
            scan_id or ai_target_id or device_target_id or verification_verdict
            or verification_mode or verified_only or driven_by
            or research_campaign_id or resolved_within_days
            # A candidate is an unproven Hunt lead and is always labelled `suspected`, so
            # it belongs exactly to the proof filters that include `suspected`.
            or (proof_states and "suspected" not in proof_states)
        )
    )

    async with _pool().acquire() as conn, without_jit(conn):
        if filters.cohort and filters.cohort != "all":
            await fill_url_classes(conn)
        ranked = await severity_rank_ready(conn)
        order = legacy_order(sort_by, sort_order, ranked=ranked)
        params = SqlParams()
        where = filters.clauses(params, ranked=ranked)
        # Proof is the canonical projection stated in SQL (proof_sql.py), so a proof filter is one
        # more WHERE clause the database pages and counts; the rare row SQL cannot decide is
        # projected in Python first and enters that clause by id.
        if proof_states:
            where.append(await resolved_proof_filter(conn, where, params, proof_states, finding_proof_fields))
        # With candidates the merge below cuts the page, so the findings side takes the same
        # offset+limit prefix window instead of its own OFFSET.
        if candidates_included and limit + offset > 10_000:
            raise HTTPException(
                status_code=422,
                detail="limit + offset must be at most 10000 when include_candidates=true",
            )
        page_rows, total = await legacy_page(
            conn, where=where, values=params.values, order=order,
            limit=limit + offset if candidates_included else limit,
            offset=0 if candidates_included else offset,
            details=include_details, project=finding_proof_fields,
        )

        candidates_total = 0
        candidate_items: list[dict[str, Any]] = []
        if candidates_included:
            candidate_items, candidates_total = await _open_candidates(
                conn, hunt_id=hunt_id, severities=severities, target_id=target_ids,
                root_domain=root_domain, search=search, seen_within_days=seen_within_days,
                not_seen_within_days=not_seen_within_days,
                first_seen_within_days=first_seen_within_days,
                updated_after=filters.updated_after,
                include_archived_targets=filters.include_archived_targets,
                cohort=filters.cohort,
                sort_by=sort_by, sort_order=sort_order, window=limit + offset,
            )

        # Each row says whether it can be retested, as its detail does (one read for the page).
        retest = await _page_retest_capability(conn, [row["id"] for row in page_rows]) if include_retest else {}

    findings_out = []
    for row in page_rows:
        row_dict = dict(row)
        if not include_details:
            for key in _FINDING_DETAIL_ONLY_FIELDS:
                row_dict.pop(key, None)
        if include_retest:
            row_dict.update(retest.get(str(row_dict["id"]), {"retest_supported": False, "retest_type": None,
                                                             "retest_modes": [], "retest_active": False}))
        findings_out.append(row_dict)

    included_candidates = 0
    if candidates_included:
        page_items = _merge_findings_and_candidates(
            findings_out, candidate_items,
            sort_by=sort_by, sort_order=sort_order,
            limit=limit, offset=offset,
        )
        included_candidates = sum(1 for item in page_items if item.get("is_candidate"))
        total = total + candidates_total
    else:
        page_items = findings_out

    return {
        'findings': page_items,
        'total': total,
        'limit': limit,
        'offset': offset,
        'details_included': include_details,
        'omitted_detail_fields': (
            [] if include_details else sorted(_FINDING_DETAIL_ONLY_FIELDS)
        ),
        'candidates_total': candidates_total,
        'included_candidates': included_candidates,
    }


async def _open_candidates(
    conn: Any, *, hunt_id: Optional[str], severities: Optional[list[str]], target_id: Optional[list[uuid.UUID]],
    root_domain: Optional[str], search: Optional[str], seen_within_days: Optional[int],
    not_seen_within_days: Optional[int] = None, first_seen_within_days: Optional[int] = None,
    updated_after: Optional[datetime] = None, include_archived_targets: bool = False,
    cohort: Optional[str] = None, sort_by: Optional[str] = None,
    sort_order: str = "desc", window: int = 100,
) -> tuple[list[dict[str, Any]], int]:
    """The opt-in candidate side of the legacy list: its first ``window`` rows and its total."""
    order_dir = "DESC" if sort_order == "desc" else "ASC"
    cparams = SqlParams()
    cparams.add(list(_CANDIDATE_OPEN_STATUSES))
    candidate_query = """
        SELECT c.id, c.target_id, c.family, c.canonical_locus, c.title,
               c.claimed_severity, c.evidence_refs, c.status,
               c.first_seen_at, c.last_seen_at,
               t.url AS target_url, t.name AS target_name, t.root_domain,
               COUNT(*) OVER() AS total_count
        FROM investigation_candidates c
        LEFT JOIN targets t ON c.target_id = t.id
        WHERE c.plane = 'web'
          AND c.status = ANY($1::text[])
          AND (c.verification_context->>'finding_id') IS NULL
    """
    # Mirror the findings filters that candidates can satisfy.
    if not include_archived_targets and not target_id and not hunt_id:
        candidate_query += " AND (c.target_id IS NULL OR t.is_active IS DISTINCT FROM false)"
    if cohort and cohort != "all":
        cohorts = view_cohorts(cohort)
        if cohorts:
            candidate_query += f" AND c.target_id IS NOT NULL AND ({cohort_filter_sql('t', cohorts, cparams)})"
    if hunt_id:
        cand_idx = len(cparams.values) + 1
        cparams.add(uuid.UUID(str(hunt_id)))
        candidate_query += " AND " + candidate_hunt_predicate(cand_idx)
    if severities:
        candidate_query += f" AND c.claimed_severity = ANY({cparams.add(severities)}::text[])"
    if target_id:
        candidate_query += f" AND c.target_id = ANY({cparams.add(list(target_id))}::uuid[])"
    if root_domain:
        dom_ref = cparams.add(root_domain)
        candidate_query += f""" AND (
            t.root_domain = {dom_ref}
            OR {host_in_domain_sql("t.url", dom_ref)}
        )"""
    if search:
        escaped = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pat_ref = cparams.add(f"%{escaped}%")
        candidate_query += f""" AND (
            c.title ILIKE {pat_ref} ESCAPE '\\'
            OR c.claim ILIKE {pat_ref} ESCAPE '\\'
            OR t.url ILIKE {pat_ref} ESCAPE '\\'
        )"""
    if seen_within_days:
        candidate_query += f" AND c.last_seen_at >= NOW() - INTERVAL '1 day' * {cparams.add(seen_within_days)}"
    if not_seen_within_days:
        candidate_query += f" AND (c.last_seen_at IS NULL OR c.last_seen_at < NOW() - INTERVAL '1 day' * {cparams.add(not_seen_within_days)})"
    if first_seen_within_days:
        candidate_query += f" AND c.first_seen_at >= NOW() - INTERVAL '1 day' * {cparams.add(first_seen_within_days)}"
    if updated_after is not None:
        ts = updated_after.replace(tzinfo=timezone.utc) if updated_after.tzinfo is None else updated_after
        candidate_query += f" AND COALESCE(c.updated_at, c.last_seen_at, c.first_seen_at) >= {cparams.add(ts)}"
    if sort_by == "first_seen":
        cand_order = f"c.first_seen_at {order_dir} NULLS LAST"
    elif sort_by == "last_seen":
        cand_order = f"c.last_seen_at {order_dir} NULLS LAST"
    else:
        # Candidates carry no CVSS; the merge re-sorts anyway, so fall back
        # to the default severity ordering for a deterministic page fetch.
        cand_severity_dir = "ASC" if sort_order == "desc" else "DESC"
        cand_order = f"""
            CASE c.claimed_severity
                WHEN 'critical' THEN 1
                WHEN 'high' THEN 2
                WHEN 'medium' THEN 3
                WHEN 'low' THEN 4
                ELSE 5
            END {cand_severity_dir}, c.last_seen_at DESC NULLS LAST, c.id DESC"""
    candidate_query += f"""
        ORDER BY {cand_order}
        LIMIT {cparams.add(window)}
    """
    candidate_rows = await conn.fetch(candidate_query, *cparams.values)
    total = candidate_rows[0]["total_count"] if candidate_rows else 0
    items = []
    for cand_row in candidate_rows:
        cand_dict = dict(cand_row)
        cand_dict.pop("total_count", None)
        items.append(_candidate_to_pseudo_finding(cand_dict))
    return items, total


@router.get("/findings/{finding_id}/evidence")
async def list_finding_evidence(finding_id: str):
    """Durable evidence objects (hash, redaction profile, retention class, storage
    URI) for a finding. Accepts a UUID OR a fingerprint, like the finding detail
    route, and returns 404 for an unknown id rather than 500 on a non-UUID."""
    async with _pool().acquire() as conn:
        finding = await get_finding_record(conn, finding_id)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")
        rows = await conn.fetch(
            "SELECT * FROM evidence_objects WHERE finding_id = $1 ORDER BY created_at, object_type",
            finding["id"],
        )
    return {
        "finding_id": str(finding["id"]),
        "original_finding_scan_id": str(finding.get("first_seen_scan_id") or finding.get("scan_id") or "") or None,
        "latest_observation_scan_id": str(finding.get("last_seen_scan_id") or finding.get("scan_id") or "") or None,
        "evidence_objects": [_public_evidence_object_row(r) for r in rows],
    }


@router.get("/findings/{finding_id:path}")
async def get_finding(finding_id: str):
    """Get finding details by ID or fingerprint."""
    async with _pool().acquire() as conn:
        finding = await get_finding_record(conn, finding_id)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")
        related_rows = (
            await conn.fetch(RELATED_SQL, *related_sql_args(finding))
            if finding.get("target_id") else []
        )
        # Exposure candidates (Service Intelligence) for the same CVE or product on this origin.
        exposures = await related_exposures(conn, finding)
        # Whether a retest could run as the identity the source Scan was signed in with. The
        # options are read for that decision alone and never returned.
        identity_refusal = await _retest_identity_refusal(conn, finding)
        intel_sources = await read_intel_sources_safe(conn)

    result = dict(finding)
    # Stored copyable commands are rebuilt from their inputs or shown as recorded text only.
    current_evidence_commands(result)
    # Same single proof-state the list uses, so list and detail never disagree (§7).
    result.update(finding_proof_fields(result))
    # A release's retirement is labelled as such, never read as a fix.
    result.update(retirement_fields(result))
    await annotate_finding_rows_async([result], sources=intel_sources)
    result["remediation"] = finding_remediation(result)
    # The per-class brief (facts, proof, reproduce, fix, verify, severity reason), from stored data.
    # Off the event loop: a CVE brief reads (and on first use hashes) the offline advisory snapshot.
    result["detail"] = await asyncio.to_thread(build_finding_detail, result)
    if exposures:
        result["detail"]["related_exposures"] = exposures
    result["related_findings"] = related_findings(result, [dict(row) for row in related_rows])

    result.update(retest_capability(result, identity_refusal))

    return result


def retest_capability(finding: Mapping[str, Any], identity_refusal: str | None) -> dict[str, Any]:
    """Whether the finding can be retested here, as the detail and the list report it.

    Retest capability hints so a client can gate the retest control instead of surfacing a 400
    after the click. ``retest_active``: the retest may send active requests (a prover's payloads,
    an AI Gate probe, or the AI tier's own requests). ``identity_refusal`` is what
    ``_retest_identity_refusal`` decided from the source Scan's options.
    """
    caps: dict[str, Any] = {"retest_active": False}
    if finding.get("source") == "device" or finding.get("device_target_id"):
        caps["retest_supported"] = False
        caps["retest_type"] = None
        caps["retest_modes"] = []
        caps["retest_unsupported_reason"] = "device_findings_are_retested_by_a_bounded_device_scan"
    elif finding.get("source") == "ai_gate" or finding.get("ai_target_id"):
        caps["retest_supported"] = True
        caps["retest_type"] = None
        caps["retest_modes"] = ["same_probe", "same_family", "strict_replay"]
        caps["retest_active"] = True
    else:
        evidence = parse_json_field(finding.get("evidence"))
        retest_type = infer_retest_type(dict(finding), evidence)
        # A finding of a signed-in Scan whose identity a retest cannot apply is not offered one:
        # an anonymous retest of any type would only ever be inconclusive.
        refusal = retest_refusal_reason(finding, retest_type) or identity_refusal
        if refusal is None:
            caps["retest_supported"] = True
            caps["retest_type"] = retest_type
            # Not "ai": the AI tier alone is at most inconclusive, so it could never conclude.
            # Tiered runs it after the prover; the API still takes mode=ai.
            caps["retest_modes"] = ["tiered", "deterministic"]
            # A passive check repeated by its own check (``proof_retest``) never reaches the AI
            # tier: it sends one GET the Scan already sent.
            passive = proof_retest_request(finding)[0]
            caps["retest_active"] = (
                False if passive is not None and passive.capability in PASSIVE_RETEST_CHECK_TYPES
                else retest_sends_active_requests(retest_type, ai_tier_available=_ai_verifier_ready())
            )
        else:
            # No prover of this finding's kind of check, or only the AI tier (generic_http,
            # 2fa_bypass). The AI tier is not offered alone: it can never mark a finding fixed,
            # so an AI-only retest could not conclude.
            caps["retest_supported"] = False
            caps["retest_type"] = None
            caps["retest_modes"] = []
            caps["retest_unsupported_reason"] = refusal
            # A proven finding whose request cannot be sent again says what is missing, and a
            # signed-in Scan's finding says how to check it again.
            message = (
                retest_identity_message(finding) if refusal == RETEST_REASON_IDENTITY
                else retest_refusal_message(finding)
            )
            if message:
                caps["retest_unsupported_message"] = message
    return caps


async def _page_retest_capability(conn, finding_ids: list[Any]) -> dict[str, dict[str, Any]]:
    """``retest_capability`` for a list page: the finding rows and their source Scans' options
    in one read, keyed by finding id."""
    if not finding_ids:
        return {}
    rows = await conn.fetch(
        """SELECT f.*, s.options AS source_scan_options
           FROM findings f LEFT JOIN scans s ON s.id = f.scan_id
           WHERE f.id = ANY($1::uuid[])""",
        [uuid.UUID(str(value)) for value in finding_ids],
    )
    out: dict[str, dict[str, Any]] = {}
    for row in rows:
        finding = dict(row)
        options = finding.pop("source_scan_options", None)
        if candidate_evidence_principals(finding.get("evidence")):
            identity = RETEST_REASON_IDENTITY
        else:
            identity = retest_identity_refusal(options) if options is not None else None
        out[str(finding["id"])] = retest_capability(finding, identity)
    return out


async def _retest_identity_refusal(conn, finding: Mapping[str, Any]) -> str | None:
    """``RETEST_REASON_IDENTITY`` when the finding's source Scan was signed in and a retest
    would hold no identity to apply (``retest_identity_refusal``), or a signed-in Hunt verifier
    proved it (``evidence_principals``), else None."""
    if candidate_evidence_principals(finding.get("evidence")):
        return RETEST_REASON_IDENTITY
    if not finding.get("scan_id"):
        return None
    row = await conn.fetchrow("SELECT options FROM scans WHERE id = $1", finding["scan_id"])
    return retest_identity_refusal(row["options"]) if row else None


def _ai_verifier_ready() -> bool:
    ai_settings = _load_effective_ai_settings()
    return bool(
        ai_settings.get("ai_verify_enabled")
        and (ai_settings.get("ai_verify_url") or ai_settings.get("ai_url"))
        and (ai_settings.get("ai_verify_api_key") or ai_settings.get("ai_api_key"))
    )


_RETEST_UNSUPPORTED_MESSAGES = {
    "retest_needs_template_replay": (
        "This template finding has no single-request retest; run a new Scan to check it again."
    ),
    "retest_exposure_by_rescan": "Run a new Scan to check this exposure again.",
    "retest_by_rescan_only": "This finding has no single-request retest; run a new Scan to check it again.",
    "retest_by_hunt_rerun": "This Hunt finding has no single-request retest; run the Hunt again to check it.",
    "model_intake": (
        "Model Intake findings cannot be retested via HTTP replay; re-run the Model Intake scan "
        "for this artifact instead."
    ),
    RETEST_REASON_IDENTITY: RETEST_IDENTITY_MESSAGE,
}


@router.post("/findings/{finding_id:path}/retest")
async def retest_finding(
    finding_id: str,
    request: FindingRetestRequest | None = None,
    mode: Optional[str] = Query(None, pattern="^(ai|deterministic)$"),
):
    """Queue a retest for a finding and persist verification history.

    Pass mode=ai to skip deterministic provers and go straight to AI verification.
    """
    request = request or FindingRetestRequest()
    r = get_redis()
    try:
        r.ping()
    except Exception as e:
        raise HTTPException(status_code=503, detail=f"Retest queue unavailable: {e}")

    async with _pool().acquire() as conn:
        finding = await get_finding_record(conn, finding_id)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")

        finding_data = dict(finding)
        if finding_data.get("source") == "device" or finding_data.get("device_target_id"):
            raise HTTPException(
                status_code=400,
                detail="Connected-device findings must be retested by an authorized bounded device scan.",
            )
        if finding_data.get("source") == "ai_gate" or finding_data.get("ai_target_id"):
            raise HTTPException(
                status_code=400,
                detail="AI Gate findings are not supported by the web retest endpoint; re-run the AI Gate target instead.",
            )
        # Same refusal as a Scan, ASM or network scan of an archived target.
        await assert_target_not_archived(conn, finding_data.get("target_id"))
        retest_inputs = extract_retest_inputs(
            finding_data,
            override_type=request.finding_type,
            override_target=request.target,
            override_original_url=request.original_url,
            override_param=request.param,
            override_payload=request.payload,
            override_method=request.method,
            override_request_body=request.request_body,
        )

        refusal = retest_refusal_reason(finding_data, retest_inputs.get("finding_type"))
        if refusal is not None:
            # No prover of this finding's kind of check, or only the AI tier, which alone can
            # never conclude (it is at most inconclusive): nothing is queued.
            raise HTTPException(
                status_code=400,
                detail={
                    "error": "unsupported_finding_type",
                    "reason": refusal,
                    "message": retest_refusal_message(finding_data) or _RETEST_UNSUPPORTED_MESSAGES[refusal],
                    **({} if refusal == "model_intake" else {"supported_types": list(SUPPORTED_RETEST_TYPES)}),
                },
            )

        if not retest_inputs.get("target_url"):
            raise HTTPException(
                status_code=400,
                detail="Finding is missing target URL context required for retest"
            )

        approval_context = await _validate_approval_receipt_for_action(
            conn,
            request.approval_receipt_id,
            target_url=retest_inputs.get("target_url"),
            target_id=finding_data.get("target_id"),
            action_name="finding.retest",
        )

        retest_id, job_id = await enqueue_finding_retest(
            conn,
            finding_data,
            retest_inputs,
            requested_by=request.requested_by or "api",
            approval_receipt_id=approval_context.get("approval_receipt_id") if approval_context else None,
        )

    job_data = build_retest_job_payload(
        job_id=job_id,
        verification_id=str(retest_id),
        finding_id=str(finding_data["id"]),
        submitted_at=utc_now_iso(),
        trigger=request.requested_by or "api",
    )
    # Pass mode through to the worker
    if mode:
        job_data["mode"] = mode
    if approval_context:
        job_data.update(approval_context)
    valid, reason = validate_retest_job_payload(job_data)
    if not valid:
        async with _pool().acquire() as conn:
            await mark_retest_enqueue_failed(
                conn,
                verification_id=retest_id,
                finding_id=finding_data["id"],
                error_message=f"Retest job payload failed contract validation: {reason}",
        )
        raise HTTPException(
            status_code=500,
            detail={
                "error": "invalid_retest_job_payload",
                "message": "Retest job payload failed contract validation",
                "reason": reason,
            },
        )
    async with _pool().acquire() as conn:
        command_result = await _record_command_result(
            conn,
            command="finding.retest",
            status="retest_scheduled",
            risk_tier="active",
            finding_ids=[str(finding_data["id"])],
            scope_receipt_id=approval_context.get("scope_receipt_id") if approval_context else None,
            approval_receipt_id=approval_context.get("approval_receipt_id") if approval_context else None,
            operator_message=f"Queued retest for finding {finding_data.get('title') or finding_data['id']}",
            result_json={
                "finding_id": str(finding_data["id"]),
                "retest_id": str(retest_id),
                "job_id": job_id,
                "mode": mode or "tiered",
                "finding_type": retest_inputs.get("finding_type"),
                "target_url": retest_inputs.get("target_url"),
            },
            next_action=f"/findings/{finding_data['id']}",
            created_by=request.requested_by or "api",
        )
    try:
        enqueue_job(r, RETEST_QUEUE_NAME, job_data)
    except Exception as e:
        async with _pool().acquire() as conn:
            await mark_retest_enqueue_failed(
                conn,
                verification_id=retest_id,
                finding_id=finding_data["id"],
                error_message=f"Retest queue enqueue failed: {type(e).__name__}: {e}",
            )
        raise HTTPException(status_code=503, detail=f"Retest queue unavailable: {e}")
    try:
        r.hset(
            f"retest_job:{job_id}",
            mapping={
                "status": "queued",
                "verification_id": str(retest_id),
                "finding_id": str(finding_data["id"]),
                "queue_schema_version": str(job_data.get("queue_schema_version", "")),
            },
        )
        r.expire(f"retest_job:{job_id}", 86400)
    except Exception:
        # Non-critical metadata cache write; queue already has the job.
        pass

    return {
        "retest_id": str(retest_id),
        "job_id": job_id,
        "status": "queued",
        "mode": mode or "tiered",
        "finding_id": str(finding_data["id"]),
        "finding_type": retest_inputs["finding_type"],
        "target_url": retest_inputs["target_url"],
        "replay_commands": build_replay_commands(retest_inputs),
        "approval_receipt_id": approval_context.get("approval_receipt_id") if approval_context else None,
        "scope_receipt_id": approval_context.get("scope_receipt_id") if approval_context else None,
        "operation_id": command_result["id"],
    }


@router.post("/findings/retest")
async def bulk_retest_findings(request: FindingsBulkRetestRequest):
    """Queue retests for multiple findings by IDs or filters."""
    if request.mode and request.mode not in {"ai", "deterministic"}:
        raise HTTPException(status_code=400, detail="mode must be 'ai' or 'deterministic'")

    r = get_redis()
    try:
        r.ping()
    except Exception as e:
        raise HTTPException(status_code=503, detail=f"Retest queue unavailable: {e}")

    queued: list[dict[str, str]] = []
    skipped: list[dict[str, str]] = []

    async with _pool().acquire() as conn:
        # Early missing-receipt guard before any retest is queued.
        await _require_approval_receipt_if_policy_enabled(
            conn,
            request.approval_receipt_id,
            action_name="finding.bulk_retest",
        )
        findings: list[Any] = []

        if request.finding_ids:
            for fid in request.finding_ids:
                finding = await get_finding_record(conn, fid)
                if finding:
                    findings.append(finding)
                else:
                    skipped.append({"finding_id": fid, "reason": "not_found"})
        else:
            scoped = any([
                request.severity,
                request.status,
                request.target_id,
                request.scan_id,
                request.root_domain,
                request.search,
            ])
            if not scoped:
                raise HTTPException(
                    status_code=400,
                    detail="Provide finding_ids or at least one filter to scope bulk retest request"
                )

            query = """
                SELECT f.*,
                       COALESCE(t.url, ait.endpoint_url) as target_url,
                       COALESCE(t.name, ait.name) as target_name,
                       t.root_domain,
                       ait.endpoint_url as ai_target_url,
                       ait.name as ai_target_name
                FROM findings f
                LEFT JOIN targets t ON f.target_id = t.id
                LEFT JOIN ai_targets ait ON f.ai_target_id = ait.id
                WHERE 1=1
            """
            params: list[Any] = []
            idx = 1

            if request.severity:
                query += f" AND f.severity = ${idx}"
                params.append(request.severity)
                idx += 1
            if request.status:
                query += f" AND f.status = ${idx}"
                params.append(request.status)
                idx += 1
            else:
                query += " AND f.status = 'active'"
            if request.target_id:
                try:
                    target_uuid = uuid.UUID(request.target_id)
                except ValueError:
                    raise HTTPException(status_code=400, detail="Invalid target_id")
                query += f" AND f.target_id = ${idx}"
                params.append(target_uuid)
                idx += 1
            else:
                query += " AND (f.target_id IS NULL OR t.is_active = true)"
            if request.scan_id:
                try:
                    scan_uuid = uuid.UUID(request.scan_id)
                except ValueError:
                    raise HTTPException(status_code=400, detail="Invalid scan_id")
                query += f" AND f.scan_id = ${idx}"
                params.append(scan_uuid)
                idx += 1
            if request.root_domain:
                query += f" AND t.root_domain = ${idx}"
                params.append(request.root_domain)
                idx += 1
            if request.search:
                query += f""" AND (
                    f.title ILIKE ${idx}
                    OR f.url ILIKE ${idx}
                    OR t.url ILIKE ${idx}
                    OR ait.endpoint_url ILIKE ${idx}
                    OR ait.name ILIKE ${idx}
                )"""
                params.append(f"%{request.search}%")
                idx += 1

            query += f"""
                ORDER BY
                    CASE f.severity
                        WHEN 'critical' THEN 1
                        WHEN 'high' THEN 2
                        WHEN 'medium' THEN 3
                        WHEN 'low' THEN 4
                        ELSE 5
                    END,
                    f.last_seen_at DESC
                LIMIT ${idx}
            """
            params.append(request.limit)
            findings = await conn.fetch(query, *params)

        queue_failed_at: int | None = None
        queue_error: str | None = None
        for idx, row in enumerate(findings):
            finding_data = dict(row)
            if finding_data.get("source") == "device" or finding_data.get("device_target_id"):
                skipped.append({
                    "finding_id": str(finding_data["id"]),
                    "reason": "device_findings_require_device_rescan",
                })
                continue
            if finding_data.get("source") == "ai_gate" or finding_data.get("ai_target_id"):
                skipped.append({
                    "finding_id": str(finding_data["id"]),
                    "reason": "ai_gate_findings_require_ai_gate_rescan",
                })
                continue
            try:
                await assert_target_not_archived(conn, finding_data.get("target_id"))
            except HTTPException:
                skipped.append({"finding_id": str(finding_data["id"]), "reason": "target_archived"})
                continue
            retest_inputs = extract_retest_inputs(
                finding_data,
                override_type=request.finding_type,
            )

            refusal = retest_refusal_reason(finding_data, retest_inputs.get("finding_type"))
            if refusal is not None:
                skipped.append({"finding_id": str(finding_data["id"]), "reason": refusal})
                continue
            if not retest_inputs.get("target_url"):
                skipped.append({
                    "finding_id": str(finding_data["id"]),
                    "reason": "missing_target_url",
                })
                continue
            try:
                approval_context = await _validate_approval_receipt_for_action(
                    conn,
                    request.approval_receipt_id,
                    target_url=retest_inputs.get("target_url"),
                    target_id=finding_data.get("target_id"),
                    action_name="finding.bulk_retest",
                    # One aggregate audit row covers the batch; skip per-finding
                    # blocked rows to avoid flooding the timeline.
                    record_blocked=False,
                )
            except HTTPException as exc:
                skipped.append({
                    "finding_id": str(finding_data["id"]),
                    "reason": f"approval_receipt_invalid:{exc.detail}",
                })
                continue

            try:
                retest_id, job_id = await enqueue_finding_retest(
                    conn,
                    finding_data,
                    retest_inputs,
                    requested_by=request.requested_by or "api",
                    approval_receipt_id=(
                        approval_context.get("approval_receipt_id") if approval_context else None
                    ),
                )
            except HTTPException as exc:
                detail = exc.detail if isinstance(exc.detail, dict) else {}
                if detail.get("error") in (REPLAY_OUT_OF_SCOPE, REPLAY_URL_UNRESOLVED):
                    skipped.append({"finding_id": str(finding_data["id"]), "reason": detail["error"]})
                    continue
                if detail.get("reason") == RETEST_REASON_IDENTITY:
                    skipped.append({"finding_id": str(finding_data["id"]), "reason": RETEST_REASON_IDENTITY})
                    continue
                if exc.status_code != 409 or detail.get("error") != "finding_retest_already_active":
                    raise
                skipped.append({
                    "finding_id": str(finding_data["id"]),
                    "reason": "retest_already_active",
                    "retest_id": detail.get("retest_id"),
                })
                continue

            job_data = build_retest_job_payload(
                job_id=job_id,
                verification_id=str(retest_id),
                finding_id=str(finding_data["id"]),
                submitted_at=utc_now_iso(),
                trigger=request.requested_by or "api",
            )
            if request.mode:
                job_data["mode"] = request.mode
            if approval_context:
                job_data.update(approval_context)
            valid, reason = validate_retest_job_payload(job_data)
            if not valid:
                await mark_retest_enqueue_failed(
                    conn,
                    verification_id=retest_id,
                    finding_id=finding_data["id"],
                    error_message=f"Retest job payload failed contract validation: {reason}",
                )
                skipped.append({
                    "finding_id": str(finding_data["id"]),
                    "reason": f"invalid_job_payload:{reason}",
                })
                continue
            try:
                enqueue_job(r, RETEST_QUEUE_NAME, job_data)
            except Exception as e:
                await mark_retest_enqueue_failed(
                    conn,
                    verification_id=retest_id,
                    finding_id=finding_data["id"],
                    error_message=f"Retest queue enqueue failed: {type(e).__name__}: {e}",
                )
                skipped.append({
                    "finding_id": str(finding_data["id"]),
                    "reason": "queue_unavailable",
                })
                queue_failed_at = idx
                queue_error = f"{type(e).__name__}: {e}"
                break
            try:
                r.hset(
                    f"retest_job:{job_id}",
                    mapping={
                        "status": "queued",
                        "verification_id": str(retest_id),
                        "finding_id": str(finding_data["id"]),
                        "queue_schema_version": str(job_data.get("queue_schema_version", "")),
                    },
                )
                r.expire(f"retest_job:{job_id}", 86400)
            except Exception:
                # Non-critical metadata cache write; queue already has the job.
                pass

            queued.append({
                "finding_id": str(finding_data["id"]),
                "retest_id": str(retest_id),
                "job_id": job_id,
                "finding_type": retest_inputs["finding_type"],
                "replay_commands": build_replay_commands(retest_inputs),
                "approval_receipt_id": approval_context.get("approval_receipt_id") if approval_context else None,
                "scope_receipt_id": approval_context.get("scope_receipt_id") if approval_context else None,
            })

        if queue_failed_at is not None:
            for remaining in findings[queue_failed_at + 1:]:
                skipped.append({
                    "finding_id": str(remaining["id"]),
                    "reason": "queue_unavailable",
                })
            if not queued:
                raise HTTPException(status_code=503, detail=f"Retest queue unavailable: {queue_error or 'unknown error'}")

        command_result = None
        if queued:
            first_receipt = next(
                (
                    item
                    for item in queued
                    if item.get("approval_receipt_id") or item.get("scope_receipt_id")
                ),
                {},
            )
            command_result = await _record_command_result(
                conn,
                command="finding.bulk_retest",
                status="partial" if skipped else "retest_scheduled",
                risk_tier="active",
                finding_ids=[item["finding_id"] for item in queued],
                scope_receipt_id=first_receipt.get("scope_receipt_id"),
                approval_receipt_id=first_receipt.get("approval_receipt_id"),
                blocked_by=sorted({item["reason"] for item in skipped if item.get("reason")}),
                operator_message=f"Queued {len(queued)} finding retest(s); skipped {len(skipped)}",
                result_json={
                    "mode": request.mode or "tiered",
                    "queued_count": len(queued),
                    "skipped_count": len(skipped),
                    "filters": {
                        "severity": request.severity,
                        "status": request.status,
                        "target_id": request.target_id,
                        "scan_id": request.scan_id,
                        "root_domain": request.root_domain,
                        "search": request.search,
                        "limit": request.limit,
                    },
                    "queued_retests": [
                        {
                            "finding_id": item["finding_id"],
                            "retest_id": item["retest_id"],
                            "job_id": item["job_id"],
                            "finding_type": item["finding_type"],
                        }
                        for item in queued
                    ],
                    "skipped": skipped,
                },
                next_action="/findings",
                created_by=request.requested_by or "api",
            )
        elif skipped:
            # Nothing was queued: record a durable "blocked" audit row so the
            # entirely-skipped batch is not invisible in the timeline.
            command_result = await _record_blocked_command_result(
                conn,
                action_name="finding.bulk_retest",
                blocked_by=sorted({item["reason"] for item in skipped if item.get("reason")}),
                operator_message=f"Blocked finding.bulk_retest: 0 queued, {len(skipped)} skipped",
                risk_tier="active",
            )

    response = {
        "status": "queued" if queued else "blocked",
        "mode": request.mode or "tiered",
        "queued_count": len(queued),
        "skipped_count": len(skipped),
        "queued": queued,
        "skipped": skipped,
    }
    if command_result:
        response["operation_id"] = command_result["id"]
    return response


async def _resolve_finding_mutation_id(
    conn: Any,
    identifier: str,
    *,
    scan_id: uuid.UUID | None = None,
) -> uuid.UUID | None:
    """Resolve legacy fingerprints without guessing across target owners."""
    try:
        resolved = uuid.UUID(identifier)
    except ValueError:
        pass
    else:
        if scan_id is not None:
            return await conn.fetchval("SELECT id FROM findings WHERE id=$1 AND scan_id=$2", resolved, scan_id)
        return resolved

    fingerprints = [identifier]
    if ":" in identifier:
        suffix = identifier.rsplit(":", 1)[-1]
        if suffix and suffix != identifier:
            fingerprints.append(suffix)

    for fingerprint in fingerprints:
        if scan_id is not None:
            rows = await conn.fetch(
                """SELECT id FROM findings
                   WHERE fingerprint=$1 AND scan_id=$2
                   ORDER BY last_seen_at DESC NULLS LAST, id DESC
                   LIMIT 2""",
                fingerprint,
                scan_id,
            )
        else:
            rows = await conn.fetch(
                """SELECT id FROM findings
                   WHERE fingerprint=$1
                   ORDER BY last_seen_at DESC NULLS LAST, id DESC
                   LIMIT 2""",
                fingerprint,
            )
        if len(rows) > 1:
            raise HTTPException(
                status_code=409,
                detail=(
                    "Finding fingerprint is ambiguous across targets; use the finding UUID "
                    "or provide scan_id"
                ),
            )
        if rows:
            return uuid.UUID(str(rows[0]["id"]))
    return None


@router.patch("/findings/{finding_id:path}")
async def update_finding(
    finding_id: str,
    request: FindingUpdate,
    http_request: Request,
    scan_id: Optional[str] = Query(None, description="Scope update to specific scan")
):
    """Update a finding status by ID or fingerprint.

    Lookup order:
    1. UUID (exact match)
    2. Full scanner ID as fingerprint (new format: "tool:hash")
    3. Suffix-only fingerprint (backward compat)
    4. Legacy computed fingerprint (pre-change findings)

    Fingerprint mutations fail on cross-target ambiguity unless scan_id scopes them.
    """
    async with _pool().acquire() as conn:
        scan_uuid = None
        if scan_id:
            try:
                scan_uuid = uuid.UUID(scan_id)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail="scan_id must be a UUID") from exc

        resolved_id = await _resolve_finding_mutation_id(
            conn,
            finding_id,
            scan_id=scan_uuid,
        )
        if resolved_id is None:
            raise HTTPException(status_code=404, detail="Finding not found")

        async def apply(_actor: str | None = None) -> dict[str, Any]:
            result = await conn.fetchrow(FINDING_UPDATE_SQL, request.status, request.notes,
                                         request.analyst_verdict, resolved_id, request.verdict_change())
            if not result:
                raise HTTPException(status_code=404, detail="Finding not found")
            await _refresh_finding_owner_counts(conn, [result])
            return finding_update_response(result)

        recorded = await _triage_receipt(conn, http_request, "finding_patch", [resolved_id], apply)
        if recorded is not None:
            return recorded
        return await apply()


async def _triage_receipt(conn: Any, http_request: Request, route: str, finding_ids: list[uuid.UUID],
                          apply: Callable[..., Any]) -> dict[str, Any] | None:
    """With ``X-ShakerScan-Decision-Id`` (set by an authenticating gateway after its approval check),
    record a reversible receipt of this triage change (targets/triage_receipts.py); otherwise None."""
    if http_request.headers.get("x-shakerscan-decision-id") is None:
        return None
    try:
        from targets.decision_receipts import receipt_request
        from targets.triage_receipts import finding_owner
    except ModuleNotFoundError:
        from ..targets.decision_receipts import receipt_request
        from ..targets.triage_receipts import finding_owner
    try:
        payload = await http_request.json()
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="The approved triage request is not JSON") from exc
    owner = await finding_owner(conn, finding_ids)
    return await receipt_request(conn, http_request, owner, "legacy_triage", perform=apply, triage_route=route,
                                 finding_ids=finding_ids, triage=payload if isinstance(payload, dict) else {})


# The prior status is read in the same statement so the response can say what changed: a client
# that sets a verdict and a status together must be able to show the status change it caused.


def finding_update_response(row: Any) -> dict[str, Any]:
    """What the update persisted, read back from the row rather than echoed from the request."""
    verdict_at = row["analyst_verdict_at"]
    return {
        "id": str(row["id"]),
        "status": row["status"],
        "previous_status": row["previous_status"],
        "status_changed": row["status"] != row["previous_status"],
        "analyst_verdict": row["analyst_verdict"],
        "analyst_verdict_at": verdict_at.isoformat() if hasattr(verdict_at, "isoformat") else verdict_at,
    }


@router.delete("/findings/{finding_id:path}")
async def delete_finding(
    finding_id: str,
    scan_id: Optional[str] = Query(None, description="Scope deletion to this scan, including UUID identifiers"),
    preview_id: Optional[uuid.UUID] = None,
    approval_receipt_id: Optional[uuid.UUID] = None,
):
    """Delete exactly one previewed finding; no unapproved legacy bypass."""
    try:
        from data_lifecycle.service import execute
    except ModuleNotFoundError:
        from ..data_lifecycle.service import execute
    if not preview_id or not approval_receipt_id:
        raise HTTPException(status_code=428, detail="Inspect POST /data-deletion/preview and approve its exact manifest before deleting")
    scan_value = _direct_query_value(scan_id)
    try:
        scan_uuid = uuid.UUID(scan_value) if scan_value else None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="scan_id must be a UUID") from exc
    try:
        resolved_id = uuid.UUID(finding_id)
    except ValueError:
        async with _pool().acquire() as conn:
            resolved_id = await _resolve_finding_mutation_id(conn, finding_id, scan_id=scan_uuid)
        if resolved_id is None:
            raise HTTPException(status_code=404, detail="Finding not found; retry using the previewed UUID")
    selection = None
    if scan_uuid:
        selection = {"kind": "findings", "finding_ids": [str(resolved_id)], "scan_id": str(scan_uuid)}
    result = await execute(_pool(), preview_id, approval_receipt_id,
                           kind="findings", entity_id=resolved_id, selection=selection)
    return {**result, "id": str(resolved_id)}


class FindingsCleanup(BaseModel):
    older_than_days: int = Field(..., ge=1, le=3650)
    status: Optional[FindingStatus] = None
    root_domain: Optional[str] = Field(default=None, min_length=1, max_length=253)
    dry_run: bool = True
    preview_id: Optional[uuid.UUID] = None
    approval_receipt_id: Optional[uuid.UUID] = None


@router.post("/findings/cleanup")
async def cleanup_findings(request: FindingsCleanup):
    """Age selects a bounded preview, never a fresh destructive age query."""
    try:
        from data_lifecycle.router import DeletionSelection
        from data_lifecycle.service import execute, preview
    except ModuleNotFoundError:
        from ..data_lifecycle.router import DeletionSelection
        from ..data_lifecycle.service import execute, preview
    selection = DeletionSelection(kind="findings", older_than_days=request.older_than_days,
        status=request.status, root_domain=request.root_domain).selection()
    if request.dry_run:
        return await preview(_pool(), selection)
    return await execute(_pool(), request.preview_id, request.approval_receipt_id,
                         kind="findings", selection=selection)


class BulkFindingUpdateRequest(BaseModel):
    """Body for POST /findings/bulk.

    Audit P2-2: the handler previously took bare `finding_ids: list[str], status: str` params, which
    FastAPI binds to the QUERY string — so the JSON body documented in AGENTS.md returned 422. A model
    makes the documented `{"finding_ids":[...],"status":"...","notes":"..."}` body work as written.
    """
    finding_ids: list[str] = Field(min_length=1, max_length=500)
    status: str
    notes: Optional[str] = None


@router.post("/findings/bulk")
async def bulk_update_findings(request: BulkFindingUpdateRequest, http_request: Request):
    """Bulk update finding statuses."""
    valid_statuses = {"active", "resolved", "false_positive", "accepted_risk"}
    if request.status not in valid_statuses:
        raise HTTPException(status_code=400,
                            detail=f"Invalid status. Must be one of: {', '.join(sorted(valid_statuses))}")
    try:
        ids = list(dict.fromkeys(uuid.UUID(fid) for fid in request.finding_ids))
    except (ValueError, AttributeError, TypeError):
        raise HTTPException(status_code=400, detail="finding_ids must all be valid UUIDs")
    async with _pool().acquire() as conn:
        async def apply(_actor: str | None = None) -> dict[str, Any]:
            updated_rows = await conn.fetch("""
                UPDATE findings
                SET status = $1,
                    resolved_at = CASE WHEN $1 = 'resolved' THEN COALESCE(resolved_at, NOW())
                                       WHEN $1 = 'active' THEN NULL
                                       ELSE resolved_at END,
                    notes = COALESCE($2, notes),
                    updated_at = NOW()
                WHERE id = ANY($3)
                RETURNING id, target_id, device_target_id
            """, request.status, request.notes, ids)
            await _refresh_finding_owner_counts(conn, updated_rows)
            return {
                'updated': len(updated_rows),
                'requested': len(request.finding_ids),
                'unique_requested': len(ids),
                'not_found': max(0, len(ids) - len(updated_rows)),
                'status': request.status,
            }

        recorded = await _triage_receipt(conn, http_request, "findings_bulk", ids, apply)
        if recorded is not None:
            return recorded
        return await apply()


@router.post("/findings/manual")
async def create_manual_finding(request: ManualFindingCreate):
    """
    Create a finding from manual testing.

    Use this endpoint to record vulnerabilities discovered during manual
    penetration testing, bug bounty hunting, or AI-assisted security sessions.

    The finding will be linked to the target (created if it doesn't exist).
    """
    # Validate severity
    valid_severities = ['critical', 'high', 'medium', 'low', 'info']
    if request.severity.lower() not in valid_severities:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid severity. Must be one of: {', '.join(valid_severities)}"
        )

    # Normalize target URL
    from urllib.parse import urlparse
    target_url = request.target.strip()
    if not target_url.startswith(('http://', 'https://')):
        target_url = f"https://{target_url}"

    parsed = urlparse(target_url)
    if not parsed.hostname:
        raise HTTPException(status_code=400, detail="Invalid target URL")

    # Normalize to origin (scheme + host)
    normalized_target = f"{parsed.scheme}://{parsed.netloc}"

    # Generate fingerprint for deduplication
    fingerprint_source = f"{normalized_target}:{request.title}:{request.severity}"
    if request.url:
        fingerprint_source += f":{request.url}"
    fingerprint = hashlib.sha256(fingerprint_source.encode()).hexdigest()[:32]

    async with _pool().acquire() as conn:
        # Get or create target
        target = await conn.fetchrow(
            "SELECT id FROM targets WHERE url = $1",
            normalized_target
        )

        if target:
            target_id = target['id']
        else:
            # Create new target
            target_id = await fetch_target_upsert(conn, """
                INSERT INTO targets (url, name, root_domain, discovery_source, asm_enabled, asm_config)
                VALUES ($1, $2, $3, 'manual', $4, $5)
                ON CONFLICT (tenant_id, canonical_key) DO UPDATE SET url = targets.url
                RETURNING id
            """, normalized_target, parsed.hostname, parsed.hostname,
                 _default_asm_enabled_for_new_web_target("manual"),
                 json.dumps(_default_asm_config_for_new_web_target("manual")), method="fetchval")

        # Check for existing finding with same fingerprint
        existing = await conn.fetchrow(
            "SELECT id, status FROM findings WHERE fingerprint = $1 AND target_id = $2",
            fingerprint, target_id
        )

        if existing:
            # Update last_seen and potentially resurface
            if existing['status'] == 'resolved':
                await conn.execute("""
                    UPDATE findings
                    SET status = 'active', last_seen_at = NOW(),
                        resurfaced_count = resurfaced_count + 1, updated_at = NOW()
                    WHERE id = $1
                """, existing['id'])
                await _refresh_web_active_finding_counts(conn, [target_id])
                return {
                    'id': str(existing['id']),
                    'fingerprint': fingerprint,
                    'status': 'resurfaced',
                    'message': 'Existing finding resurfaced'
                }
            else:
                await conn.execute(
                    "UPDATE findings SET last_seen_at = NOW() WHERE id = $1",
                    existing['id']
                )
                return {
                    'id': str(existing['id']),
                    'fingerprint': fingerprint,
                    'status': 'duplicate',
                    'message': 'Finding already exists'
                }

        # Build evidence JSON if provided. Redact live auth material (bearer
        # tokens, JWTs, auth headers/cookies) the same way scanner findings are
        # sanitised in save_findings_from_partial — manual/session evidence
        # captured during interactive testing routinely carries live credentials
        # we must never persist (they leak via the API/UI and outlive the
        # engagement).
        evidence_json = None
        if request.evidence or request.remediation:
            evidence_json = {}
            if request.evidence:
                evidence_json['proof'] = request.evidence
            if request.remediation:
                evidence_json['remediation'] = request.remediation
            evidence_json = _redact_finding_evidence(evidence_json)
        redacted_request = _redact_finding_evidence(request.request)
        redacted_response = _redact_finding_evidence(request.response)

        # Create new finding
        finding_id = await conn.fetchval("""
            INSERT INTO findings (
                target_id, fingerprint, title, description, severity,
                cvss_score, tool, cwe, url, evidence, request, response,
                notes, source, status
            ) VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'manual', 'active'
            )
            RETURNING id
        """,
            target_id,
            fingerprint,
            request.title,
            request.description,
            request.severity.lower(),
            request.cvss_score,
            request.category or 'manual',
            request.cwe,
            request.url or normalized_target,
            json.dumps(evidence_json) if evidence_json else None,
            redacted_request,
            redacted_response,
            request.notes
        )

        # Update target finding count
        await conn.execute("""
            UPDATE targets SET
                active_findings_count = (
                    SELECT COUNT(*) FROM findings
                    WHERE target_id = $1 AND status = 'active'
                ),
                updated_at = NOW()
            WHERE id = $1
        """, target_id)

    return {
        'id': str(finding_id),
        'fingerprint': fingerprint,
        'target_id': str(target_id),
        'target': normalized_target,
        'status': 'created',
        'message': 'Finding created successfully'
    }
_FINDING_SEVERITY_ORDER = {"critical": 1, "high": 2, "medium": 3, "low": 4, "info": 5}


async def enqueue_finding_retest(
    conn,
    finding: dict[str, Any],
    inputs: dict[str, Any],
    requested_by: str = "api",
    auth_context: dict[str, str] | None = None,
    approval_receipt_id: str | None = None,
):
    """Create at most one active retest per finding across API replicas."""
    lock_key = f"finding-retest:{finding['id']}"
    await conn.fetchval("SELECT pg_advisory_lock(hashtextextended($1, 0))", lock_key)
    try:
        active = await conn.fetchrow(
            """
            SELECT id, status FROM finding_verifications
            WHERE finding_id=$1 AND status IN ('queued','running')
            ORDER BY created_at DESC LIMIT 1
            """,
            finding["id"],
        )
        if active:
            raise HTTPException(
                status_code=409,
                detail={
                    "error": "finding_retest_already_active",
                    "retest_id": str(active["id"]),
                    "status": str(active["status"]),
                },
            )
        return await _enqueue_finding_retest_unlocked(
            conn,
            finding,
            inputs,
            requested_by=requested_by,
            auth_context=auth_context,
            approval_receipt_id=approval_receipt_id,
        )
    finally:
        try:
            await conn.fetchval("SELECT pg_advisory_unlock(hashtextextended($1, 0))", lock_key)
        except Exception:
            # PostgreSQL releases session locks when a broken connection closes. Never mask the
            # original queue/validation failure with an unlock error.
            pass


async def _enqueue_finding_retest_unlocked(
    conn,
    finding: dict[str, Any],
    inputs: dict[str, Any],
    requested_by: str = "api",
    auth_context: dict[str, str] | None = None,
    approval_receipt_id: str | None = None,
):
    """Insert a queued retest while the per-finding advisory lock is held.

    The retest is bound to what it is admitted with: the target's current authorization and the
    approval receipt the request named (``admitted_authority``), re-checked while it runs.
    A finding of a signed-in Scan whose identity the retest could not apply is refused
    (``RETEST_REASON_IDENTITY``): it would send the proof's request anonymously.
    """
    scan_options: dict[str, Any] = {}
    if finding.get("scan_id"):
        scan_row = await conn.fetchrow(
            "SELECT options FROM scans WHERE id = $1", finding["scan_id"]
        )
        if scan_row:
            scan_options = parse_json_field(scan_row["options"])
    hunt_signed_in = bool(candidate_evidence_principals(finding.get("evidence"))) and not auth_context_to_headers(
        parse_json_field(auth_context))
    if hunt_signed_in or retest_identity_refusal(scan_options, auth_context) is not None:
        raise HTTPException(status_code=400, detail={
            "error": "unsupported_finding_type", "reason": RETEST_REASON_IDENTITY,
            "message": retest_identity_message(finding),
        })
    # The replay destination must be covered by the scope that admits the retest (the approval
    # named, else the target's authorization); the same check runs while it runs.
    admitted, refusal = await admit_retest(
        conn, target_id=finding.get("target_id"), approval_receipt_id=approval_receipt_id,
        destination=inputs.get("original_url") or inputs.get("target_url"),
    )
    if refusal == REPLAY_URL_UNRESOLVED_MESSAGE:
        raise HTTPException(status_code=400, detail={"error": REPLAY_URL_UNRESOLVED, "message": refusal})
    if refusal is not None:
        raise HTTPException(status_code=400, detail={"error": REPLAY_OUT_OF_SCOPE, "message": refusal})
    retest_id = uuid.uuid4()
    job_id = str(uuid.uuid4())
    replay_commands = build_replay_commands(inputs)

    # If no auth_context provided, try to pull from the finding's scan
    if auth_context is None and scan_options:
        auth_context = extract_auth_context(scan_options)

    auth_ctx_json = json.dumps(auth_context) if auth_context else None
    campaign_id = None
    if finding.get("target_id"):
        try:
            campaign_id = await asm_inventory.create_campaign(
                conn,
                str(finding["target_id"]),
                mode=asm_inventory.CAMPAIGN_FINDING_RETEST,
                requested_by=requested_by or "api",
                priority=90,
                check_families=[str(inputs.get("finding_type") or "generic_http")],
                metadata_json={
                    "finding_id": str(finding["id"]),
                    "source_scan_id": str(finding.get("scan_id") or ""),
                    "target_url": str(inputs.get("target_url") or ""),
                    "original_url": str(inputs.get("original_url") or ""),
                    "method": str(inputs.get("method") or ""),
                    "param": str(inputs.get("param") or ""),
                },
            )
        except Exception:
            campaign_id = None

    await conn.execute("""
        INSERT INTO finding_verifications (
            id, finding_id, scan_id, target_id, job_id, requested_by, status,
            finding_type, target_url, original_url, param, payload, method, request_body,
            replay_commands, auth_context, campaign_id, admitted_authority
        ) VALUES (
            $1, $2, $3, $4, $5, $6, 'queued',
            $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17::jsonb
        )
    """,
        retest_id,
        finding["id"],
        finding.get("scan_id"),
        finding.get("target_id"),
        job_id,
        requested_by or "api",
        inputs["finding_type"],
        inputs["target_url"],
        inputs.get("original_url"),
        inputs.get("param"),
        inputs.get("payload"),
        inputs.get("method"),
        inputs.get("request_body"),
        json.dumps(replay_commands) if replay_commands else None,
        auth_ctx_json,
        uuid.UUID(str(campaign_id)) if campaign_id else None,
        admitted_authority_json(admitted),
    )

    await conn.execute("""
        UPDATE findings
        SET last_verification_status = 'queued',
            last_verification_verdict = NULL,
            updated_at = NOW()
        WHERE id = $1
    """, finding["id"])

    return retest_id, job_id


async def mark_retest_enqueue_failed(
    conn,
    *,
    verification_id: uuid.UUID,
    finding_id: uuid.UUID,
    error_message: str,
):
    """Mark a queued retest as failed when it cannot be enqueued to Redis."""
    reason = (error_message or "Queue enqueue failed").strip()
    await conn.execute(
        """
        UPDATE finding_verifications
        SET status = 'failed',
            result_status = 'error',
            verdict = 'error',
            verdict_reason = $2,
            attempts_exhausted = TRUE,
            retry_class = 'transient',
            retryable = FALSE,
            error_message = $2,
            completed_at = NOW(),
            updated_at = NOW()
        WHERE id = $1
        """,
        verification_id,
        reason,
    )
    await conn.execute(
        """
        UPDATE findings
        SET last_verification_status = 'error',
            last_verification_verdict = 'error',
            last_verification_confidence = NULL,
            last_verified_at = NOW(),
            updated_at = NOW()
        WHERE id = $1
        """,
        finding_id,
    )
def finding_proof_fields(finding: dict[str, Any]) -> dict[str, Any]:
    """Derive a single proof state for a finding so the list and detail agree.

    A High/Critical lead shown at full severity is the trust problem (docs §7):
    `is_verified` is the ONE boolean (deterministic proof == verdict 'exploited');
    `is_suspected` marks explicit candidate evidence at every severity, plus any
    unproven High/Critical that must render as "suspected" with a visible badge
    in the findings LIST, not only the detail page. Neither case counts as
    deterministic proof in the headline grade.
    """
    fields = _scan_time_verification_fields(finding) or {}
    scan_time_verdict = str(fields.get("last_verification_verdict") or "").lower()
    persisted_verdict = str(finding.get("last_verification_verdict") or "").lower()
    latest_retest_mode = str(finding.get("latest_retest_mode") or "").lower()
    # DB rows use the persisted verdict; report-sourced rows must carry typed
    # deterministic proof. A generic legacy `verified: true` flag is not enough.
    is_verified = (
        scan_time_verdict == "exploited"
        or (
            persisted_verdict == "exploited"
            and latest_retest_mode == "deterministic"
        )
    )
    severity = str(finding.get("severity") or "").lower()
    is_high_crit = severity in ("high", "critical")
    evidence = _json_object(finding.get("evidence"))
    triage = _json_object(evidence.get("triage"))
    evidence_proof_state = str(
        finding.get("proof_state")
        or evidence.get("proof_state")
        or triage.get("proof_state")
        or ""
    ).strip().lower()
    explicit_candidate = (
        finding.get("suspected") is True
        or finding.get("needs_verification") is True
        or triage.get("suspected") is True
        or triage.get("needs_verification") is True
        or evidence_proof_state in {
            "candidate", "suspected", "likely_vulnerable", "needs_review",
        }
    )
    is_suspected = not is_verified and (is_high_crit or explicit_candidate)
    return {
        "is_verified": is_verified,
        "is_suspected": is_suspected,
        "proof_state": "verified" if is_verified else ("suspected" if is_suspected else "unverified"),
    }


def extract_retest_inputs(
    finding: dict[str, Any],
    override_type: str | None = None,
    override_target: str | None = None,
    override_original_url: str | None = None,
    override_param: str | None = None,
    override_payload: str | None = None,
    override_method: str | None = None,
    override_request_body: str | None = None,
) -> dict[str, Any]:
    evidence = parse_json_field(finding.get("evidence"))
    finding_type = infer_retest_type(finding, evidence, override_type=override_type)
    autonomous = evidence.get("autonomous_workflow") if isinstance(evidence.get("autonomous_workflow"), dict) else {}
    dimensions = (
        evidence.get("canonical_vulnerability_dimensions")
        if isinstance(evidence.get("canonical_vulnerability_dimensions"), dict)
        else {}
    )
    dedupe_dimensions = evidence.get("dedupe_dimensions") if isinstance(evidence.get("dedupe_dimensions"), dict) else {}
    autonomous_url = autonomous.get("url") if autonomous else None
    target_url = (
        override_target or autonomous_url or finding.get("target_url")
        or finding.get("url") or evidence.get("target") or ""
    )
    original_url = override_original_url or finding.get("url") or autonomous.get("url") or evidence.get("url") or target_url
    dimension_params = dimensions.get("parameters") or dimensions.get("object_parameters") or dimensions.get("fields") or []
    if not isinstance(dimension_params, list):
        dimension_params = [dimension_params]
    param = (
        override_param or finding.get("param") or evidence.get("param") or evidence.get("parameter")
        or dedupe_dimensions.get("parameter") or dedupe_dimensions.get("object_key")
        or (dimension_params[0] if dimension_params else "")
    )
    payload = override_payload or finding.get("payload") or evidence.get("payload") or ""
    if not payload and isinstance(evidence.get("detail"), dict):
        payload = evidence.get("detail", {}).get("payload") or ""
    method = (
        override_method or finding.get("method") or evidence.get("method")
        or autonomous.get("method") or dedupe_dimensions.get("method") or "GET"
    ).upper()
    request_body = (
        override_request_body or finding.get("body") or evidence.get("body")
        or autonomous.get("request_body") or ""
    )
    # A proven Scan finding replays exactly the request its proof sent (``proof_retest``): the
    # route joined to its origin, the tested parameter and, for a browser proof, its payload.
    proof_request, _gap = proof_retest_request(finding)
    if proof_request is not None:
        original_url, param, method = proof_request.url, proof_request.param, proof_request.method
        payload, request_body = proof_request.payload or "", ""

    return {
        "finding_type": finding_type,
        "target_url": str(target_url).strip(),
        "original_url": str(original_url).strip() if original_url else None,
        "param": str(param).strip() if param else None,
        "payload": str(payload) if payload else None,
        "method": method,
        "request_body": str(request_body) if request_body else None,
    }


async def get_finding_record(conn, finding_id: str):
    """Fetch finding by UUID or fingerprint (with backward-compatible suffix lookup)."""
    finding = None

    try:
        finding_uuid = uuid.UUID(finding_id)
        finding = await conn.fetchrow("""
            SELECT f.*,
                   COALESCE(t.url, ait.endpoint_url, dt.primary_locator) as target_url,
                   COALESCE(t.name, ait.name, dt.name) as target_name,
                   t.root_domain,
                   ait.endpoint_url as ai_target_url,
                   ait.name as ai_target_name,
                   latest_retest.status AS latest_retest_status,
                   latest_retest.result_status AS latest_retest_result_status,
                   COALESCE(latest_retest.verdict, f.last_verification_verdict) AS latest_retest_verdict,
                   COALESCE(latest_retest.confidence, f.last_verification_confidence) AS latest_retest_confidence,
                   COALESCE(latest_retest.completed_at, f.last_verified_at) AS latest_retest_completed_at,
                   CASE WHEN latest_retest.verdict IS NOT NULL THEN latest_retest.verification_mode END AS latest_retest_mode
            FROM findings f
            LEFT JOIN targets t ON f.target_id = t.id
            LEFT JOIN ai_targets ait ON f.ai_target_id = ait.id
            LEFT JOIN device_targets dt ON f.device_target_id = dt.id
            LEFT JOIN LATERAL (
                SELECT status, result_status, verdict, confidence, completed_at, verification_mode
                FROM finding_verifications
                WHERE finding_id=f.id
                ORDER BY created_at DESC, id DESC
                LIMIT 1
            ) latest_retest ON TRUE
            WHERE f.id = $1
        """, finding_uuid)
    except ValueError:
        pass

    if not finding:
        matches = await conn.fetch("""
            SELECT f.*,
                   COALESCE(t.url, ait.endpoint_url, dt.primary_locator) as target_url,
                   COALESCE(t.name, ait.name, dt.name) as target_name,
                   t.root_domain,
                   ait.endpoint_url as ai_target_url,
                   ait.name as ai_target_name,
                   latest_retest.status AS latest_retest_status,
                   latest_retest.result_status AS latest_retest_result_status,
                   COALESCE(latest_retest.verdict, f.last_verification_verdict) AS latest_retest_verdict,
                   COALESCE(latest_retest.confidence, f.last_verification_confidence) AS latest_retest_confidence,
                   COALESCE(latest_retest.completed_at, f.last_verified_at) AS latest_retest_completed_at,
                   CASE WHEN latest_retest.verdict IS NOT NULL THEN latest_retest.verification_mode END AS latest_retest_mode
            FROM findings f
            LEFT JOIN targets t ON f.target_id = t.id
            LEFT JOIN ai_targets ait ON f.ai_target_id = ait.id
            LEFT JOIN device_targets dt ON f.device_target_id = dt.id
            LEFT JOIN LATERAL (
                SELECT status, result_status, verdict, confidence, completed_at, verification_mode
                FROM finding_verifications
                WHERE finding_id=f.id
                ORDER BY created_at DESC, id DESC
                LIMIT 1
            ) latest_retest ON TRUE
            WHERE f.fingerprint = $1
            ORDER BY f.last_seen_at DESC NULLS LAST, f.id DESC
            LIMIT 2
        """, finding_id)
        if len(matches) > 1:
            raise HTTPException(
                status_code=409,
                detail="Finding fingerprint is ambiguous across targets; use the finding UUID",
            )
        finding = matches[0] if matches else None

    if not finding and ':' in finding_id:
        suffix = finding_id.split(':')[-1]
        matches = await conn.fetch("""
            SELECT f.*,
                   COALESCE(t.url, ait.endpoint_url, dt.primary_locator) as target_url,
                   COALESCE(t.name, ait.name, dt.name) as target_name,
                   t.root_domain,
                   ait.endpoint_url as ai_target_url,
                   ait.name as ai_target_name,
                   latest_retest.status AS latest_retest_status,
                   latest_retest.result_status AS latest_retest_result_status,
                   COALESCE(latest_retest.verdict, f.last_verification_verdict) AS latest_retest_verdict,
                   COALESCE(latest_retest.confidence, f.last_verification_confidence) AS latest_retest_confidence,
                   COALESCE(latest_retest.completed_at, f.last_verified_at) AS latest_retest_completed_at,
                   CASE WHEN latest_retest.verdict IS NOT NULL THEN latest_retest.verification_mode END AS latest_retest_mode
            FROM findings f
            LEFT JOIN targets t ON f.target_id = t.id
            LEFT JOIN ai_targets ait ON f.ai_target_id = ait.id
            LEFT JOIN device_targets dt ON f.device_target_id = dt.id
            LEFT JOIN LATERAL (
                SELECT status, result_status, verdict, confidence, completed_at, verification_mode
                FROM finding_verifications
                WHERE finding_id=f.id
                ORDER BY created_at DESC, id DESC
                LIMIT 1
            ) latest_retest ON TRUE
            WHERE f.fingerprint = $1
            ORDER BY f.last_seen_at DESC NULLS LAST, f.id DESC
            LIMIT 2
        """, suffix)
        if len(matches) > 1:
            raise HTTPException(
                status_code=409,
                detail="Finding fingerprint is ambiguous across targets; use the finding UUID",
            )
        finding = matches[0] if matches else None

    return finding
def infer_retest_type(finding: dict[str, Any], evidence: dict[str, Any], override_type: str | None = None) -> str | None:
    normalized = normalize_retest_type(override_type)
    if normalized:
        return normalized

    autonomous = evidence.get("autonomous_workflow") if isinstance(evidence.get("autonomous_workflow"), dict) else {}
    family_proof_evidence = evidence.get("family_proof") if isinstance(evidence.get("family_proof"), dict) else {}
    for candidate in (
        evidence.get("type"), evidence.get("retest_type"),
        autonomous.get("retest_type"), family_proof_evidence.get("family"),
    ):
        evidence_type = normalize_retest_type(candidate)
        if evidence_type:
            return evidence_type
    autonomous_family = family_proof.canonical_family(
        autonomous.get("family") or family_proof_evidence.get("family")
    )
    if autonomous_family == "bola":
        return "bola"
    if autonomous_family:
        return "generic_http"

    # A passive check the retest repeats by its own check: an exposure read, a missing header.
    passive = passive_retest_type(finding)
    if passive:
        return passive

    # Shared title/tool inference from retest_contract so API, worker, and
    # auto-retest policy always agree on whether a finding is retestable.
    return infer_type_from_title_tool(finding.get("title"), finding.get("tool"))
