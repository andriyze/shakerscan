"""Public, content-safe read API for canonical Scan execution state."""

from __future__ import annotations

import json
from typing import Any, Callable, Literal, Mapping, Sequence
import uuid

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from .action_store import PostgresScanActionStore
from .continuation import ScanPlanRevision
from .contracts import (
    SCAN_MINIMUM_FAMILY_QUOTAS,
    public_scan_contract,
    resolve_scan_contract,
    scan_family_resolution,
)
from .deployment_evidence import execution_complete
from .explanation import (
    action_list_response,
    build_scan_execution_explanation,
    capability_list_response,
    coverage_response,
    injection_candidate_gap,
)
from .finding_observations import observed_by_scan_sql
from .manifest_store import PostgresScanManifestStore, ScanManifestStoreError
from .work_manifests import ScanWorkManifestKind, state_changing_body_endpoint_count
from .parity import build_scan_semantic_parity_artifact
try:
    from authenticated_assurance.evaluation import scan_authentication_summary
except ModuleNotFoundError:
    from api.authenticated_assurance.evaluation import scan_authentication_summary


router = APIRouter()


class ScanFamilyPreviewLimits(BaseModel):
    """The advanced ceilings that change which families a preset resolves to."""

    model_config = ConfigDict(extra="forbid")

    # A request or mutation ceiling lowered far enough leaves the active templates out of the
    # standard active set on thorough and deep (scan.contracts.standard_active_template_floors).
    max_http_requests: int | None = Field(default=None, ge=1)
    max_state_changing_requests: int | None = Field(default=None, ge=0)


class ScanFamilyPreviewRequest(BaseModel):
    """Target-independent family and quota resolution used by every Scan client."""

    model_config = ConfigDict(extra="forbid")

    # None resolves exactly as a submission does: standard_active when active
    # testing is allowed, passive otherwise.
    preset: Literal["passive", "standard_active", "custom"] | None = None
    budget_profile: Literal["fast", "balanced", "thorough", "deep"] = "balanced"
    include_families: list[str] = Field(
        default_factory=list, max_length=100,
        description=("Passive recon alone without a preset is exact. Other families are added to the preset (preset; standard_active when active_testing is allowed, "
                     "passive otherwise). To resolve exactly these families and nothing else, set preset to "
                     "\"custom\": {\"preset\": \"custom\", \"include_families\": [\"recon\"]} is recon only."),
    )
    exclude_families: list[str] = Field(default_factory=list, max_length=100)
    active_testing: bool = False
    allow_state_changing_http: bool = False
    network_discovery: bool = False
    subdomain_discovery: bool = False
    execution_topology: Literal["single_worker", "parallel"] = "single_worker"
    # The Scan's lowered ceilings, so the preview resolves exactly as its submission will.
    advanced: ScanFamilyPreviewLimits | None = None
    # The Scan will carry a credential profile (a signed-in preset may add families).
    signed_in: bool = False
    # Optional exact URL path for a single-page anonymous read-only Scan.
    page_path: str | None = None

PUBLIC_SCAN_ACTIONS_SQL = """
    SELECT a.action_id, a.stage, a.ordinal, a.capability_name, a.adapter_name,
           a.adapter_version, a.output_schema, a.action_digest, a.requested_budget,
           a.placement_json, a.dependencies_json, a.required, a.supporting, a.status,
           a.reason_code, a.reservation_id, a.receipt_id, a.receipt_hash,
           a.observation_manifest_id, a.result_digest, a.result_json, a.receipt_json,
           a.backend_name, a.worker_id, a.attempt, a.started_at, a.finished_at,
           r.status AS reservation_status,
           r.hold_applied AS reservation_hold_applied,
           r.requested_json AS reservation_requested,
           r.actual_json AS reservation_actual,
           r.execution_uncertain
      FROM scan_capability_actions a
      LEFT JOIN budget_reservations r ON r.id=a.reservation_id
     WHERE a.scan_id=$1
     ORDER BY a.ordinal
"""

_pool_provider: Callable[[], Any] | None = None


def configure_scan_read_router(pool_provider: Callable[[], Any]) -> None:
    """Bind runtime infrastructure without coupling this router to ``api.py``."""
    global _pool_provider
    _pool_provider = pool_provider


def _pool() -> Any:
    pool = _pool_provider() if _pool_provider is not None else None
    if pool is None:
        raise HTTPException(status_code=503, detail="Database is not ready")
    return pool


def _decode_json_value(value: Any) -> Any:
    if isinstance(value, str):
        text = value.strip()
        if text.startswith("{") or text.startswith("["):
            try:
                return json.loads(text)
            except json.JSONDecodeError:
                return value
    return value


def _json_object(value: Any) -> dict[str, Any]:
    decoded = _decode_json_value(value)
    return dict(decoded) if isinstance(decoded, Mapping) else {}


def public_scan_execution_explanation(
    scan: Mapping[str, Any],
    action_rows: Sequence[Mapping[str, Any]],
    plan_revision: ScanPlanRevision | None = None,
) -> dict[str, Any]:
    """Build the allowlisted public projection shared by detail and read APIs."""
    report = _decode_json_value(scan.get("result"))
    explanation = build_scan_execution_explanation(
        scan_id=str(scan.get("id") or ""),
        scan_status=str(scan.get("status") or "unknown"),
        plan_payload=_json_object(scan.get("scan_action_plan_json")),
        action_rows=tuple(dict(row) for row in action_rows),
        report=report if isinstance(report, Mapping) else {},
        plan_revision=(
            plan_revision.canonical_dict() if plan_revision is not None else None
        ),
        plan_budget_limits=_json_object(scan.get("budget_json")),
    )
    explanation["authentication_assurance"] = scan_authentication_summary(_json_object(scan.get("options")),
        interrupted_action_count=sum(row.get("reason_code") == "authentication_uncertain" or
            _json_object(_json_object(_json_object(row.get("receipt_json")).get("redacted_execution")).get("identity_interruption")).get("reason_code") == "authentication_uncertain"
            for row in action_rows))
    return explanation


async def _load_manifest(
    conn: Any, scan_id: str, reference: Mapping[str, Any], kind: ScanWorkManifestKind,
) -> Any:
    try:
        return await PostgresScanManifestStore().load(
            conn,
            manifest_id=str(reference.get("manifest_id") or ""),
            scan_id=scan_id,
            expected_kind=kind,
            expected_digest=str(reference.get("manifest_digest") or "") or None,
        )
    except ScanManifestStoreError:
        return None


async def explain_injection_candidates(
    conn: Any,
    scan: Mapping[str, Any],
    explanation: dict[str, Any],
) -> None:
    """Say why selected XSS/SQLi families had no candidate, from the executed manifests.

    An empty candidate manifest plans no injection verifier, so without this the explanation
    showed no injection stage and no reason. Manifests are read only in that case; a manifest
    that cannot be read leaves its part unknown rather than guessed.
    """
    coverage = explanation.get("coverage")
    if not isinstance(coverage, dict):
        return
    policy = _json_object(_json_object(scan.get("options")).get("scan_policy"))
    if not {"xss", "sqli"} & {str(item) for item in policy.get("include_families") or ()}:
        return
    # The finalizer's work_manifests come from action arguments, so an empty candidate
    # manifest (which planned no verify action) is named only by the plan revision.
    references: dict[tuple[str, str, str], dict[str, Any]] = {}
    for item in (
        *(coverage.get("work_manifests") or ()),
        *(_json_object(explanation.get("plan_revision")).get("work_manifest_references") or ()),
    ):
        if isinstance(item, Mapping):
            key = (str(item.get("kind") or ""), str(item.get("manifest_id") or ""),
                   str(item.get("manifest_digest") or ""))
            references.setdefault(key, dict(item))
    candidate_refs = [
        item for item in references.values()
        if item.get("kind") == "candidate" and item.get("status") != "cancelled"
    ]
    if not candidate_refs or any(int(item.get("entry_count") or 0) > 0 for item in candidate_refs):
        return
    scan_id = str(scan.get("id") or "")
    candidate_manifests = []
    for reference in candidate_refs:
        manifest = await _load_manifest(conn, scan_id, reference, ScanWorkManifestKind.CANDIDATE)
        candidate_manifests.append({
            "entry_count": 0,
            "status": reference.get("status"),
            "reason_code": manifest.reason_code if manifest is not None else None,
        })
    withheld: int | None = None
    if not policy.get("allow_state_changing_http"):
        withheld = 0
        for reference in references.values():
            if reference.get("kind") != "endpoint":
                continue
            manifest = await _load_manifest(conn, scan_id, reference, ScanWorkManifestKind.ENDPOINT)
            if manifest is None:
                withheld = None
                break
            withheld += state_changing_body_endpoint_count(manifest)
    coverage["injection_candidates"] = injection_candidate_gap(
        scan_policy=policy,
        candidate_manifests=candidate_manifests,
        withheld_body_endpoints=withheld,
    )


async def load_public_scan_execution_explanation(
    conn: Any,
    scan_id: str,
) -> dict[str, Any]:
    try:
        parsed_scan_id = uuid.UUID(str(scan_id))
    except (TypeError, ValueError, AttributeError) as exc:
        raise HTTPException(status_code=404, detail="Scan not found") from exc
    scan = await conn.fetchrow(
        """SELECT id, status, result, options, budget_json, scan_action_plan_json,
                  scan_action_plan_digest, scan_action_plan_schema
             FROM scans WHERE id=$1""",
        parsed_scan_id,
    )
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    action_rows = await conn.fetch(PUBLIC_SCAN_ACTIONS_SQL, parsed_scan_id)
    try:
        plan_revision = await PostgresScanActionStore().load_plan_revision(
            conn, scan_id=str(parsed_scan_id),
        )
    except Exception as exc:
        raise HTTPException(
            status_code=409,
            detail=f"Scan plan revision is invalid: {exc}",
        ) from exc
    explanation = public_scan_execution_explanation(scan, action_rows, plan_revision)
    await explain_injection_candidates(conn, scan, explanation)
    return explanation


@router.get("/scan/contracts")
async def get_scan_public_contract():
    """Expose the canonical Scan vocabulary consumed by UI and CLI clients."""
    return public_scan_contract()


@router.post("/scan/contracts/preview")
async def preview_scan_contract(request: ScanFamilyPreviewRequest):
    """Resolve the exact immutable family set before a Scan is submitted."""
    try:
        contract = resolve_scan_contract(
            budget_profile=request.budget_profile,
            policy={
                "preset": request.preset,
                "active_testing": request.active_testing,
                "allow_state_changing_http": request.allow_state_changing_http,
                "network_discovery": request.network_discovery,
                "subdomain_discovery": request.subdomain_discovery,
                "include_families": request.include_families,
                "exclude_families": request.exclude_families,
                **({"page_path": request.page_path} if request.page_path is not None else {}),
            },
            advanced=(
                request.advanced.model_dump(exclude_none=True) if request.advanced else None
            ),
            # Preview cannot validate a target-bound receipt. Preserve permission
            # resolution without granting executable receipt authority.
            approval_receipt_id=(
                "preview-only" if request.allow_state_changing_http or request.network_discovery else None
            ),
            signed_in=request.signed_in,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    resolved = list(contract.execution_plan.resolved_families)
    single_page = bool(contract.policy.page_path)
    prerequisites = ["http.request"]
    if "recon" in resolved and not single_page:
        prerequisites.extend(["web.probe", "web.crawl"])
    return {
        "preset": contract.execution_plan.family_preset,
        # How include_families resolved: exact under `custom`, otherwise added to the preset.
        **scan_family_resolution(contract),
        "requested_families": list(contract.execution_plan.requested_families),
        "resolved_families": resolved,
        "derived_prerequisites": list(dict.fromkeys(prerequisites)),
        "active_permissions": {
            "active_testing": contract.policy.active_testing,
            "state_changing_http": contract.policy.allow_state_changing_http,
            "network_discovery": contract.policy.network_discovery,
        },
        "minimum_family_quotas": {
            family: SCAN_MINIMUM_FAMILY_QUOTAS[contract.budget_profile][family]
            for family in resolved
            if family in SCAN_MINIMUM_FAMILY_QUOTAS[contract.budget_profile]
        },
        "execution_topology": "single_worker" if single_page else request.execution_topology,
        "ai_used": False,
    }


@router.get("/scans/{scan_id}/actions")
async def get_scan_actions(scan_id: str):
    """Explain the immutable stage/action timeline without private inputs."""
    async with _pool().acquire() as conn:
        explanation = await load_public_scan_execution_explanation(conn, scan_id)
    return action_list_response(explanation)


@router.get("/scans/{scan_id}/capabilities")
async def get_scan_capabilities(scan_id: str):
    """Summarize planned and executed capability coverage for one Scan."""
    async with _pool().acquire() as conn:
        explanation = await load_public_scan_execution_explanation(conn, scan_id)
    return capability_list_response(explanation)


@router.get("/scans/{scan_id}/coverage")
async def get_scan_coverage(scan_id: str):
    """Explain coverage gaps, grade reliability, and transport parity."""
    async with _pool().acquire() as conn:
        explanation = await load_public_scan_execution_explanation(conn, scan_id)
    return coverage_response(explanation)


@router.get("/scans/{scan_id}/parity-artifact")
async def get_scan_parity_artifact(scan_id: str):
    """Return a content-free semantic artifact for placement certification."""
    try:
        parsed_scan_id = uuid.UUID(str(scan_id))
    except (TypeError, ValueError, AttributeError) as exc:
        raise HTTPException(status_code=404, detail="Scan not found") from exc
    async with _pool().acquire() as conn:
        explanation = await load_public_scan_execution_explanation(conn, scan_id)
        findings = await conn.fetch(
            """
            SELECT fingerprint, tool, url, title
              FROM findings
             WHERE scan_id=$1
             ORDER BY fingerprint, id
            """,
            parsed_scan_id,
        )
    return build_scan_semantic_parity_artifact(
        explanation,
        tuple(dict(row) for row in findings),
    )


@router.get("/scans/{scan_id}/sarif")
async def get_scan_sarif(scan_id: str):
    """Export one Scan's redacted findings as SARIF 2.1.0 JSON."""
    from fastapi.responses import Response

    try:
        from scanner_tools.sarif_output import convert_to_sarif
    except ModuleNotFoundError:
        from scanner.scanner_tools.sarif_output import convert_to_sarif
    try:
        from runtime.public_secrecy import PublicSecrecy
    except ModuleNotFoundError:
        from api.runtime.public_secrecy import PublicSecrecy

    try:
        parsed_scan_id = uuid.UUID(str(scan_id))
    except (TypeError, ValueError, AttributeError) as exc:
        raise HTTPException(status_code=404, detail="Scan not found") from exc

    async with _pool().acquire() as conn:
        scan_row = await conn.fetchrow(
            """
            SELECT id, target_url, status, current_phase, coverage_status, run_kind,
                   completed_at, score, grade, assurance_score, findings_count, result
              FROM scans
             WHERE id=$1
            """,
            parsed_scan_id,
        )
        if not scan_row:
            raise HTTPException(status_code=404, detail="Scan not found")
        if scan_row["status"] not in {"completed", "failed", "cancelled", "partial", "timed_out"}:
            raise HTTPException(status_code=409, detail="SARIF is available after the scan finishes")
        raw_result = _decode_json_value(scan_row["result"])
        result_dict = raw_result if isinstance(raw_result, Mapping) else {}
        result_findings = result_dict.get("findings")
        # An empty snapshot is authoritative. For older scans membership is
        # stable across rescans, but the details on a finding can change.
        snapshot = isinstance(result_findings, list)
        finding_rows = []
        if not snapshot:
            finding_rows = await conn.fetch(
                f"""
                SELECT id, tool, severity, title, description, url,
                       cwe, owasp, cvss_score, evidence, fingerprint,
                       last_verification_verdict, last_verification_confidence
                  FROM findings
                 WHERE {observed_by_scan_sql("id", "$1")}
                 ORDER BY id
                """,
                parsed_scan_id,
            )

    secrecy = PublicSecrecy()
    findings: list[dict[str, Any]] = []
    if snapshot:
        for item in result_findings:
            if isinstance(item, Mapping):
                findings.append(secrecy.value(dict(item)))
    else:
        for row in finding_rows:
            item = dict(row)
            item["id"] = str(item.get("id") or "")
            item["evidence"] = _decode_json_value(item.get("evidence"))
            if item.get("cvss_score") is not None:
                item["cvss_score"] = float(item["cvss_score"])
            if item.get("last_verification_verdict") in {"exploited", "confirmed"}:
                item["verified"] = True
            if item.get("last_verification_confidence") is not None:
                item["confidence"] = float(item["last_verification_confidence"])
            findings.append(secrecy.value(item))

    completed_at = scan_row["completed_at"]
    nested_result = (
        dict(result_dict.get("result"))
        if isinstance(result_dict.get("result"), Mapping)
        else {}
    )
    if scan_row["score"] is not None and "score" not in nested_result:
        nested_result["score"] = scan_row["score"]
    if scan_row["grade"] is not None and "grade" not in nested_result:
        nested_result["grade"] = scan_row["grade"]
    if scan_row["assurance_score"] is not None and "assurance_score" not in nested_result:
        nested_result["assurance_score"] = scan_row["assurance_score"]

    # An unavailable or truncated history is still useful, but cannot certify
    # success. Preserve the actual execution status and identify the fallback.
    expected = len(result_findings) if snapshot else max(1, int(scan_row.get("findings_count") or 0))
    findings_complete = len(findings) >= expected
    is_ai = result_dict.get("ai_gate") or str(scan_row.get("run_kind") or "").startswith("ai_")
    product = "ai_gate" if is_ai else "dast"
    if result_dict.get("device_posture") or scan_row.get("run_kind") == "device_posture":
        product = "device_posture"
    complete = findings_complete and execution_complete(
        scan_row, {**result_dict, "findings": findings}, product,
    )
    report_payload: dict[str, Any] = {
        "scan_id": str(parsed_scan_id),
        "target_url": secrecy.text(str(scan_row["target_url"] or "")),
        "status": scan_row["status"],
        "execution_complete": complete,
        "findings_source": "snapshot" if snapshot else "finding_scan_observations",
        "findings_complete": findings_complete,
        "completed_at": completed_at.isoformat() if hasattr(completed_at, "isoformat") else completed_at,
        "scan_metadata": {
            **(result_dict.get("scan_metadata") if isinstance(result_dict.get("scan_metadata"), Mapping) else {}),
            "scan_id": str(parsed_scan_id),
        },
        "result": nested_result,
        "findings": findings,
    }
    sarif_doc = convert_to_sarif(report_payload)
    return Response(
        content=json.dumps(sarif_doc, indent=2, default=str),
        media_type="application/sarif+json",
        headers={
            "Content-Disposition": f'attachment; filename="shakerscan-{parsed_scan_id}.sarif"',
        },
    )


__all__ = [
    "PUBLIC_SCAN_ACTIONS_SQL",
    "configure_scan_read_router",
    "get_scan_actions",
    "get_scan_capabilities",
    "get_scan_coverage",
    "get_scan_parity_artifact",
    "get_scan_public_contract",
    "get_scan_sarif",
    "preview_scan_contract",
    "load_public_scan_execution_explanation",
    "public_scan_execution_explanation",
    "router",
]
