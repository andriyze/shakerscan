"""Hunt interaction routes.

Extracted verbatim from the api.py monolith. Covers the per-run agent surface:
bounded context queries, semantic capability invocation, explicit confirmation
of an immutable SSH plan, evidence-backed candidate creation, and the handoff to
the deterministic verifier.

The agent never sees secrets and never supplies raw argv. Scope, approval,
multidimensional budgets, capability execution, evidence provenance, and
deterministic proof promotion all stay server-enforced, so the collaborators
that own those decisions are injected by the composition root rather than
re-implemented here.
"""

from __future__ import annotations

import asyncio
import copy
import math
import os
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
import sys
from typing import Any, Callable, Literal, Mapping, Optional, Sequence
import uuid

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, model_validator

try:
    from capabilities.browser_login_worker import prepare_hunt_browser_action
except ModuleNotFoundError:
    from ..capabilities.browser_login_worker import prepare_hunt_browser_action
from .run_service import agent_tools
try:
    from runtime.hunt_http_contract import require_http_request_authority, redact_http_request_body
except ModuleNotFoundError:
    from ..runtime.hunt_http_contract import require_http_request_authority, redact_http_request_body
from .worker_accounting import worker_replay_settlement_matches
from .boundary_context import BoundaryContextError, inspect_candidate_boundary_context
from .candidate_evidence import (
    CandidateEvidenceError, evidence_principals, record_evidence_principals, resolve_candidate_evidence,
)
from . import injection_proof
from .candidate_verification_preflight import (
    STATE_CHANGING_VERIFY_FAMILIES,
    CandidateVerificationRefused,
    verification_service_origin,
    web_candidate_preflight,
)
from .action_replay import execution_started_from_budget, replay_observations
from .candidate_bytes import correction_bytes, require_candidate_room, sighting_bytes
from .distinct_accounting import distinct_charge
from .port_accounting import (
    distinct_port_charge, record_attempted_pairs, tls_attempted_pairs, tls_pair, tls_port_usage,
)
from .boundary_handoff import compile_candidate_boundary_handoff
from .boundary_discovery import discover_hunt_boundaries
from .knowledge import KnowledgeQueryError, MAX_QUERY_ROWS, query_knowledge_page
from .verification_budget import record_budget_shortage, verification_traffic_charge, web_candidate_budget
from . import finding_actions as _hunt_finding_actions
from .asset_actions import NAMES as ASSET_ACTION_NAMES
from .cancellation import (
    HuntCancellationWatch,
    record_cancellable_job_durable,
)
from .settlement import (
    blocked_actual_charges as _hunt_blocked_actual,
    capability_charge_basis,
    refund_verification,
    unstarted_refusal_charges,
)
from .verification_refusal import VerificationRefused, raise_returned_refusal, refused_before_traffic
from .dispatch_authority import GrantedDestinationRecheck, granted_destination_recheck
from .concurrent_verification import verification_start_by, verify_after_concurrent_verifier
from .finding_verifications import attribute_verified_finding
from .credential_uses import HuntCredentialRefusal, admit_action_credentials, record_credential_uses
from .permission_admission import (
    MAX_ADMISSION_ATTEMPTS, budget_refusal, close_parked_action, parked_outcome, permission_required,
    record_grant_use, settle_refusal, verification_budget_refusal,
)
from .permission_reasons import HuntRefusal, from_credential_refusal
from .permission_subjects import (
    approval_required_refusal, capability_refusal, destination_refusal, http_authority_refusal,
    preflight_reason_code, replay_authority_refusal, scanner_destination_refusal,
)
from .verification_credentials import HuntCredentialScope, hunt_credential_scope
from .device_policy import DeviceHuntPolicyState
from .device_traffic import reserve_device_traffic, require_device_admission, settle_device_traffic
from .sqli_target import sqli_injection_point_refusal
from .scanner_identity import scanner_admission
from .agent_job_concurrency import lane_queue, live_agent_tool_workers, require_long_action_slot
from .engine_context import is_engine_work
from .service_binding import (
    ARTIFACT_READ_CAPABILITIES, artifact_origin_required, collection_uses_service_origin,
    service_origin_changed,
)
from .target_binding import web_hunt_target
from .artifact_identity import artifact_read_identity
from .request_verify_admission import request_verify_admission
from .capability_reservations import hunt_capability_action_digest, hunt_capability_lease_seconds, terminalize_hunt_capability
from .capability_executor import CapabilityExecutionContext, CapabilityExecutor
from .action_service import HUNT_ACTION_SERVICE, HuntActionInputError, HuntActionNotFound
from .action_dispatcher import HUNT_ACTION_DISPATCHER, HuntActionRequest, HuntActionResult, RegisteredHuntAdapterFactory, worker_result_errors
try:
    from action_scope import _decode_json_value
    from ai_gate.targets.widget_playwright import logger
    from api_utils import _json_safe_row, _optional_uuid, _uuid_or_400, utc_now_iso
    from capabilities.browser import BrowserCapabilityInputError, browser_capability_adapter
    from capabilities.inline import ControlPlaneExecutionAdapter, DeviceExecutionAdapter, TlsInspectionExecutionAdapter
    from capabilities.network import CapabilityInputError, network_capability_adapter
    from capabilities.tls import inspect_tls_origin
    from capabilities.http import granted_destination, resolve_hunt_http_origin
    from http_experiment import MAX_REDIRECT_HOPS
    from runtime.budget_reservations import DurableBudgetReservation
    from runtime.budgets import BudgetExceeded, reconcile_budget_snapshot, reserve_budget_snapshot
    from runtime.credential_refs import (
        CredentialReferenceError, select_hunt_principal_reference,
        select_hunt_session_principal_reference, select_hunt_immediate_principal_reference,
    )
    from runtime.capability_registry import (
        HUNT_CAPABILITY_IDEMPOTENCY_MIN_LENGTH,
        HUNT_CAPABILITY_IDEMPOTENCY_MAX_LENGTH,
        HUNT_CAPABILITY_IDEMPOTENCY_PATTERN,
    )
    from runtime.models import ScanPolicy, TargetBinding
    from runtime.request_collection_store import RequestCollectionContractError, RequestCollectionSelection
    from runtime.reservation_store import PostgresBudgetReservationStore
    from arsenal_routes import router as _arsenal_routes
    from devices import router as _devices
    from devices.router import DeviceAgentShellConfirmRequest
except ModuleNotFoundError:  # package import in host-side tests
    from ..action_scope import _decode_json_value
    from ..ai_gate.targets.widget_playwright import logger
    from ..api_utils import _json_safe_row, _optional_uuid, _uuid_or_400, utc_now_iso
    from ..capabilities.browser import BrowserCapabilityInputError, browser_capability_adapter
    from ..capabilities.inline import ControlPlaneExecutionAdapter, DeviceExecutionAdapter, TlsInspectionExecutionAdapter
    from ..capabilities.network import CapabilityInputError, network_capability_adapter
    from ..capabilities.tls import inspect_tls_origin
    from ..capabilities.http import granted_destination, resolve_hunt_http_origin
    from ..http_experiment import MAX_REDIRECT_HOPS
    from ..runtime.budget_reservations import DurableBudgetReservation
    from ..runtime.budgets import BudgetExceeded, reconcile_budget_snapshot, reserve_budget_snapshot
    from ..runtime.credential_refs import (
        CredentialReferenceError, select_hunt_principal_reference,
        select_hunt_session_principal_reference, select_hunt_immediate_principal_reference,
    )
    from ..runtime.capability_registry import (
        HUNT_CAPABILITY_IDEMPOTENCY_MIN_LENGTH,
        HUNT_CAPABILITY_IDEMPOTENCY_MAX_LENGTH,
        HUNT_CAPABILITY_IDEMPOTENCY_PATTERN,
    )
    from ..runtime.models import ScanPolicy, TargetBinding
    from ..runtime.request_collection_store import RequestCollectionContractError, RequestCollectionSelection
    from ..runtime.reservation_store import PostgresBudgetReservationStore
    from ..arsenal_routes import router as _arsenal_routes
    from ..devices import router as _devices
    from ..devices.router import DeviceAgentShellConfirmRequest

try:
    import device_agent
    import family_proof
    import investigation_candidates
    from request_collection_api import (
        select_request_collection_index_rows as _select_request_collection_index_rows,
    )
    from scanner_tools import device_shell
    from scanner_tools.request_collections import RequestSelector
except ModuleNotFoundError:  # package import in host-side tests
    from .. import device_agent, family_proof, investigation_candidates
    from ..request_collection_api import (
        select_request_collection_index_rows as _select_request_collection_index_rows,
    )
    from scanner.scanner_tools import device_shell
    from scanner.scanner_tools.request_collections import RequestSelector

from .action_service import HuntActionLifecycle
from .run_service import hunt_run_or_404 as _hunt_run_or_404, public_hunt_run as _hunt_public


router = APIRouter()

_pool_provider: Callable[[], Any] | None = None
_deps: dict[str, Callable[..., Any]] = {}


_AGENT_TOOL_MAX_QUERY_ROWS = MAX_QUERY_ROWS


def _hunt_budget_accounting(
    reserved: Mapping[str, Any],
    actual: Mapping[str, Any],
    used_after_reconciliation: Mapping[str, Any],
    *,
    charge_basis: str = "capability_reported_settlement",
    settlement_status: str,
    reservation_id: str | None,
) -> dict[str, Any]:
    """Publish exact settlement semantics without conflating holds and charges."""

    normalized_reserved = {
        str(key): max(0, int(value)) for key, value in reserved.items()
    }
    normalized_actual = {
        str(key): max(0, int(value)) for key, value in actual.items()
    }
    accounting = {
        "schema_version": "hunt-budget-settlement/v1",
        "charge_basis": charge_basis,
        "settlement_status": settlement_status,
        "reservation_id": reservation_id,
        "reserved": normalized_reserved,
        "actual": normalized_actual,
        "overspent": {
            key: int(normalized_actual.get(key) or 0) - amount
            for key, amount in normalized_reserved.items()
            if int(normalized_actual.get(key) or 0) > amount
        },
        "used_after_reconciliation": {
            str(key): max(0, int(value))
            for key, value in used_after_reconciliation.items()
        },
    }
    if settlement_status == "succeeded":
        accounting["released"] = {
            key: amount - int(normalized_actual.get(key) or 0)
            for key, amount in normalized_reserved.items()
            if amount >= int(normalized_actual.get(key) or 0)
        }
    return accounting


def configure_hunt_interaction_router(
    pool_provider: Callable[[], Any], **collaborators: Callable[..., Any]
) -> None:
    """Bind the pool and the collaborators this domain needs."""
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


def _get(name: str) -> Any:
    """Resolve an injected collaborator that still lives in the composition root."""
    return _dep(name)()



async def _validate_approval_receipt_for_action(*a: Any, **k: Any) -> Any:
    return await _get("_validate_approval_receipt_for_action")(*a, **k)


async def _verify_suspected_finding_workflow(*a: Any, **k: Any) -> Any:
    return await _get("_verify_suspected_finding_workflow")(*a, **k)


def enqueue_job(*a: Any, **k: Any) -> Any:
    return _get("enqueue_job")(*a, **k)


def get_redis(*a: Any, **k: Any) -> Any:
    return _get("get_redis")(*a, **k)


__all__ = ["configure_hunt_interaction_router", "router"]
class HuntQueryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # hypotheses / graph_nodes / graph_edges were implemented in the knowledge base but missing
    # from this Literal, so a Hunt could never ask for them: the lead backlog from earlier runs and
    # the persisted application graph (routes, objects, principals and their auth-boundary edges)
    # were unreachable exactly where they are most useful.
    kind: Literal[
        "summary", "endpoints", "findings", "principals", "services", "scans",
        "collections", "candidates", "notes", "receipts", "hypotheses",
        "graph_nodes", "graph_edges",
        # Opt-in grouped frontier: the same inventory collapsed into route templates, so the
        # first page is not dominated by repeated samples of one handler. "endpoints" is
        # unchanged for callers that want raw samples.
        "endpoint_groups", "service_intelligence",
        # Attributed interpretations, and negative results (recorded ones plus those the server's
        # own records establish).
        "interpretations", "negative_results",
        # What changed since a point (filter.since), with the interpretations it affects.
        "changes",
        # Continue after the latest release (filter.since, default release): what changed, what is
        # known and needs re-testing, and the next experiments ranked within this Hunt's authority.
        "continue",
        # What any Hunt already ran against this target, grouped by capability, method, route
        # template and principal (filter: path_contains, method, capability, by).
        "attempts",
        # Archived HTTP calls to this target across its Scans and Hunts, as references and masked
        # call metadata (filter: path_contains, method, status_code, status_class, capability,
        # plane, principal_slot, by).
        "traffic",
        # Redacted response headers and bounded body excerpt for one archived transaction
        # (filter: transaction_id).
        "traffic_body",
        # The application graph's auth boundaries by the state of the authorization coverage on
        # their route across this target's Hunts, untested first (filter: coverage, path_contains).
        "coverage_gaps",
        # What changed for this Hunt since filter.after (its settled actions, decided permission
        # requests, moved leads); filter.wait_seconds holds the read until something does.
        "activity",
        # This web Hunt's open coverage: discovery steps, known endpoints and the test classes not
        # yet run on them, untested first (filter: class; cursor: the next offset).
        "coverage",
    ] = "summary"
    filter: dict[str, Any] = Field(default_factory=dict)
    limit: int = Field(default=100, ge=1, le=500)
    cursor: str | None = Field(default=None, max_length=2048)


# Recording a candidate sends no target traffic and draws only on the candidate budget. A Hunt
# stopped because another dimension ran out must still be able to record the leads its gathered
# evidence supports; completed, cancelled and failed Hunts stay closed.
CANDIDATE_RECORDING_STATUSES = frozenset({"active", "awaiting_planner", "budget_exhausted"})


def _require_candidate_writable_hunt(run: Mapping[str, Any]) -> None:
    """Refuse a candidate write once the Hunt is finished (audit Low (a)).

    Finishing a budget_exhausted Hunt keeps its status and sets completed_at, so the status
    alone does not say the Hunt is finished. The caller holds the Hunt row lock; finish and
    cancel set completed_at under the same lock, so a write either lands before them or is
    refused here. Same rule as the coverage ledger.
    """
    status = str(run["status"] or "")
    finished = run.get("completed_at") is not None
    if finished or status not in CANDIDATE_RECORDING_STATUSES:
        state = f"{status} and finished" if finished and status == "budget_exhausted" else status
        raise HTTPException(status_code=409, detail=(
            f"Hunt is {state}; candidates can be recorded or changed only while a Hunt is "
            "unfinished (active, awaiting_planner, or budget_exhausted before finish). A "
            "finished or cancelled Hunt keeps its candidates read-only."
        ))


def _require_unquarantined_hunt(run: Any) -> None:
    """A Hunt whose entries an operator retracted records no more candidate text."""
    from .interpretations import QUARANTINE_MESSAGE, notes_quarantined
    if notes_quarantined(dict(run).get("notes")):
        raise HTTPException(status_code=403, detail={"error": "hunt_entries_retracted",
                                                     "reason_code": "hunt_entries_retracted",
                                                     "message": QUARANTINE_MESSAGE})


class HuntCandidateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    family: str = Field(min_length=1, max_length=80)
    locus: dict[str, Any] = Field(default_factory=dict)
    title: str = Field(min_length=1, max_length=300)
    claim: str = Field(min_length=1, max_length=8000)
    severity: Literal["critical", "high", "medium", "low", "info"] = "info"
    evidence_refs: list[str] = Field(min_length=1, max_length=100)
    verifier_contract_id: Optional[str] = Field(default=None, max_length=160)

    @model_validator(mode="after")
    def validate_locus(self):
        if "ai_boundary_context" in self.locus and not isinstance(
            self.locus["ai_boundary_context"], dict
        ):
            raise ValueError("ai_boundary_context must be a JSON object")
        # Use the storage normalizer's bounds; malformed new input receives
        # a validation response rather than an internal error after mutation.
        investigation_candidates.canonical_locus(self.locus)
        return self


class HuntBoundaryPrincipal(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: str = Field(min_length=1, max_length=160)
    subject: str = Field(min_length=1, max_length=160)
    tenant: str = Field(min_length=1, max_length=160)
    resource_id: str = Field(min_length=1, max_length=160)


class HuntBoundaryHandoffRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    owner: HuntBoundaryPrincipal
    attacker: HuntBoundaryPrincipal
    expected_rule: str | None = Field(default=None, min_length=1, max_length=1000)


class HuntCandidateUpdateRequest(BaseModel):
    """Editable candidate metadata; identity and proof-owned fields are absent by design."""

    model_config = ConfigDict(extra="forbid")
    title: Optional[str] = Field(default=None, min_length=1, max_length=300)
    claim: Optional[str] = Field(default=None, min_length=1, max_length=8000)
    severity: Optional[
        Literal["critical", "high", "medium", "low", "info"]
    ] = None
    evidence_refs: Optional[list[str]] = Field(
        default=None, min_length=1, max_length=100,
    )
    verifier_contract_id: Optional[str] = Field(default=None, max_length=160)

    @model_validator(mode="after")
    def require_change(self):
        if not self.model_fields_set:
            raise ValueError("Candidate update must change at least one field")
        for field_name in ("title", "claim", "severity", "evidence_refs"):
            if field_name in self.model_fields_set and getattr(self, field_name) is None:
                raise ValueError(f"{field_name} cannot be null")
        return self


@router.post("/hunts/{hunt_id}/query")
async def query_hunt(hunt_id: str, request: HuntQueryRequest):
    if request.kind == "activity":
        return await _hunt_activity(hunt_id, request)
    if request.kind == "coverage":
        return await _hunt_coverage_query(hunt_id, request)
    async with _pool().acquire() as conn:
        run = await _hunt_run_or_404(conn, hunt_id)
        if request.kind == "summary":
            from .briefing import with_live_briefing
            public = await with_live_briefing(conn, _hunt_public(run), run)
            return {"hunt_id": hunt_id, "kind": "summary", "count": 0, "rows": [],
                    "briefing": public.get("briefing"),
                    "context": public.get("context_pack"),
                    "has_more": False, "next_cursor": None}
        if request.kind == "hypotheses":
            # Leads that verified findings opened since the last read (also those a worker proved).
            from .followup_leads import produce_quietly
            await produce_quietly(conn, run["device_target_id"] or run["target_id"])
        try:
            result = await query_knowledge_page(
                conn, target_id=run["device_target_id"] or run["target_id"],
                device=bool(run["device_target_id"]), kind=request.kind,
                filters=request.filter, limit=request.limit, cursor=request.cursor,
                current_hunt_id=hunt_id, render_service_row=_render_query_row,
            )
        except KnowledgeQueryError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    if request.kind != "service_intelligence":
        result["rows"] = [_render_query_row(row) for row in result["rows"]]
    if request.kind in {"changes", "continue"}:
        result = _arsenal_routes._redact_agent_payload(_json_safe_row(result))
    return {"hunt_id": hunt_id, **result}


def _render_query_row(row):
    return _arsenal_routes._redact_agent_payload(_json_safe_row(row))


async def _hunt_coverage_query(hunt_id: str, request: HuntQueryRequest) -> dict[str, Any]:
    """query kind=coverage: one page of the Hunt's open coverage (``coverage_map``)."""
    from .coverage_map import coverage_page, load_coverage
    unknown = sorted(set(request.filter) - {"class"})
    if unknown:
        raise HTTPException(status_code=422, detail=f"coverage takes filter.class only, not {unknown}")
    try:
        offset = int(request.cursor or 0)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="coverage cursor is the next offset") from exc
    async with _pool().acquire() as conn:
        run = await _hunt_run_or_404(conn, hunt_id)
        report = await load_coverage(conn, dict(run))
    if report is None:
        raise HTTPException(status_code=409, detail="coverage is reported for web and API Hunts")
    page = coverage_page(report, limit=min(request.limit, 200), offset=offset,
                         class_filter=str(request.filter.get("class") or "") or None)
    rows = page.pop("open")
    return {"hunt_id": hunt_id, "kind": "coverage", "count": len(rows), "rows": rows,
            "has_more": page.pop("has_more"), "next_cursor": (
                str(page["next_offset"]) if page.get("next_offset") is not None else None),
            "coverage": page}


# Open coverage rides on every capability answer of a web Hunt; one read per Hunt per this many
# seconds at most, so a burst of calls does not re-read it each time.
_COVERAGE_HINT_SECONDS = 10.0
_coverage_hints: dict[str, tuple[float, dict[str, Any]]] = {}


async def _with_open_coverage(hunt_id: str, result: Any) -> Any:
    """Add ``open_coverage`` (compact) to a capability answer; never fails the call."""
    if not isinstance(result, dict):
        return result
    try:
        from .coverage_map import COVERAGE_TARGET_KINDS, compact_open_coverage, load_coverage
        now = asyncio.get_running_loop().time()
        cached = _coverage_hints.get(hunt_id)
        if cached is None or now - cached[0] > _COVERAGE_HINT_SECONDS:
            async with _pool().acquire() as conn:
                run = await _hunt_run_or_404(conn, hunt_id)
                if str(run["target_kind"] or "") not in COVERAGE_TARGET_KINDS:
                    return result
                report = await load_coverage(conn, dict(run))
            if report is None:
                return result
            if len(_coverage_hints) > 512:
                _coverage_hints.clear()
            cached = (now, compact_open_coverage(report, hunt_id))
            _coverage_hints[hunt_id] = cached
        return {**result, "open_coverage": cached[1]}
    except Exception as exc:  # noqa: BLE001 - guidance never breaks a capability answer
        print(f"[hunt] open coverage unavailable: {type(exc).__name__}", file=sys.stderr, flush=True)
        return result


async def _hunt_activity(hunt_id: str, request: HuntQueryRequest) -> dict[str, Any]:
    """query kind=activity: one read, or a bounded wait that holds no connection between looks."""
    from .activity import ActivityQueryError, activity_since, parse_filters
    from .permission_grants import hunt_finished
    try:
        after, wait_seconds, action_id = parse_filters(request.filter)
    except ActivityQueryError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if request.cursor is not None:
        raise HTTPException(status_code=422, detail="activity takes its cursor as filter.after")
    deadline = asyncio.get_running_loop().time() + wait_seconds
    while True:
        async with _pool().acquire() as conn:
            run = await _hunt_run_or_404(conn, hunt_id)
            try:
                report = await activity_since(conn, run, after, action_id=action_id)
            except ActivityQueryError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
        # A Hunt that ended has nothing left to wait for.
        ended = hunt_finished(run)
        if after is None and wait_seconds and not ended:
            after = report["cursor"]  # waiting without a cursor: the first read was the baseline
        elif report["changed"] or ended or asyncio.get_running_loop().time() >= deadline:
            return {"hunt_id": hunt_id, **report, "waited": wait_seconds > 0,
                    "hunt_status": run.get("status"), "hunt_finished": ended}
        await asyncio.sleep(0.5)


@router.post("/hunts/{hunt_id}/capabilities/{capability_name:path}")
async def execute_hunt_capability(
    hunt_id: str, capability_name: str, request: HuntCapabilityRequest,
):
    name = str(capability_name or "").strip().lower()
    # State before schema: a call on a finished Hunt is refused for that reason, whatever its
    # input. Only an idempotent replay of an action the Hunt already recorded stays answerable.
    await _require_executable_hunt_or_recorded_action(hunt_id, request.idempotency_key, capability_name=name)
    try:
        result = await HUNT_ACTION_SERVICE.execute(
            name,
            request.input,
            lambda lifecycle: _execute_hunt_capability_lifecycle(
                hunt_id, name, request, lifecycle,
            ),
        )
        if str(request.idempotency_key).startswith("auto-discovery:"):
            return result
        return await _with_open_coverage(hunt_id, result)
    except HuntActionNotFound as exc:
        # D45: a hard limit with its code from the closed list, never a request.
        shown = "".join(char for char in name[:128] if char.isprintable())
        raise HuntRefusal(
            "capability_unregistered",
            f"{shown} is not a registered Hunt capability; use a name from this Hunt's "
            "capability manifest.",
        ) from exc
    except HuntActionInputError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


async def _expire_due_shell_plan(conn: Any, hunt_id: str, plan_uuid: uuid.UUID) -> bool:
    """Record a proposed SSH plan whose time has passed as ``expired``, in a transaction of its
    own, and say whether it did. The confirmation refuses such a plan with a 409; a write made
    in the same transaction as that refusal is rolled back, so the expiry is committed first."""
    async with conn.transaction():
        try:
            run = await _hunt_run_or_404(conn, hunt_id, for_update=True)
        except HTTPException:
            return False  # the confirmation itself answers a missing Hunt
        context = _hunt_json(run["context_pack"], {})
        runtime = context.get("device_runtime")
        plans = runtime.get("shell_plans") if isinstance(runtime, Mapping) else None
        if not isinstance(plans, list):
            return False
        now = datetime.now(timezone.utc)
        for index, plan in enumerate(plans):
            if not isinstance(plan, Mapping) or str(plan.get("plan_id")) != str(plan_uuid):
                continue
            if plan.get("status") != "proposed":
                return False
            try:
                expires_at = datetime.fromisoformat(str(plan["expires_at"]).replace("Z", "+00:00"))
            except (KeyError, TypeError, ValueError):
                return False  # the confirmation refuses an invalid expiry itself
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if expires_at > now:
                return False
            updated = [*plans]
            updated[index] = {**plan, "status": "expired"}
            await conn.execute(
                "UPDATE hunt_runs SET context_pack=$2, updated_at=NOW() WHERE id=$1",
                run["id"],
                json.dumps({**context, "device_runtime": {**runtime, "shell_plans": updated}}, default=str),
            )
            return True
    return False



@router.post("/hunts/{hunt_id}/shell-plans/{plan_id}/confirm")
async def confirm_hunt_shell_plan(
    hunt_id: str, plan_id: str, request: DeviceAgentShellConfirmRequest,
):
    """Confirm one immutable device SSH plan owned by the unified Hunt runtime."""
    if not request.confirm_exact_commands or not request.confirm_remote_device_effects:
        raise HTTPException(
            status_code=409,
            detail="Confirm both the exact commands and their possible effects on the remote device",
        )
    capability_name = "device.ssh.execute_confirmed"
    spec = agent_tools.CAPABILITY_REGISTRY.require(capability_name)
    plan_uuid = _devices._device_uuid(plan_id, "SSH shell plan")
    queue_token = str(uuid.uuid4())
    action_id = uuid.uuid4()
    charges = {key: int(value) for key, value in spec.budget_cost.items()}
    if charges.get("device_fragility_points") != int(
        device_agent.CONFIRMED_SHELL_FRAGILITY_COST
    ):
        raise RuntimeError("Confirmed SSH fragility contract drifted from the registry")
    durable_store = PostgresBudgetReservationStore()
    durable_worker_id = (
        f"api:{str(os.environ.get('HOSTNAME') or 'local')[:64]}:{os.getpid()}"
    )
    durable_reservation = None
    durable_action_digest: str | None = None
    validated_scope_receipt_id: str | None = None
    dispatch_required = True
    queued: dict[str, Any] | None = None
    admission_error: HTTPException | None = None
    capability_input: dict[str, Any] = {}
    async with _pool().acquire() as conn:
        if await _expire_due_shell_plan(conn, hunt_id, plan_uuid):
            raise HTTPException(status_code=409, detail="SSH shell plan expired; ask the agent to propose it again")
        async with conn.transaction():
            run = await _hunt_run_or_404(conn, hunt_id, for_update=True)
            if str(run["target_kind"]) != "device" or not run["device_target_id"]:
                raise HTTPException(status_code=409, detail="SSH shell plans require a device Hunt")
            if str(run["status"]) not in {"active", "awaiting_planner"}:
                raise HTTPException(status_code=409, detail=f"Hunt is {run['status']}")
            policy = _hunt_json(run["policy_json"], {})
            if not policy.get("active_testing") or not policy.get("credential_access"):
                raise HTTPException(status_code=409, detail="SSH shell confirmation requires active credential authority")
            context = _hunt_json(run["context_pack"], {})
            try:
                native_device_policy = DeviceHuntPolicyState.from_mapping(
                    context.get("device_policy_state") or {}
                )
            except ValueError as exc:
                raise HTTPException(
                    status_code=409,
                    detail="Native device Hunt policy state is unavailable",
                ) from exc
            runtime = (
                dict(context.get("device_runtime") or {})
                if isinstance(context.get("device_runtime"), Mapping)
                else {}
            )
            state = native_device_policy.adapter_state(
                credential_refs=[
                    dict(item)
                    for item in context.get("credential_refs") or []
                    if isinstance(item, Mapping)
                ],
                collection_refs=[
                    dict(item)
                    for item in context.get("request_collections") or []
                    if isinstance(item, Mapping)
                ],
                runtime=runtime,
                allow_state_changing_requests=bool(
                    policy.get("allow_state_changing_http")
                ),
            )
            if native_device_policy.traffic_frozen:
                raise HTTPException(status_code=409, detail="Device traffic is frozen after a health circuit breaker")
            plans = [item for item in state.get("shell_plans", []) if isinstance(item, dict)]
            index = next((i for i, item in enumerate(plans) if str(item.get("plan_id")) == str(plan_uuid)), None)
            if index is None:
                raise HTTPException(status_code=404, detail="SSH shell plan not found in this Hunt")
            try:
                plan = device_shell.validate_shell_plan(plans[index])
            except ValueError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            if str(plan.get("run_id")) != str(run["id"]) or str(plan.get("device_target_id")) != str(run["device_target_id"]):
                raise HTTPException(status_code=409, detail="SSH shell plan scope does not match this Hunt")
            if request.plan_digest != str(plan["plan_digest"]):
                raise HTTPException(status_code=409, detail="SSH shell plan digest changed; review the exact commands again")
            if request.confirmation_phrase != str(plan["confirmation_phrase"]):
                raise HTTPException(status_code=409, detail="SSH shell confirmation phrase does not match the immutable plan")
            try:
                expires_at = datetime.fromisoformat(str(plan["expires_at"]).replace("Z", "+00:00"))
                if expires_at.tzinfo is None:
                    expires_at = expires_at.replace(tzinfo=timezone.utc)
            except (TypeError, ValueError) as exc:
                raise HTTPException(status_code=409, detail="SSH shell plan has an invalid expiry") from exc
            if (
                plan.get("status") == "proposed"
                and expires_at <= datetime.now(timezone.utc)
            ):
                # _expire_due_shell_plan recorded the expiry before this transaction; a plan that
                # expired since then is recorded on the next attempt (a write here would be rolled
                # back by this raise).
                raise HTTPException(status_code=409, detail="SSH shell plan expired; ask the agent to propose it again")
            bound_ssh_ref = _devices._device_agent_credential_reference(state, "ssh")
            if (
                bound_ssh_ref is None
                or str(plan.get("credential_profile_id"))
                != str(bound_ssh_ref.get("profile_id"))
            ):
                raise HTTPException(status_code=409, detail="SSH shell plan credential is no longer bound to this Hunt")
            device = await conn.fetchrow(
                "SELECT id, primary_locator, locator_generation, is_active FROM device_targets WHERE id=$1",
                run["device_target_id"],
            )
            if (
                not device or not device["is_active"]
                or str(device["primary_locator"]) != str(plan["target_locator"])
                or int(device["locator_generation"]) != int(plan["locator_generation"])
            ):
                raise HTTPException(status_code=409, detail="Device address or identity changed; request a new shell plan")
            capability_input = _hunt_confirmed_shell_capability_input(plan, request)

            if plan.get("status") == "queued":
                queued = {
                    "scan_id": str(plan.get("scan_id") or ""),
                    "job_id": str(plan.get("job_id") or ""),
                    "status": "queued",
                    "run_kind": "device_posture",
                    "device_target_id": str(run["device_target_id"]),
                    "target": str(device["primary_locator"]),
                    "profile": "inventory",
                    "safety_profile": "authenticated_active",
                    "ui_url": f"/scans/{plan.get('scan_id')}",
                }
                response = _hunt_public(run)
                response["queued_scan"] = queued
                response["idempotent_replay"] = True
                return response

            if plan.get("status") == "queueing":
                try:
                    action_id = uuid.UUID(str(plan["confirmation_action_id"]))
                    queue_token = str(plan["queue_token"])
                    reservation_id = str(plan["budget_reservation_id"])
                    durable_action_digest = str(plan["action_digest"])
                    validated_scope_receipt_id = str(
                        plan.get("scope_receipt_id") or ""
                    ) or None
                except (KeyError, ValueError) as exc:
                    raise HTTPException(
                        status_code=409,
                        detail="SSH shell confirmation has incomplete durable correlation",
                    ) from exc
                durable_reservation = await durable_store.load(
                    conn, reservation_id, for_update=True,
                )
                if (
                    durable_reservation is None
                    or durable_reservation.action_id != str(action_id)
                    or durable_reservation.action_digest != durable_action_digest
                    or durable_action_digest != hunt_capability_action_digest(
                        hunt_id=run["id"],
                        action_id=action_id,
                        capability_name=capability_name,
                        target_kind=str(run["target_kind"]),
                        target_id=run["device_target_id"],
                        capability_input=capability_input,
                        requested_budget=charges,
                        scope_receipt_id=validated_scope_receipt_id,
                        approval_receipt_id=policy.get("approval_receipt_id"),
                    )
                    or durable_reservation.record.owner_id != str(run["id"])
                    or durable_reservation.record.capability_name != capability_name
                    or dict(durable_reservation.record.requested) != charges
                    or durable_reservation.record.status != "running"
                ):
                    raise HTTPException(
                        status_code=409,
                        detail="SSH shell confirmation reservation is no longer dispatchable",
                    )
                queued = await _hunt_confirmed_shell_dispatch(
                    conn,
                    device_target_id=run["device_target_id"],
                    action_id=action_id,
                    reservation_id=reservation_id,
                    action_digest=durable_action_digest,
                )
                if queued is None:
                    raise HTTPException(
                        status_code=409,
                        detail="SSH shell confirmation is already queueing",
                    )
                dispatch_required = False
            elif plan.get("status") != "proposed":
                raise HTTPException(
                    status_code=409,
                    detail=f"SSH shell plan is already {plan.get('status') or 'unavailable'}",
                )

            if dispatch_required:
                approval_context = await _validate_approval_receipt_for_action(
                    conn,
                    policy.get("approval_receipt_id"),
                    target_url=str(device["primary_locator"]),
                    target_id=run["device_target_id"],
                    action_name="hunt.device.ssh.confirm",
                    command=capability_name,
                    risk_tier="credential",
                    always_require_receipt=True,
                    require_target_binding=True,
                    require_expiry=True,
                    created_by=f"hunt_v2_shell:{hunt_id}",
                )
                validated_scope_receipt_id = str(
                    (approval_context or {}).get("scope_receipt_id")
                    or policy.get("scope_receipt_id")
                    or ""
                ) or None
                hunt_daily = int(await conn.fetchval(
                    """SELECT COALESCE(SUM(COALESCE((budget_used_json->>'device_fragility_points')::int,0)),0)
                       FROM hunt_runs WHERE device_target_id=$1
                         AND created_at >= date_trunc('day', NOW())""",
                    run["device_target_id"],
                ) or 0)
                if (
                    hunt_daily
                    + charges["device_fragility_points"]
                    > device_agent.MAX_FRAGILITY_PER_DEVICE_DAY
                ):
                    raise HTTPException(
                        status_code=409,
                        detail="Daily fragility budget for this device is exhausted",
                    )
                durable_action_digest = hunt_capability_action_digest(
                    hunt_id=run["id"],
                    action_id=action_id,
                    capability_name=capability_name,
                    target_kind=str(run["target_kind"]),
                    target_id=run["device_target_id"],
                    capability_input=capability_input,
                    requested_budget=charges,
                    scope_receipt_id=validated_scope_receipt_id,
                    approval_receipt_id=policy.get("approval_receipt_id"),
                )
                requested = DurableBudgetReservation.request(
                    owner_kind="hunt",
                    owner_id=str(run["id"]),
                    capability_name=capability_name,
                    amounts=charges,
                )
                stored = await durable_store.create_requested(
                    conn,
                    action_id=str(action_id),
                    action_digest=durable_action_digest,
                    record=requested,
                )
                budget = _hunt_json(run["budget_json"], {})
                limits = _hunt_ledger_limits(budget)
                used = _hunt_json(run["budget_used_json"], {})
                try:
                    reserved_record, reserved_used = stored.record.reserve_against(
                        limits=limits,
                        consumed={key: int(used.get(key) or 0) for key in limits},
                        lease_seconds=hunt_capability_lease_seconds(charges),
                    )
                except BudgetExceeded as exc:
                    released = stored.record.release(
                        proof_not_started=True,
                        reason="budget_exhausted_before_confirmed_ssh_queue",
                    )
                    await durable_store.persist_terminal(
                        conn,
                        previous=stored,
                        terminal=released,
                        ledger_after_settlement={
                            key: int(used.get(key) or 0) for key in limits
                        },
                        receipt=None,
                    )
                    dimension = next(iter(exc.shortages), "unknown")
                    # Only the clock running out ends the Hunt; any other shortage refuses this
                    # confirmed queue and leaves the Hunt running.
                    shortage = await record_budget_shortage(
                        conn, hunt_id=run["id"], limits=limits,
                        used={key: int(used.get(key) or 0) for key in limits}, shortages=exc.shortages,
                    )
                    await conn.execute(
                        """INSERT INTO hunt_actions
                               (id,hunt_run_id,capability_name,status,input_summary,
                                result_summary,completed_at)
                           VALUES ($1,$2,$3,'failed',$4,$5,NOW())""",
                        action_id,
                        run["id"],
                        capability_name,
                        json.dumps(capability_input),
                        json.dumps({
                            "error": shortage["error"],
                            "budget_reservation_id": released.reservation_id,
                            "budget_reservation_state": released.status,
                        }),
                    )
                    admission_error = HTTPException(
                        status_code=409,
                        detail=f"Hunt budget does not cover this queue: {dimension}",
                    )
                else:
                    reserved = await durable_store.persist_transition(
                        conn,
                        previous=stored,
                        current=reserved_record,
                        ledger_after_hold=reserved_used,
                    )
                    running_record = reserved.record.start(
                        worker_id=durable_worker_id,
                        lease_seconds=hunt_capability_lease_seconds(charges),
                    )
                    durable_reservation = await durable_store.persist_transition(
                        conn,
                        previous=reserved,
                        current=running_record,
                    )
                    used.update(reserved_used)
                    plan = {
                        **plan,
                        "status": "queueing",
                        "queue_token": queue_token,
                        "confirmation_action_id": str(action_id),
                        "budget_reservation_id": (
                            durable_reservation.record.reservation_id
                        ),
                        "action_digest": durable_action_digest,
                        "scope_receipt_id": validated_scope_receipt_id,
                        "confirmed_at": datetime.now(timezone.utc).isoformat(),
                        "confirmed_plan_digest": request.plan_digest,
                        "confirmation_basis": (
                            "explicit_user_exact_command_confirmation"
                        ),
                    }
                    plans[index] = plan
                    runtime["shell_plans"], context["device_runtime"] = plans, runtime
                    await conn.execute(
                        """UPDATE hunt_runs
                           SET context_pack=$2,budget_used_json=$3,
                               status='active',updated_at=NOW()
                           WHERE id=$1""",
                        run["id"],
                        json.dumps(context, default=str),
                        json.dumps(used),
                    )
                    await conn.execute(
                        """INSERT INTO hunt_actions
                               (id,hunt_run_id,capability_name,status,input_summary)
                           VALUES ($1,$2,$3,'running',$4)""",
                        action_id,
                        run["id"],
                        capability_name,
                        json.dumps(capability_input),
                    )
            budget = _hunt_json(run["budget_json"], {})
            limits = _hunt_ledger_limits(budget)
            device_target_id = run["device_target_id"]
            approval_receipt_id = policy.get("approval_receipt_id")

    if admission_error is not None:
        raise admission_error
    if durable_reservation is None or durable_action_digest is None:
        raise HTTPException(
            status_code=500,
            detail="Confirmed SSH reservation was not initialized",
        )

    execution_started = time.perf_counter()
    dispatch_error: Exception | None = None
    capability_execution = None
    if dispatch_required:
        # A confirmed SSH plan reaches a real device, so a Hunt cancelled between confirmation and
        # dispatch must stop here rather than at the next unchecked beat.
        device_cancellation_watch = HuntCancellationWatch(_pool, run["id"])
        await device_cancellation_watch.refresh(force=True)
        parent_token = _devices._DEVICE_AGENT_PARENT_AUTHORITY.set(True)
        shell_token = _devices._DEVICE_AGENT_APPROVED_SHELL_PLAN.set(plan)
        correlation_token = _devices._HUNT_DEVICE_QUEUE_CORRELATION.set({
            "schema_version": "hunt-device-dispatch/v1",
            "hunt_id": str(run["id"]),
            "hunt_action_id": str(action_id),
            "budget_reservation_id": durable_reservation.record.reservation_id,
            "action_digest": durable_action_digest,
            "capability_name": capability_name,
        })
        try:
            dispatch_adapter = DeviceExecutionAdapter(
                specification=spec,
                operation=lambda: _devices.scan_device(
                    str(device_target_id),
                    _devices.DeviceScanRequest(
                        profile="inventory",
                        safety_profile="authenticated_active",
                        confirm_authorized=True,
                        include_web_dast=False,
                        max_web_origins=0,
                        ssh_credential_profile_id=str(
                            plan["credential_profile_id"]
                        ),
                        capability_ids=["agent-confirmed-ssh-shell"],
                        approval_receipt_id=approval_receipt_id,
                    ),
                ),
                requested_budget=durable_reservation.record.requested,
                redacted_execution=capability_input,
                state={},
                # Every queue failure is captured so the exact downstream row
                # can decide whether the hold was consumed before we re-raise.
                blocked_exceptions=(Exception,),
            )
            capability_execution = await CapabilityExecutor().execute(
                CapabilityExecutionContext(
                    specification=spec,
                    target=TargetBinding(
                        target_id=str(device_target_id),
                        target_kind="device",
                        canonical_host=str(plan["target_locator"]),
                        scope_receipt_id=validated_scope_receipt_id,
                    ),
                    requested_budget=durable_reservation.record.requested,
                ),
                dispatch_adapter,
                heartbeat=device_cancellation_watch.heartbeat(),
                cancelled=device_cancellation_watch.cancelled,
            )
            queued = dispatch_adapter.result or None
            if isinstance(dispatch_adapter.blocked_exception, Exception):
                dispatch_error = dispatch_adapter.blocked_exception
        finally:
            _devices._HUNT_DEVICE_QUEUE_CORRELATION.reset(correlation_token)
            _devices._DEVICE_AGENT_APPROVED_SHELL_PLAN.reset(shell_token)
            _devices._DEVICE_AGENT_PARENT_AUTHORITY.reset(parent_token)

    accepted_scan: dict[str, Any] | None = None
    async with _pool().acquire() as conn:
        async with conn.transaction():
            updated = await _hunt_run_or_404(conn, hunt_id, for_update=True)
            latest_reservation = await durable_store.load(
                conn,
                durable_reservation.record.reservation_id,
                for_update=True,
            )
            if (
                latest_reservation is None
                or latest_reservation.action_id != str(action_id)
                or latest_reservation.action_digest != durable_action_digest
                or latest_reservation.record.status != "running"
                or latest_reservation.record.worker_id
                != durable_reservation.record.worker_id
            ):
                raise RuntimeError(
                    "Confirmed SSH reservation changed before settlement"
                )
            accepted_scan = await _hunt_confirmed_shell_dispatch(
                conn,
                device_target_id=device_target_id,
                action_id=action_id,
                reservation_id=latest_reservation.record.reservation_id,
                action_digest=durable_action_digest,
            )
            if (
                accepted_scan is not None
                and queued is not None
                and str(queued.get("scan_id") or "")
                and str(queued.get("scan_id")) != accepted_scan["scan_id"]
            ):
                raise RuntimeError(
                    "Confirmed SSH response does not match its downstream scan"
                )
            elapsed_wall = max(1, math.ceil(time.perf_counter() - execution_started))
            if accepted_scan is not None:
                actual_charges = {
                    key: (
                        min(value, elapsed_wall)
                        if key == "tool_wall_seconds"
                        else value
                    )
                    for key, value in charges.items()
                }
                action_status = "completed"
                result_summary = {
                    "ok": True,
                    "status": "queued",
                    "scan_id": accepted_scan["scan_id"],
                    "job_id": accepted_scan["job_id"],
                    "plan_id": str(plan_uuid),
                    "plan_digest": request.plan_digest,
                    "recovered_after_response_failure": bool(dispatch_error),
                    "receipt_observations": [{
                        "kind": "confirmed_ssh_execution_queue",
                        "status": "queued",
                        "plan_id": str(plan_uuid),
                        "plan_digest": request.plan_digest,
                        "scan_id": accepted_scan["scan_id"],
                        "job_id": accepted_scan["job_id"],
                        "exact_commands_confirmed": True,
                        "remote_device_effects_confirmed": True,
                    }],
                }
            else:
                actual_charges = _hunt_nonexecuting_actual(charges)
                action_status = "failed"
                result_summary = {
                    "ok": False,
                    "error": (
                        f"queue_fault:{type(dispatch_error).__name__}"
                        if dispatch_error is not None
                        else "queue_receipt_missing"
                    ),
                    "plan_id": str(plan_uuid),
                    "plan_digest": request.plan_digest,
                    "receipt_observations": [{
                        "kind": "confirmed_ssh_execution_queue",
                        "status": "not_enqueued",
                        "plan_id": str(plan_uuid),
                        "plan_digest": request.plan_digest,
                    }],
                }
            current_used = _hunt_json(updated["budget_used_json"], {})
            current_ledger = {
                key: int(current_used.get(key) or 0) for key in limits
            }
            prospective_ledger = reconcile_budget_snapshot(
                current_ledger,
                latest_reservation.record.requested,
                actual_charges,
            )
            prospective_used = dict(current_used)
            prospective_used.update(prospective_ledger)
            receipt_result = await _arsenal_routes._record_tool_receipt(
                conn,
                _arsenal_routes.ToolReceiptRequest(
                    tool_name=str(spec.adapter),
                    capability_name=capability_name,
                    adapter_name=str(spec.adapter),
                    adapter_version=str(spec.adapter_version),
                    redacted_argv=[capability_input],
                    target_scope={
                        "target_kind": "device",
                        "target_id": str(device_target_id),
                    },
                    scope_receipt_id=validated_scope_receipt_id,
                    approval_receipt_id=approval_receipt_id,
                    status="success" if accepted_scan is not None else "failed",
                    parser_status="parsed" if accepted_scan is not None else "failed",
                    budget_json={
                        "reserved": charges,
                        "actual": actual_charges,
                        "used_after_reconciliation": prospective_used,
                    },
                    partial=False,
                    hunt_id=str(run["id"]),
                    metadata_json={
                        "hunt_action_id": str(action_id),
                        "durable_budget_reservation_id": (
                            latest_reservation.record.reservation_id
                        ),
                        "plan_id": str(plan_uuid),
                        "plan_digest": request.plan_digest,
                        "downstream": accepted_scan,
                    },
                    created_by=f"hunt_v2_shell:{hunt_id}",
                ),
            )
            receipt_id = receipt_result.get("tool_receipt", {}).get("id")
            if not receipt_id:
                raise RuntimeError("Confirmed SSH receipt was not persisted")
            terminal_record, capability_receipt = terminalize_hunt_capability(
                latest_reservation.record,
                action_digest=durable_action_digest,
                capability_name=capability_name,
                adapter_name=str(spec.adapter),
                adapter_version=str(spec.adapter_version),
                parser_version=(
                    capability_execution.parser_version
                    if capability_execution is not None
                    else spec.output_schema
                ),
                target_id=device_target_id,
                target_kind="device",
                capability_input=capability_input,
                action_status=action_status,
                actual_budget=actual_charges,
                worker_id=str(latest_reservation.record.worker_id),
                started_at=(
                    latest_reservation.record.started_at.isoformat()
                    if latest_reservation.record.started_at
                    else datetime.now(timezone.utc).isoformat()
                ),
                finished_at=datetime.now(timezone.utc).isoformat(),
                receipt_id=str(receipt_id),
                scope_receipt_id=validated_scope_receipt_id,
                approval_receipt_id=approval_receipt_id,
                result=result_summary,
            )
            reconciled_ledger = terminal_record.reconcile_consumed(current_ledger)
            if reconciled_ledger != prospective_ledger:
                raise RuntimeError(
                    "Confirmed SSH reconciliation changed during settlement"
                )
            await durable_store.persist_terminal(
                conn,
                previous=latest_reservation,
                terminal=terminal_record,
                ledger_after_settlement=reconciled_ledger,
                receipt=capability_receipt,
            )
            updated_context = _hunt_json(updated["context_pack"], {})
            updated_runtime = (
                dict(updated_context.get("device_runtime") or {})
                if isinstance(updated_context.get("device_runtime"), Mapping)
                else {}
            )
            settled_plans = []
            plan_settled = False
            for item in updated_runtime.get("shell_plans", []):
                if not isinstance(item, dict):
                    continue
                if (
                    str(item.get("plan_id")) != str(plan_uuid)
                    or item.get("queue_token") != queue_token
                    or str(item.get("confirmation_action_id") or "")
                    != str(action_id)
                ):
                    settled_plans.append(item)
                    continue
                if accepted_scan is not None:
                    settled = {
                        **{
                            key: value
                            for key, value in item.items()
                            if key not in {
                                "last_queue_error", "last_queue_receipt_id",
                            }
                        },
                        "status": "queued",
                        "scan_id": accepted_scan["scan_id"],
                        "job_id": accepted_scan["job_id"],
                        "queued_at": datetime.now(timezone.utc).isoformat(),
                        "receipt_id": str(receipt_id),
                        "budget_reservation_state": terminal_record.status,
                    }
                else:
                    settled = {
                        key: value
                        for key, value in item.items()
                        if key not in {
                            "queue_token", "confirmation_action_id",
                            "budget_reservation_id", "action_digest",
                            "scope_receipt_id",
                            "confirmed_at", "confirmed_plan_digest",
                            "confirmation_basis",
                        }
                    }
                    settled.update({
                        "status": "proposed",
                        "last_queue_error": result_summary["error"],
                        "last_queue_receipt_id": str(receipt_id),
                    })
                settled_plans.append(settled)
                plan_settled = True
            if not plan_settled:
                raise RuntimeError(
                    "Confirmed SSH plan changed before settlement"
                )
            updated_runtime["shell_plans"] = settled_plans
            updated_context["device_runtime"] = updated_runtime
            updated = await conn.fetchrow(
                """UPDATE hunt_runs
                   SET context_pack=$2,budget_used_json=$3,updated_at=NOW()
                   WHERE id=$1 RETURNING *""",
                updated["id"],
                json.dumps(updated_context, default=str),
                json.dumps(prospective_used),
            )
            action_updated = await conn.execute(
                """UPDATE hunt_actions
                   SET status=$2,result_summary=$3,receipt_id=$4,completed_at=NOW()
                   WHERE id=$1 AND hunt_run_id=$5 AND status='running'""",
                action_id,
                action_status,
                json.dumps(_arsenal_routes._redact_agent_payload(result_summary), default=str),
                _optional_uuid(str(receipt_id)),
                updated["id"],
            )
            if not str(action_updated).endswith(" 1"):
                raise RuntimeError(
                    "Confirmed SSH action changed before settlement"
                )
    if accepted_scan is None:
        if dispatch_error is not None:
            raise dispatch_error
        raise HTTPException(
            status_code=503,
            detail="Confirmed SSH job was not accepted by the device queue",
        )
    response = _hunt_public(updated)
    response["queued_scan"] = accepted_scan
    response["recovered_after_response_failure"] = bool(dispatch_error)
    return response


@router.post("/hunts/{hunt_id}/boundary-discovery")
async def discover_hunt_boundary_context(hunt_id: str):
    """Read bounded same-asset captures; no target traffic, decryption or writes."""
    hunt_uuid = _uuid_or_400(hunt_id, "hunt id")
    try:
        async with _pool().acquire() as conn:
            async with conn.transaction(isolation="repeatable_read", readonly=True):
                run = await _hunt_run_or_404(conn, str(hunt_uuid))
                return await discover_hunt_boundaries(conn, run=dict(run))
    except BoundaryContextError as exc:
        raise HTTPException(status_code=422, detail=exc.code) from exc


@router.post("/hunts/{hunt_id}/boundary-discovery/{draft_id}/prepare")
async def prepare_hunt_boundary_discovery(hunt_id: str, draft_id: str):
    """Recompute one discovery draft server-side before saving its unverified candidate."""
    hunt_uuid = _uuid_or_400(hunt_id, "hunt id")
    if not re.fullmatch(r"[0-9a-f]{64}", str(draft_id or "")):
        raise HTTPException(status_code=422, detail="Invalid boundary discovery draft id")
    async with _pool().acquire() as conn:
        async with conn.transaction():
            run = await _hunt_run_or_404(conn, str(hunt_uuid), for_update=True)
            _require_candidate_writable_hunt(run)
            discovery = await discover_hunt_boundaries(conn, run=dict(run))
            draft = next(
                (item for item in discovery["drafts"] if item.get("draft_id") == draft_id),
                None,
            )
            if draft is None:
                raise HTTPException(
                    status_code=409,
                    detail="Boundary discovery changed or the selected draft is no longer available; discover again",
                )
            if not draft.get("source_binding"):
                raise HTTPException(
                    status_code=409,
                    detail="An observed agent endpoint on the same service is required before preparing this draft",
                )
            used = _hunt_json(run["budget_used_json"], {})
            budget = _hunt_json(run["budget_json"], {})
            if int(used.get("candidates") or 0) >= int(budget.get("max_candidates") or 0):
                raise HTTPException(status_code=409, detail="Hunt candidate budget exhausted")
            request = draft["candidate_request"]
            try:
                candidate = investigation_candidates.normalize_candidate(
                    plane="device" if run["device_target_id"] else "web",
                    # A device Hunt's run row carries the device id in both columns; a device
                    # candidate names it only as device_target_id.
                    target_id=(
                        str(run["target_id"])
                        if run["target_id"] and not run["device_target_id"] else None
                    ),
                    device_target_id=(
                        str(run["device_target_id"]) if run["device_target_id"] else None
                    ),
                    hunt_run_id=str(run["id"]),
                    family=request["family"],
                    locus=request["locus"],
                    title=request["title"],
                    claim=request["claim"],
                    severity=request["severity"],
                    evidence_refs=request["evidence_refs"],
                    source_kind="hunt_boundary_discovery",
                )
            except ValueError as exc:
                # A draft whose locus cannot be kept whole (an over-long URL) is refused, not
                # truncated into another candidate's identity.
                raise HTTPException(status_code=422, detail={
                    "error": "candidate_locus_invalid", "message": str(exc),
                }) from exc
            observation_context = {
                "hunt_id": str(hunt_uuid),
                "objective": run["objective"],
                "discovery_draft_id": draft_id,
                "boundary_source_binding": draft["source_binding"],
                "evidence_refs_total": draft["evidence_refs_total"],
                "provenance_omitted": draft["provenance_omitted"],
                "authoritative": False,
            }
            await require_candidate_room(conn, run["id"], sighting_bytes(candidate, observation_context))
            try:
                result = await investigation_candidates.upsert_candidate(
                    conn,
                    candidate,
                    created_by=f"hunt_boundary_discovery:{hunt_uuid}",
                    observation_context=observation_context,
                )
            except investigation_candidates.CandidateLifecycleError as exc:
                raise _candidate_sighting_http_error(exc) from exc
            used["candidates"] = int(used.get("candidates") or 0) + 1
            await conn.execute(
                "UPDATE hunt_runs SET budget_used_json=$2, updated_at=NOW() WHERE id=$1",
                run["id"],
                json.dumps(used),
            )
    return {
        "hunt_id": str(hunt_uuid),
        "draft_id": draft_id,
        "candidate": result,
        "source_binding": draft["source_binding"],
        "evidence_refs_total": draft["evidence_refs_total"],
        "evidence_refs_truncated": draft["evidence_refs_truncated"],
        "provenance_omitted": draft["provenance_omitted"],
        "authoritative": False,
        "verified": False,
        "verification_performed": False,
    }


@router.get("/hunts/{hunt_id}/candidates/{candidate_id}/boundary-context")
async def get_hunt_candidate_boundary_context(hunt_id: str, candidate_id: str):
    """Inspect stored context/evidence by ID, without target traffic or proof claims."""
    hunt_uuid = _uuid_or_400(hunt_id, "hunt id")
    candidate_uuid = _uuid_or_400(candidate_id, "candidate id")
    try:
        async with _pool().acquire() as conn:
            async with conn.transaction(isolation="repeatable_read", readonly=True):
                run = await _hunt_run_or_404(conn, str(hunt_uuid))
                return await inspect_candidate_boundary_context(
                    conn, run=dict(run), candidate_id=str(candidate_uuid),
                )
    except BoundaryContextError as exc:
        status = 404 if exc.code == "candidate_not_found" else 422
        raise HTTPException(status_code=status, detail=exc.code) from exc


@router.post("/hunts/{hunt_id}/candidates/{candidate_id}/boundary-proposal")
async def compile_hunt_candidate_boundary_proposal(
    hunt_id: str, candidate_id: str, request: HuntBoundaryHandoffRequest,
):
    """Compile a Hunt-local lead without traffic, approval, or proof promotion."""
    hunt_uuid = _uuid_or_400(hunt_id, "hunt id")
    candidate_uuid = _uuid_or_400(candidate_id, "candidate id")
    try:
        async with _pool().acquire() as conn:
            async with conn.transaction(isolation="repeatable_read", readonly=True):
                run = await _hunt_run_or_404(conn, str(hunt_uuid))
                return await compile_candidate_boundary_handoff(
                    conn, run=dict(run), candidate_id=str(candidate_uuid),
                    principal_context={
                        "owner": request.owner.model_dump(),
                        "attacker": request.attacker.model_dump(),
                    },
                    expected_rule=request.expected_rule,
                )
    except BoundaryContextError as exc:
        status = 404 if exc.code == "candidate_not_found" else 422
        raise HTTPException(status_code=status, detail=exc.code) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/hunts/{hunt_id}/candidates")
async def create_hunt_candidate(hunt_id: str, request: HuntCandidateRequest):
    async with _pool().acquire() as conn:
        async with conn.transaction():
            run = await _hunt_run_or_404(conn, hunt_id, for_update=True)
            _require_candidate_writable_hunt(run)
            _require_unquarantined_hunt(run)
            used = _hunt_json(run["budget_used_json"], {})
            budget = _hunt_json(run["budget_json"], {})
            if int(used.get("candidates") or 0) >= int(budget.get("max_candidates") or 0):
                raise HTTPException(status_code=409, detail="Hunt candidate budget exhausted")
            await _require_candidate_evidence(conn, run, request.evidence_refs)
            candidate = investigation_candidates.normalize_candidate(
                plane="device" if run["device_target_id"] else "web",
                # A device Hunt's run row carries the device id in both columns; a device candidate
                # names it only as device_target_id.
                target_id=str(run["target_id"]) if run["target_id"] and not run["device_target_id"] else None,
                device_target_id=str(run["device_target_id"]) if run["device_target_id"] else None,
                hunt_run_id=str(run["id"]), family=request.family, locus=request.locus,
                title=request.title, claim=request.claim, severity=request.severity,
                evidence_refs=request.evidence_refs, verifier_contract_id=request.verifier_contract_id,
                source_kind="hunt_v2",
            )
            observation_context = {"hunt_id": hunt_id, "objective": run["objective"]}
            await require_candidate_room(conn, run["id"], sighting_bytes(candidate, observation_context))
            try:
                result = await investigation_candidates.upsert_candidate(
                    conn, candidate, created_by=f"hunt_v2:{hunt_id}",
                    observation_context=observation_context,
                )
            except investigation_candidates.CandidateLifecycleError as exc:
                raise _candidate_sighting_http_error(exc) from exc
            # A retest cannot run as a Hunt principal: record the identity the evidence used.
            await record_evidence_principals(conn, result["id"], await evidence_principals(
                conn, run=dict(run), references=request.evidence_refs))
            used["candidates"] = int(used.get("candidates") or 0) + 1
            await conn.execute("UPDATE hunt_runs SET budget_used_json=$2, updated_at=NOW() WHERE id=$1", run["id"], json.dumps(used))
        answer = {"hunt_id": hunt_id, "candidate": result, "authoritative": False, "verified": False}
        try:
            # The verifier that proves this family, and a second issue the cited evidence shows.
            from .candidate_guidance import candidate_guidance
            suggestions = await candidate_guidance(
                conn, run=dict(run), family=request.family, title=request.title, claim=request.claim,
                locus=request.locus, evidence_refs=request.evidence_refs,
            )
        except Exception as exc:  # noqa: BLE001 - guidance never fails a recorded candidate
            print(f"[hunt] candidate guidance unavailable: {type(exc).__name__}", file=sys.stderr, flush=True)
            suggestions = []
        if suggestions:
            answer["next"] = suggestions
    return answer


async def _require_candidate_evidence(conn: Any, run: Any, references: list[str] | None) -> None:
    """Refuse a candidate whose evidence is not this Hunt's (see candidate_evidence)."""
    if references is None:
        return
    try:
        await resolve_candidate_evidence(conn, run=dict(run), references=list(references))
    except CandidateEvidenceError as exc:
        raise HTTPException(status_code=422, detail={
            "error": exc.code,
            "message": str(exc),
            "unresolved_evidence_refs": exc.references,
            "unsettled_evidence_refs": exc.unsettled,
        }) from exc


def _candidate_sighting_http_error(
    exc: investigation_candidates.CandidateLifecycleError,
) -> HTTPException:
    """A recorded sighting that would change an in-flight row or truncate its evidence."""
    status = 422 if exc.code == "candidate_evidence_limit" else 409
    return HTTPException(status_code=status, detail={"error": exc.code, "message": str(exc)})


def _candidate_lifecycle_http_error(
    exc: investigation_candidates.CandidateLifecycleError,
) -> HTTPException:
    if exc.code == "candidate_not_owned":
        return HTTPException(status_code=404, detail=str(exc))
    if exc.code in {
        "candidate_update_empty", "candidate_update_field_forbidden",
        "candidate_evidence_required",
    }:
        return HTTPException(status_code=422, detail=str(exc))
    return HTTPException(status_code=409, detail=str(exc))


@router.patch("/hunts/{hunt_id}/candidates/{candidate_id}")
async def update_hunt_candidate(
    hunt_id: str, candidate_id: str, request: HuntCandidateUpdateRequest,
):
    """Correct metadata on a candidate produced by this Hunt.

    Candidate identity, proof state, and verification results remain server-owned. An
    unfinished Hunt may correct its own non-terminal candidates because this operation performs
    no target traffic and appends an immutable lifecycle observation; a finished Hunt's record,
    candidates included, is read-only after its debrief.
    """
    hunt_uuid = _uuid_or_400(hunt_id, "hunt id")
    candidate_uuid = _uuid_or_400(candidate_id, "candidate id")
    try:
        async with _pool().acquire() as conn:
            async with conn.transaction():
                run = await _hunt_run_or_404(conn, str(hunt_uuid), for_update=True)
                _require_candidate_writable_hunt(run)
                _require_unquarantined_hunt(run)
                await _require_candidate_evidence(conn, run, request.evidence_refs)
                await require_candidate_room(
                    conn, run["id"], correction_bytes(request.model_dump(exclude_unset=True)),
                )
                result = await investigation_candidates.update_candidate_for_hunt(
                    conn,
                    hunt_run_id=str(hunt_uuid),
                    candidate_id=str(candidate_uuid),
                    changes=request.model_dump(exclude_unset=True),
                    created_by=f"hunt_v2:{hunt_uuid}",
                )
                await record_evidence_principals(conn, candidate_uuid, await evidence_principals(
                    conn, run=dict(run), references=request.evidence_refs))
    except investigation_candidates.CandidateLifecycleError as exc:
        raise _candidate_lifecycle_http_error(exc) from exc
    return {"hunt_id": str(hunt_uuid), "candidate": result}


@router.delete("/hunts/{hunt_id}/candidates/{candidate_id}")
async def delete_hunt_candidate(hunt_id: str, candidate_id: str):
    """Delete a Hunt-owned candidate from active use without erasing its audit record."""
    hunt_uuid = _uuid_or_400(hunt_id, "hunt id")
    candidate_uuid = _uuid_or_400(candidate_id, "candidate id")
    try:
        async with _pool().acquire() as conn:
            async with conn.transaction():
                _require_candidate_writable_hunt(
                    await _hunt_run_or_404(conn, str(hunt_uuid), for_update=True)
                )
                result = await investigation_candidates.expire_candidate_for_hunt(
                    conn,
                    hunt_run_id=str(hunt_uuid),
                    candidate_id=str(candidate_uuid),
                    created_by=f"hunt_v2:{hunt_uuid}",
                )
    except investigation_candidates.CandidateLifecycleError as exc:
        raise _candidate_lifecycle_http_error(exc) from exc
    return {"hunt_id": str(hunt_uuid), "candidate": result}


# Mirror of the fan-out `_device_verify_candidate_tool` performs. A test pins these against the
# values it actually passes, so the reservation cannot drift away from the traffic it authorizes.
_DEVICE_VERIFICATION_WEB_CONTRACTS: frozenset[str] = frozenset({"device.tls", "device.auth_bypass"})
_DEVICE_VERIFICATION_WEB_SCAN_TYPE = "standard"
_DEVICE_VERIFICATION_MAX_WEB_ORIGINS = 8


class HuntCandidateVerifyRequest(BaseModel):
    """Optional body for a candidate verification.

    ``attempt`` selects the idempotency key. Verification is expensive and can promote a finding,
    so a repeat of the same attempt must replay rather than re-execute -- but a verification the
    server *rejected before dispatch* (`invalid_workflow`: a missing principal context, an
    unapproved invariant contract, an unresolved route) never ran a proof at all, and its rejection
    was cached under a fixed key. Once the operator fixed the named cause -- registering the
    credential the error asked for, approving the contract -- the same candidate could never be
    verified again in that Hunt. Raising ``attempt`` requests a fresh, separately receipted
    execution; attempt 1 keeps the original key so existing callers replay exactly as before.
    """

    model_config = ConfigDict(extra="forbid")
    attempt: int = Field(default=1, ge=1, le=20)


@router.post("/hunts/{hunt_id}/candidates/{candidate_id}/verify")
async def verify_hunt_candidate(
    hunt_id: str, candidate_id: str,
    # A default instance rather than Optional: an `X | None` body publishes an anyOf(..., null)
    # request schema, which drops the strict `additionalProperties: false` the release contract
    # requires of every state-changing JSON write. The default keeps the body optional for callers
    # that post nothing while the published schema stays the strict model. Read-only here.
    request: HuntCandidateVerifyRequest = HuntCandidateVerifyRequest(),
):
    candidate_uuid = _uuid_or_400(candidate_id, "candidate id")
    attempt = int(request.attempt)
    suffix = "" if attempt == 1 else f":retry-{attempt}"
    action = await execute_hunt_capability(
        hunt_id,
        "candidate.verify",
        HuntCapabilityRequest(
            idempotency_key=f"candidate-verify:{candidate_uuid}{suffix}",
            input={"candidate_id": str(candidate_uuid)},
        ),
    )
    result = action.get("result") if isinstance(action.get("result"), Mapping) else {}
    verification = (
        result.get("verification")
        if isinstance(result.get("verification"), Mapping)
        else result
    )
    return {
        "hunt_id": hunt_id,
        "candidate_id": str(candidate_uuid),
        "attempt": attempt,
        "verification": verification,
        "action": action,
    }


class HuntCapabilityRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    idempotency_key: str = Field(
        min_length=HUNT_CAPABILITY_IDEMPOTENCY_MIN_LENGTH,
        max_length=HUNT_CAPABILITY_IDEMPOTENCY_MAX_LENGTH,
        pattern=HUNT_CAPABILITY_IDEMPOTENCY_PATTERN,
    )
    input: dict[str, Any] = Field(default_factory=dict)


def _hunt_confirmed_shell_capability_input(
    plan: Mapping[str, Any],
    request: DeviceAgentShellConfirmRequest,
) -> dict[str, Any]:
    """Bind a confirmation without retaining its user-entered phrase."""
    return {
        "plan_id": str(plan.get("plan_id") or ""),
        "plan_digest": str(plan.get("plan_digest") or ""),
        "confirmation_phrase_sha256": hashlib.sha256(
            str(request.confirmation_phrase).encode("utf-8")
        ).hexdigest(),
        "confirm_exact_commands": bool(request.confirm_exact_commands),
        "confirm_remote_device_effects": bool(
            request.confirm_remote_device_effects
        ),
    }


async def _hunt_confirmed_shell_dispatch(
    conn: Any,
    *,
    device_target_id: Any,
    action_id: Any,
    reservation_id: str,
    action_digest: str,
) -> dict[str, Any] | None:
    """Resolve the one downstream job accepted for a confirmed SSH plan."""
    rows = await conn.fetch(
        """SELECT id, job_id, status, run_kind, target_url, options
           FROM scans
           WHERE device_target_id=$1
             AND options->'hunt_dispatch'->>'hunt_action_id'=$2
             AND options->'hunt_dispatch'->>'budget_reservation_id'=$3
             AND options->'hunt_dispatch'->>'action_digest'=$4
             AND options->'hunt_dispatch'->>'capability_name'=
                 'device.ssh.execute_confirmed'
           ORDER BY created_at DESC LIMIT 2""",
        device_target_id,
        str(action_id),
        str(reservation_id),
        str(action_digest),
    )
    if len(rows) > 1:
        raise RuntimeError(
            "Confirmed SSH action created more than one downstream scan"
        )
    if not rows:
        return None
    row = rows[0]
    if not _devices._scan_queue_handoff_confirmed(row):
        return None
    return {
        "scan_id": str(row["id"]),
        "job_id": str(row["job_id"]),
        "status": "queued",
        "run_kind": str(row["run_kind"]),
        "device_target_id": str(device_target_id),
        "target": str(row["target_url"] or ""),
        "profile": "inventory",
        "safety_profile": "authenticated_active",
        "ui_url": f"/scans/{row['id']}",
    }


async def _require_executable_hunt_or_recorded_action(
    hunt_id: str, idempotency_key: str, *, capability_name: str = "",
) -> None:
    from hunt.recording import recording_run_allowed
    async with _pool().acquire() as conn:
        run = await _hunt_run_or_404(conn, hunt_id)
        if run["status"] in {"active", "awaiting_planner"} or recording_run_allowed(dict(run), capability_name):
            return
        recorded = await conn.fetchrow(
            "SELECT id FROM hunt_actions WHERE id=$1 AND hunt_run_id=$2",
            uuid.uuid5(uuid.UUID(str(run["id"])), f"hunt-capability:{idempotency_key}"),
            run["id"],
        )
    if recorded is None:
        raise HuntRefusal("hunt_not_runnable", f"Hunt is {run['status']}")


def _tls_admission_pair(run: Any, context: Mapping[str, Any], policy: Mapping[str, Any],
                        values: Mapping[str, Any]) -> tuple[str, int] | None:
    """The (address, port) a tls.inspect will handshake with, as its execution binds it."""
    try:
        target, origin = web_hunt_target(run, context, policy)
        if values.get("origin") is not None:
            target, origin = resolve_hunt_http_origin(target, values["origin"], policy), str(values["origin"])
    except (ValueError, HTTPException):
        return None
    return tls_pair(target, origin)


def _hunt_ledger_limits(budget: Mapping[str, Any]) -> dict[str, int]:
    from hunt.start_contract import hunt_ledger_limits
    return hunt_ledger_limits(budget)


def _hunt_nonexecuting_actual(
    requested: Mapping[str, int],
) -> dict[str, int]:
    """Charge admission while explicitly releasing every execution hold."""
    actual = {str(dimension): 0 for dimension in requested}
    if "agent_actions" in actual:
        actual["agent_actions"] = min(
            1,
            max(0, int(requested.get("agent_actions") or 0)),
        )
    return actual


def _worker_replay_actual(
    requested: Mapping[str, int], result: Mapping[str, Any],
) -> dict[str, int]:
    """Report only replay charges the worker says it settled in its ledger."""
    measured = result.get("budget_consumed")
    if not isinstance(measured, Mapping):
        return {}
    return {
        dimension: min(int(limit), max(0, int(measured[dimension])))
        for dimension, limit in requested.items()
        if dimension in measured
    }


async def _resume_parked_action(
    conn: Any, run: Any, action_id: uuid.UUID, existing_action: Any,
    granted_requests: list[dict[str, Any]],
) -> Any:
    """A parked action on retry: re-admitted, or settled ``blocked``.

    Granted, or still pending: the parked row is removed (inside the admission transaction) and
    the same action id goes through full admission below. A grant changes what admission
    allows and never skips it. A pending request whose refusal no longer applies (a person
    raised the budget by amendment, say) lets the action through; if it still applies, the
    refusal parks the action again under the same request and answers 409
    ``permission_required``. Denied, expired or withdrawn: the action settles ``blocked`` with
    ``permission_<status>`` and replays as such.
    """
    from hunt.recording import recording_run_allowed
    summary = _hunt_json(existing_action["result_summary"], {})
    outcome, parked_request = await parked_outcome(conn, dict(run), action_id, summary)
    if (outcome == "pending" and str(run["status"]) not in {"active", "awaiting_planner"}
            and not recording_run_allowed(dict(run), existing_action["capability_name"])):
        # An exhausted Hunt may recheck recording headroom after an operator's amendment;
        # target execution still waits for a decision or a resumed Hunt.
        assert parked_request is not None
        raise permission_required(parked_request, action_id, summary)
    if outcome in {"granted", "pending"}:
        assert parked_request is not None
        await conn.execute(
            "DELETE FROM hunt_actions WHERE id=$1 AND hunt_run_id=$2 AND status='awaiting_permission'",
            action_id, run["id"],
        )
        if outcome == "granted":
            granted_requests.append(parked_request)
        return None
    await close_parked_action(conn, run, action_id, parked_request)
    return await conn.fetchrow(
        """SELECT capability_name, status, input_summary, result_summary, receipt_id
           FROM hunt_actions WHERE id=$1 AND hunt_run_id=$2""",
        action_id, run["id"],
    )


async def _execute_hunt_capability_lifecycle(
    hunt_id: str,
    name: str,
    request: HuntCapabilityRequest,
    lifecycle: HuntActionLifecycle,
):
    from hunt.recording import evidence_recording, recorded_charge, recording_run_allowed
    prepared_network = None
    network_target = None
    network_policy = None
    prepared_browser = None
    browser_target = None
    device_adapter_name = None
    validated_device_input = None
    candidate_record = None
    call_approval_context = None
    spec = lifecycle.specification
    placement = lifecycle.placement
    is_network = placement == "worker_network"
    is_browser = placement == "worker_browser"
    is_http_worker = placement in {"worker_auth", "worker_http"}
    is_scanner = placement == "worker_scanner"
    is_device_control = placement == "device_control"
    is_device_http = placement == "device_http"
    is_device_queue = placement == "device_queue"
    is_device_ssh_proposal = placement == "device_ssh_proposal"
    is_device_adapter = placement in {
        "device_control", "device_http", "device_queue",
        "device_ssh_proposal",
    }
    action_id: uuid.UUID | None = None
    capability_input_digest = hashlib.sha256(json.dumps(
        request.input,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")).hexdigest()
    idempotency_key_digest = hashlib.sha256(
        request.idempotency_key.encode("utf-8")
    ).hexdigest()
    admission_action_status = "running"
    admission_result_summary: dict[str, Any] = {}
    durable_store = PostgresBudgetReservationStore()
    durable_reservation = None
    durable_action_digest: str | None = None
    durable_worker_id = (
        f"api:{str(os.environ.get('HOSTNAME') or 'local')[:64]}:{os.getpid()}"
    )
    durable_lease_seconds = 120

    def admission_input_summary() -> dict[str, Any]:
        # Built only for an action that is recorded (a replay never needs it).
        return {
            "schema_version": "hunt-capability-input-summary/v1",
            "input": _hunt_redacted_capability_input(name, request.input),
            "input_digest": capability_input_digest,
            "idempotency_key_sha256": idempotency_key_digest,
            # Record both origins explicitly. Old records without a marker remain unknown.
            "engine_work": is_engine_work(),
        }

    # Grants a pre-authorization applied on an earlier attempt, or the one a parked action
    # waited for; their use is recorded with the admission that uses them.
    granted_requests: list[dict[str, Any]] = []
    revalidated = False
    # A destination a person authorized is resolved again on its retry (D39): None until then,
    # then the refusal text or "" when it still resolves only to public addresses.
    granted_destination_refusal: str | None = None
    # Each pre-authorized grant costs one pass. The granted destination's DNS recheck happens at
    # most once and is not an admission attempt, so it does not spend one (destination,
    # capability and budget grants together used to exhaust the attempts).
    attempts = 0
    while attempts < MAX_ADMISSION_ATTEMPTS:
        attempts += 1
        admission_action_status = "running"
        admission_result_summary = {}
        durable_reservation = None
        durable_action_digest = None
        candidate_record = None
        call_approval_context = None
        prepared_network = network_target = network_policy = None
        prepared_browser = browser_target = None
        device_adapter_name = validated_device_input = None
        default_credential_claim = None
        try:
            async with _pool().acquire() as conn:
                async with conn.transaction():
                    run = await _hunt_run_or_404(conn, hunt_id, for_update=True)
                    action_id = uuid.uuid5(
                        uuid.UUID(str(run["id"])),
                        f"hunt-capability:{request.idempotency_key}",
                    )
                    existing_action = await conn.fetchrow(
                        """SELECT capability_name, status, input_summary, result_summary,
                                  receipt_id
                           FROM hunt_actions WHERE id=$1 AND hunt_run_id=$2""",
                        action_id,
                        run["id"],
                    )
                    if existing_action is not None:
                        existing_input = _hunt_json(existing_action["input_summary"], {})
                        if (
                            str(existing_action["capability_name"]) != name
                            or str(existing_input.get("input_digest") or "")
                            != capability_input_digest
                            or str(existing_input.get("idempotency_key_sha256") or "")
                            != idempotency_key_digest
                        ):
                            raise HuntRefusal(
                                "idempotency_key_reused",
                                "Hunt idempotency key was already used for another action",
                            )
                        if str(existing_action["status"]) == "awaiting_permission":
                            existing_action = await _resume_parked_action(
                                conn, run, action_id, existing_action, granted_requests,
                            )
                            if existing_action is None:
                                # The grant may have changed the Hunt (a budget amendment with
                                # resume, a policy flag): admit against the current row.
                                run = await _hunt_run_or_404(conn, hunt_id, for_update=True)
                    if existing_action is not None:
                        existing_summary = _hunt_json(
                            existing_action["result_summary"], {}
                        )
                        existing_status = str(existing_action["status"])
                        replayed_observations = await replay_observations(
                            conn, hunt_id=run["id"], action_id=action_id,
                            receipt_id=existing_action["receipt_id"], summary=existing_summary,
                        )
                        lifecycle.mark_replayed()
                        return {
                            "hunt_id": hunt_id,
                            "capability": name,
                            "action_id": str(action_id),
                            "idempotent_replay": True,
                            "status": existing_status,
                            "receipt_id": str(existing_action["receipt_id"] or "") or None,
                            "action_result": HuntActionResult(
                                hunt_id=str(run["id"]),
                                action_id=str(action_id),
                                capability_name=name,
                                target_kind=str(run["target_kind"]),
                                placement=placement,
                                status=(
                                    "success"
                                    if existing_status == "completed"
                                    else existing_status
                                ),
                                observations=replayed_observations,
                                errors=(
                                    (str(existing_summary.get("error")),)
                                    if existing_summary.get("error")
                                    else ()
                                ),
                                actual_budget=dict(
                                    existing_summary.get("budget_consumed") or {}
                                ),
                                partial=bool(existing_summary.get("partial")),
                                timed_out=bool(existing_summary.get("timed_out")),
                                execution_started=execution_started_from_budget(
                                    existing_summary.get("budget_consumed")
                                ),
                                parser_version=str(spec.output_schema),
                            ).public_dict(),
                            "result": existing_summary,
                        }
                    if run["status"] not in {"active", "awaiting_planner"} and not recording_run_allowed(dict(run), name):
                        raise HuntRefusal("hunt_not_runnable", f"Hunt is {run['status']}")
                    policy = _hunt_json(run["policy_json"], {})
                    context = _hunt_json(run["context_pack"], {})
                    target_context = (
                        dict(context.get("target") or {})
                        if isinstance(context.get("target"), Mapping)
                        else {}
                    )
                    if run["device_target_id"]:
                        current_target = await conn.fetchrow(
                            "SELECT primary_locator, is_active FROM device_targets WHERE id=$1",
                            run["device_target_id"],
                        )
                        frozen_locator = str(target_context.get("locator") or "").strip()
                        current_locator = str(
                            current_target["primary_locator"] if current_target else ""
                        ).strip()
                    else:
                        current_target = await conn.fetchrow(
                            "SELECT url, is_active FROM targets WHERE id=$1", run["target_id"],
                        )
                        frozen_locator = str(target_context.get("url") or "").strip()
                        current_locator = str(current_target["url"] if current_target else "").strip()
                    if not current_target or not current_target["is_active"]:
                        raise HuntRefusal("target_inactive", "Hunt target is no longer active")
                    if not frozen_locator or current_locator != frozen_locator:
                        raise HuntRefusal(
                            "target_locator_changed", "Hunt target locator changed after admission",
                        )
                    if name == "candidate.verify":
                        candidate_uuid = _uuid_or_400(
                            str(request.input.get("candidate_id") or ""), "candidate id",
                        )
                        candidate_record = await conn.fetchrow(
                            """SELECT c.* FROM investigation_candidates c
                               WHERE c.id=$1
                                 AND (($3::uuid IS NOT NULL AND c.target_id=$3) OR
                                      ($4::uuid IS NOT NULL AND c.device_target_id=$4))
                                 AND EXISTS (
                                     SELECT 1 FROM investigation_candidate_observations o
                                     WHERE o.candidate_id=c.id AND o.hunt_run_id=$2
                                 )""",
                            candidate_uuid, run["id"], run["target_id"], run["device_target_id"],
                        )
                        if candidate_record is None:
                            raise HTTPException(
                                status_code=404,
                                detail=investigation_candidates.NOT_OBSERVED_BY_THIS_HUNT,
                            )
                        if str(candidate_record["status"] or "") in {
                            "verified", "refuted", "expired",
                        }:
                            raise HTTPException(
                                status_code=409,
                                detail=f"Candidate is {candidate_record['status']}",
                            )
                        if not run["device_target_id"]:
                            # Refusals decided by the stored candidate alone are made here, before a
                            # verification is counted or any budget reserved: they send no traffic, so
                            # they must cost nothing.
                            try:
                                # A Hunt also verifies injection candidates, by the server's own
                                # proofs (hunt/injection_proof.py).
                                web_candidate_preflight(dict(candidate_record), injection_proofs=True)
                                # A network target names a host; the candidate names the service.
                                verification_service_origin(dict(candidate_record), current_locator)
                            except CandidateVerificationRefused as exc:
                                code = exc.reason_code or preflight_reason_code(exc.detail)
                                if code is None:
                                    raise HTTPException(
                                        status_code=exc.status_code, detail=exc.detail,
                                    ) from exc
                                raise HuntRefusal(
                                    code, exc.detail, status_code=exc.status_code,
                                    extra={"next_call": exc.next_call} if exc.next_call else None,
                                ) from exc
                    allowed = {item["name"] for item in _hunt_public(run, include_context=False)["capabilities"]}
                    if name not in allowed:
                        # D31: say what is missing (and raise a request when a person can allow it).
                        raise capability_refusal(run, name)
                    writes_http = request_verify_writes = False
                    workflow_http = name == "http.request" and bool(request.input.get("capture") or request.input.get("request_bindings"))
                    if name == "http.request":
                        try:
                            writes_http = require_http_request_authority(request.input, policy)
                        except ValueError as exc:
                            coded = http_authority_refusal(request.input, policy, str(exc))
                            if coded is not None:
                                raise coded from exc
                            raise HTTPException(status_code=403, detail=str(exc)) from exc
                    if name == "http.concurrent_batch":
                        try:
                            from capabilities.http_batch import batch_origins, batch_uses_write_method
                        except ModuleNotFoundError:
                            from api.capabilities.http_batch import batch_origins, batch_uses_write_method
                        try:
                            writes_http = batch_uses_write_method(request.input)
                            batch_declared_origins = batch_origins(request.input)
                        except ValueError as exc:
                            raise HTTPException(status_code=422, detail=str(exc)) from exc
                        if writes_http and policy.get("allow_state_changing_http") is not True:
                            raise HTTPException(
                                status_code=403,
                                detail="http.concurrent_batch with write methods requires allow_state_changing_http",
                            )
                        has_batch_identity = bool(
                            request.input.get("session_ref")
                            or agent_tools.normalize_principal_slot(request.input.get("as_principal")) != "anonymous"
                        )
                        if has_batch_identity and len(batch_declared_origins) > 1:
                            raise HTTPException(
                                status_code=422,
                                detail="authenticated http.concurrent_batch cannot mix multiple origins",
                            )
                        if has_batch_identity and batch_declared_origins:
                            top_origin = str(request.input.get("origin") or "").strip()
                            if top_origin and any(
                                o.rstrip("/").lower() != top_origin.rstrip("/").lower()
                                for o in batch_declared_origins
                            ):
                                raise HTTPException(
                                    status_code=422,
                                    detail="authenticated http.concurrent_batch item origins must match the batch origin",
                                )
                    else:
                        batch_declared_origins = []
                    if name == "authz.verify" and request.input.get("allow_state_changing") is True:
                        if policy.get("allow_state_changing_http") is not True:
                            raise HTTPException(
                                status_code=403,
                                detail="authz.verify with allow_state_changing=true requires allow_state_changing_http",
                            )
                        writes_http = True
                    if name == "collections.replay_active":
                        from capabilities.replay import require_hunt_replay_authority
                        try:
                            require_hunt_replay_authority(name, policy)
                        except ValueError as exc:
                            raise (replay_authority_refusal(policy) or HTTPException(
                                status_code=403, detail=str(exc),
                            )) from exc
                    principal_slot = (
                        agent_tools.normalize_principal_slot(request.input.get("as_principal"))
                        if name in {
                            "http.request", "http.concurrent_batch", "collections.replay_safe",
                            "collections.replay_active", "auth.session.establish",
                        }
                        else "anonymous"
                    )
                    if is_scanner:
                        # A scanner that can carry an identity runs as the named principal or
                        # session, under the approval rules http.request follows; one that cannot
                        # refuses it rather than run anonymously in its place. A body test needs
                        # the state-changing permission (hunt/scanner_identity.py).
                        principal_slot, captured_login = scanner_admission(name, request.input, policy)
                        workflow_http = workflow_http or captured_login
                    if name == "auth.session.establish":
                        try:
                            select_hunt_session_principal_reference(
                                context, principal_slot,
                            )
                        except CredentialReferenceError as exc:
                            raise HTTPException(status_code=403, detail=str(exc)) from exc
                    if name == "authz.verify" and request.input.get("primary_principal"):
                        try:
                            primary = select_hunt_immediate_principal_reference(context, "primary")
                            secondary = select_hunt_immediate_principal_reference(context, "secondary")
                            if primary["profile_id"] == secondary["profile_id"]:
                                raise CredentialReferenceError(
                                    "authorization proof requires distinct primary and secondary profiles"
                                )
                        except CredentialReferenceError as exc:
                            raise HTTPException(status_code=403, detail=str(exc)) from exc
                    # Every credential this action will use must still be attached to the Hunt's
                    # target at its selected version; the uses are recorded with the action below.
                    try:
                        credential_uses = await admit_action_credentials(
                            conn, run=run, capability=name,
                            capability_input=request.input, context=context,
                        )
                    except HuntCredentialRefusal as exc:
                        # Recorded on the Hunt (D35); another target's credential may be requested.
                        raise from_credential_refusal(exc) from exc
                    if name == "http.request":
                        # A saved login a person attached (hunt/saved_logins.py): its own grant, login
                        # URL and count, recorded with the action under this lock.
                        try:
                            from hunt.saved_logins import admit_saved_login
                        except ModuleNotFoundError:
                            from api.hunt.saved_logins import admit_saved_login
                        target_context = context.get("target") if isinstance(context.get("target"), Mapping) else {}
                        credential_uses = [*await admit_saved_login(
                            conn, run=run, values=request.input,
                            default_origin=target_context.get("url") or target_context.get("locator"),
                        ), *credential_uses]
                    if name in {"collections.replay_safe", "collections.replay_active"}:
                        principal = _hunt_managed_principal_reference(
                            _hunt_json(run["context_pack"], {}), principal_slot, capability=name,
                        )
                        principal_slot = (
                            str(principal["principal_slot"]) if principal is not None else "anonymous"
                        )
                    # Route by the capability's own placement, not by the target kind. A device Hunt
                    # now carries the web capabilities too, and sending every one of them down the
                    # device adapter meant `http.request` on a device answered "Native device Hunt
                    # adapter state is unavailable" instead of reaching the service.
                    if (
                        str(run["target_kind"]) == "device"
                        and not name.startswith("collections.")
                        and str(spec.hunt_executor or "").startswith("device")
                    ):
                        device_adapter_name = str(spec.adapter).split(".")[-1]
                        validated_device_input = dict(request.input)
                    uses_session = bool(
                        (
                            (name in {"http.request", "http.concurrent_batch", "browser.navigate", "browser.interact", "browser.workflow"}
                             or is_scanner)
                            and request.input.get("session_ref")
                        )
                        or (
                            name == "authz.verify"
                            and (
                                (request.input.get("primary_session_ref") and request.input.get("secondary_session_ref"))
                                or (request.input.get("primary_principal") and request.input.get("secondary_principal"))
                            )
                        )
                    )
                    if name == "authz.verify" and request.input.get("primary_bindings"):
                        # Two logins the Hunt captured itself: a workflow binding, admitted as
                        # http.request admits one (active testing, the approval, an active action).
                        if policy.get("active_testing") is not True:
                            raise HTTPException(status_code=403, detail=(
                                "authz.verify with captured logins requires this Hunt's active_testing permission"))
                        workflow_http = True
                    if name in {"artifact.inspect", "request.verify"}:
                        # A signed-in read takes http.request's identities, admitted as for it.
                        principal_slot, uses_session, workflow_http = artifact_read_identity(
                            request.input, policy)
                    if name == "request.verify":
                        request_verify_writes = request_verify_admission(request.input, policy)
                    # Forging a client address, proxy-override routing header, or crafted auth
                    # header is a distinct active authority, so any call sending them is metered
                    # and re-approved as an active action rather than escaping as passive HTTP.
                    request_header_names: set[str] = set()
                    if isinstance(request.input.get("headers"), Mapping):
                        request_header_names.update(
                            str(header).strip().lower() for header in request.input["headers"]
                        )
                    if name == "http.concurrent_batch":
                        batch_items_for_headers = (
                            [request.input["request"]]
                            if isinstance(request.input.get("request"), Mapping)
                            else [item for item in (request.input.get("requests") or ()) if isinstance(item, Mapping)]
                        )
                        for item in batch_items_for_headers:
                            if isinstance(item.get("headers"), Mapping):
                                request_header_names.update(
                                    str(header).strip().lower() for header in item["headers"]
                                )
                    is_priv_fn = getattr(agent_tools, "is_privileged_header", None)
                    if is_priv_fn is None:
                        try:
                            from agent_tools import is_privileged_header as is_priv_fn
                        except ModuleNotFoundError:
                            from api.agent_tools import is_privileged_header as is_priv_fn
                    forges_identity = bool(
                        (getattr(agent_tools, "IDENTITY_HEADERS", frozenset()) & request_header_names)
                        or any(is_priv_fn(h) for h in request_header_names)
                    )
                    # Sending a request to an operator-confirmed origin instead of the target's
                    # resolved address is at least as significant as forging a header: it is the
                    # act that demonstrates an edge bypass. Left on the capability's passive tier
                    # it consumed no active action and was never re-approved per call.
                    uses_direct_origin = bool(
                        str(request.input.get("via_address") or "").strip()
                    )
                    # Selecting another service port on the same authorized host is an
                    # active act and is re-metered/re-approved per call, for every
                    # HTTP-capable capability that accepts an origin (http.request and
                    # the scanner capabilities), not only http.request.
                    uses_service_origin = False
                    if (name in ARTIFACT_READ_CAPABILITIES or name == "request.verify") and request.input.get("origin") is None:
                        # A network target names a host, not a service: a read there names one,
                        # refused here at no cost rather than as an out-of-binding read.
                        original, read_base = web_hunt_target(run, context, policy)
                        if service_origin_changed(original, read_base):
                            raise HuntRefusal("artifact_origin_required", artifact_origin_required(name))
                    origins_to_validate: list[str] = []
                    if request.input.get("origin") is not None and (
                        name in {"http.request", "http.concurrent_batch", "tls.inspect", "auth.session.establish", "authz.verify", "request.verify"}
                        or name in ARTIFACT_READ_CAPABILITIES or is_scanner or is_browser
                    ):
                        origins_to_validate.append(str(request.input["origin"]))
                    if name == "http.concurrent_batch":
                        for item_origin in batch_declared_origins:
                            if item_origin not in origins_to_validate:
                                origins_to_validate.append(item_origin)
                    if origins_to_validate:
                        original, _ = web_hunt_target(run, context, policy)
                        for origin_value in origins_to_validate:
                            if is_scanner and (refused := scanner_destination_refusal(original, origin_value)):
                                raise refused
                            try:
                                selected = resolve_hunt_http_origin(original, origin_value, policy)
                            except ValueError as exc:
                                raise destination_refusal(
                                    original, origin_value, policy, principal_slot=principal_slot,
                                ) from exc
                            granted_origin = granted_destination(policy, origin_value)
                            if granted_origin is not None and not granted_origin.get("same_host"):
                                if granted_destination_refusal is None:
                                    # DNS never runs under the Hunt lock: resolve, then admit again.
                                    raise GrantedDestinationRecheck(origin_value)
                                if granted_destination_refusal:
                                    raise HuntRefusal("scope_destination_blocked", granted_destination_refusal)
                            if (granted_origin is not None and not granted_origin.get("same_host")
                                    and principal_slot != "anonymous"):
                                raise destination_refusal(
                                    original, origin_value, {}, principal_slot=principal_slot,
                                )
                            # A destination a person authorized for this Hunt is part of its
                            # authorized set, not another service picked by the planner.
                            uses_service_origin = uses_service_origin or (
                                granted_origin is None
                                and selected.allowed_origins != original.allowed_origins
                            )
                    elif name in {"collections.replay_safe", "collections.replay_active"}:
                        # Replay takes no planner origin; it follows the operator's collection
                        # binding, which may name another port on the same host. Anonymous replay
                        # to such a port is the same active act as http.request with an origin.
                        original, _ = web_hunt_target(run, context, policy)
                        uses_service_origin = collection_uses_service_origin(
                            original, context, request.input.get("collection_id"),
                        )
                    if name == "sqli.verify":
                        # A path with no parameter makes sqlmap inject into the path itself: refused
                        # here, before anything is reserved, with how to name the input to test.
                        _sqli_binding, sqli_base = web_hunt_target(run, context, policy)
                        sqli_path = str(request.input.get("path") or "")
                        if (refusal := sqli_injection_point_refusal(
                            urllib.parse.urljoin(sqli_base, sqli_path) if sqli_path else sqli_base,
                            request.input,
                        )):
                            raise HuntRefusal("sqli_injection_point_missing", refusal)
                    requires_call_approval = (
                        spec.requires_active_approval
                        or writes_http or workflow_http
                        or principal_slot != "anonymous"
                        or uses_session
                        or forges_identity
                        or uses_direct_origin
                        or uses_service_origin
                    )
                    if requires_call_approval and not policy.get("approval_receipt_id"):
                        # D32: say which approval is missing and why this call needs it.
                        raise approval_required_refusal(
                            name, principal_slot=principal_slot, uses_session=uses_session,
                            writes_http=writes_http or workflow_http, forges_identity=forges_identity,
                            uses_direct_origin=uses_direct_origin, uses_service_origin=uses_service_origin,
                        )
                    if requires_call_approval:
                        authority_context = _hunt_json(run["context_pack"], {})
                        target_context = authority_context.get("target") if isinstance(authority_context.get("target"), Mapping) else {}
                        target_url = str(target_context.get("url") or target_context.get("locator") or "")
                        call_approval_context = await _validate_approval_receipt_for_action(
                            conn, policy.get("approval_receipt_id"), target_url=target_url,
                            target_id=run["target_id"] or run["device_target_id"], action_name=f"hunt.capability:{name}",
                            command=name, risk_tier=(
                                "credential" if principal_slot != "anonymous" or uses_session
                                else "active" if forges_identity or uses_direct_origin or uses_service_origin or writes_http or workflow_http
                                else str(spec.risk_tier)
                            ), always_require_receipt=True,
                            require_target_binding=True,
                            require_expiry=True, created_by=f"hunt_v2:{hunt_id}",
                        )
                    validated_scope_receipt_id = str(policy.get("scope_receipt_id") or "") or None
                    if call_approval_context:
                        current_scope_receipt_id = str(
                            call_approval_context.get("scope_receipt_id") or ""
                        ) or None
                        if (
                            validated_scope_receipt_id
                            and current_scope_receipt_id != validated_scope_receipt_id
                        ):
                            raise HuntRefusal(
                                "approval_scope_changed",
                                "Hunt approval scope no longer matches its admitted policy",
                            )
                        validated_scope_receipt_id = current_scope_receipt_id
                    if name == "http.request" and request.input.get("request_bindings"):
                        # A secret found on another target goes only to a login a person allowed
                        # (secret.try); refused here, before anything is reserved.
                        try:
                            from hunt.secret_try import admit_secret_references
                        except ModuleNotFoundError:
                            from api.hunt.secret_try import admit_secret_references
                        await admit_secret_references(conn, run=run, values=request.input)
                        # A built-in default credential pair: bounded, paced and stopped per login.
                        try:
                            from hunt.default_credentials import admit_default_credentials
                        except ModuleNotFoundError:
                            from api.hunt.default_credentials import admit_default_credentials
                        default_credential_claim = await admit_default_credentials(
                            conn, run=run, values=request.input, policy=policy, context=context)
                    used = _hunt_json(run["budget_used_json"], {})
                    budget = _hunt_json(run["budget_json"], {})
                    if name in {"candidate.verify", "authz.verify"}:
                        if int(used.get("verifications") or 0) >= int(
                            budget.get("max_verifications") or 0
                        ):
                            # A raise is grantable; the Hunt itself keeps running (other actions
                            # never needed a verification).
                            raise verification_budget_refusal(run, used, budget)
                        used["verifications"] = int(used.get("verifications") or 0) + 1
                    limits = _hunt_ledger_limits(budget)
                    if is_network:
                        authority_context = _hunt_json(run["context_pack"], {})
                        target_context = authority_context.get("target") if isinstance(authority_context.get("target"), Mapping) else {}
                        try:
                            network_target, target_url = web_hunt_target(run, authority_context, policy)
                            network_policy = ScanPolicy(
                                active_testing=bool(policy.get("active_testing")),
                                allow_state_changing_http=bool(policy.get("allow_state_changing_http")),
                                network_discovery=bool(policy.get("network_discovery")),
                                subdomain_discovery=name == "subdomains.discover",
                                scope_receipt_id=validated_scope_receipt_id,
                                approval_receipt_id=policy.get("approval_receipt_id"),
                            )
                            prepared_network = network_capability_adapter(name).prepare(
                                target=network_target, args=request.input, policy=network_policy,
                                **({'context':authority_context} if name in {'ssh.connect', 'ssh.exec', 'ssh.close'} else {}),
                            )
                        except (CapabilityInputError, ValueError) as exc:
                            raise HTTPException(status_code=422, detail=str(exc)) from exc
                        charges = {
                            key: int(value) for key, value in prepared_network.estimated_budget.items()
                            if key in limits
                        }
                    elif is_browser:
                        authority_context = _hunt_json(run["context_pack"], {})
                        target_context = (
                            authority_context.get("target")
                            if isinstance(authority_context.get("target"), Mapping)
                            else {}
                        )
                        try:
                            browser_target, target_url = web_hunt_target(run, authority_context, policy)
                            prepared_browser = prepare_hunt_browser_action(name,
                                target=browser_target,
                                base_url=target_url,
                                args=request.input, context=authority_context,
                                policy={**policy, "scope_receipt_id": validated_scope_receipt_id},
                            )
                        except (BrowserCapabilityInputError, ValueError) as exc:
                            raise HTTPException(status_code=422, detail=str(exc)) from exc
                        charges = {
                            key: int(value)
                            for key, value in prepared_browser.estimated_budget.items()
                            if key in limits
                        }
                    else:
                        charges = {
                            key: int(value) for key, value in (
                                # The Hunt's own profile sizes a scanner call's hold. A longer
                                # hold the remaining ledger cannot fund steps down to the
                                # registry hold, which the worker also accepts.
                                agent_tools.affordable_hunt_scanner_hold(
                                    agent_tools.hunt_scanner_dispatch_budgets(
                                        name, **agent_tools.hunt_scanner_budget_context(
                                            run, request.input,
                                        ),
                                    ),
                                    limits=limits, used=used,
                                    capability_name=name,
                                ) if is_scanner else spec.budget_cost
                            ).items() if key in limits
                        }
                        if name == "authz.verify":
                            from capabilities.authz_modes import authz_call_budget
                            try:
                                charges.update(authz_call_budget(request.input))
                            except ValueError as exc:
                                raise HTTPException(422,str(exc)) from exc
                        if name == "http.concurrent_batch":
                            try:
                                from capabilities.http_batch import batch_budget_requirements
                            except ModuleNotFoundError:
                                from api.capabilities.http_batch import batch_budget_requirements
                            try:
                                batch_charges = batch_budget_requirements(
                                    request.input, max_redirect_hops=MAX_REDIRECT_HOPS,
                                )
                            except ValueError as exc:
                                raise HTTPException(422, str(exc)) from exc
                            charges.update({k: v for k, v in batch_charges.items() if k in limits})
                        if name == "candidate.verify":
                            assert candidate_record is not None
                            if str(run["target_kind"]) == "device":
                                contract_id = str(
                                    candidate_record["verifier_contract_id"] or ""
                                )
                                # A device verification performs no traffic itself: it queues a device scan
                                # that sweeps the inventory profile's ports and may fan out to web children
                                # with their own imported-request ceilings. A flat parent charge let a small
                                # reservation authorize all of it, so the Hunt's budget bound the parent
                                # action and nothing beneath it. Charge the complete fan-out instead, derived
                                # from the same constants it uses, so an unaffordable fan-out is refused at
                                # reservation rather than discovered as downstream traffic.
                                charges.update(device_agent.device_verification_fanout_budget(
                                    contract_id=contract_id,
                                    web_scan_type=_DEVICE_VERIFICATION_WEB_SCAN_TYPE,
                                    max_web_origins=(
                                        _DEVICE_VERIFICATION_MAX_WEB_ORIGINS
                                        if contract_id in _DEVICE_VERIFICATION_WEB_CONTRACTS
                                        else 0
                                    ),
                                ))
                                if contract_id == "device.service_exposure":
                                    locus = _hunt_json(
                                        candidate_record["canonical_locus"], {}
                                    )
                                    transport_dimension = (
                                        "udp_ports_attempted"
                                        if str(locus.get("transport") or "").lower() == "udp"
                                        else "tcp_ports_attempted"
                                    )
                                    charges[transport_dimension] = 1
                            else:
                                family = family_proof.canonical_family(
                                    candidate_record["family"]
                                )
                                charges.update(web_candidate_budget(
                                    str(candidate_record["family"] or family),
                                    dict(candidate_record),
                                ))
                                # A proof whose requests write (a GraphQL mutation locus) holds
                                # them above; it needs the same authority before anything is held.
                                writes = injection_proof.is_injection_family(
                                    str(candidate_record["family"] or family)
                                ) and injection_proof.sends_writes(dict(candidate_record))
                                if writes and not policy.get("allow_state_changing_http"):
                                    raise HTTPException(
                                        status_code=403,
                                        detail=(
                                            "Candidate verification requires state-changing "
                                            "HTTP authority for a proof that sends writes"
                                        ),
                                    )
                                if family in _AGENT_MUTATING_VERIFY_FAMILIES:
                                    if not policy.get("allow_state_changing_http"):
                                        raise HTTPException(
                                            status_code=403,
                                            detail=(
                                                "Candidate verification requires state-changing "
                                                "HTTP authority for this proof family"
                                            ),
                                        )
                                    charges["state_changing_requests"] = 12
                        if name == "http.request" and request.input.get("follow_redirects") is True:
                            # Reserve the complete same-origin redirect envelope before the
                            # first request. The planner cannot expand this fixed server limit.
                            charges["http_requests"] = 1 + MAX_REDIRECT_HOPS
                        if name == "http.request" and request.input.get("form_prefetch") is True:
                            # The form's page is read first (runtime/form_prefetch).
                            charges["http_requests"] = int(charges.get("http_requests") or 1) + 1
                        if validated_device_input is not None and device_adapter_name is not None:
                            # An SSH proposal is control-plane-only. The exact user-
                            # confirmed execution owns device fragility; proposing an
                            # immutable plan must not consume or block on it.
                            fragility_cost = (
                                0
                                if is_device_ssh_proposal
                                else device_agent.tool_fragility_cost(
                                    device_adapter_name, validated_device_input,
                                )
                            )
                            if fragility_cost:
                                charges["device_fragility_points"] = fragility_cost
                            if name == "device.service.verify":
                                transport_dimension = (
                                    "udp_ports_attempted"
                                    if validated_device_input.get("transport") == "udp"
                                    else "tcp_ports_attempted"
                                )
                                charges.pop(
                                    "tcp_ports_attempted"
                                    if transport_dimension == "udp_ports_attempted"
                                    else "udp_ports_attempted",
                                    None,
                                )
                                charges[transport_dimension] = 1
                    if writes_http and "state_changing_requests" not in charges:
                        charges["state_changing_requests"] = 1
                    if name == "request.verify" and request_verify_writes:
                        # Its requests are verifier writes, beside the planner's own write ceiling.
                        charges["verifier_write_requests"] = int(charges.get("http_requests") or 0)
                    if not evidence_recording(name):
                        charges["agent_actions"] = 1
                        if requires_call_approval:
                            charges["active_actions"] = 1
                    if spec.hunt_executor == "worker_replay":
                        from hunt.replay_selection import select_hunt_replay
                        selected_replay = await select_hunt_replay(conn, run=run, context=context,
                            values=request.input, capability_name=name, load_collection=_hunt_bound_collection)
                        charges["http_requests"] = len(selected_replay.request_ids)
                        charges["tool_wall_seconds"] = 60
                        if name == "collections.replay_active":
                            charges["state_changing_requests"] = selected_replay.writes
                    reserve_device_traffic(run, spec, charges)
                    # Hosts and ports are charged once per Hunt (hunt/distinct_accounting.py), after the
                    # device traffic envelope above, which counts every connection the action makes.
                    if is_network and prepared_network is not None:
                        charges = distinct_charge(context, prepared_network, charges)
                    if name == "tls.inspect":
                        # One port, whatever its handshakes; nothing more on a port already attempted.
                        tls_port = _tls_admission_pair(run, context, policy, request.input)
                        charges = distinct_port_charge(context, frozenset({tls_port} if tls_port else ()),
                                                       {**charges, "tcp_ports_attempted": 1})
                    if is_device_adapter or (run["device_target_id"] and spec.placement_requirements.get("network_reachability")):
                        try:
                            await require_device_admission(
                                conn, run, fragility=int(charges.get("device_fragility_points") or 0),
                                requests=(0 if is_device_queue or is_device_control or is_device_ssh_proposal
                                          else int(charges.get("device_fragility_points") or 1)),
                                scans=1 if is_device_queue else 0, capability_name=name,
                            )
                        except ValueError as exc:
                            raise HTTPException(status_code=409, detail=str(exc)) from exc
                    if not revalidated:  # once, whatever the admission attempts
                        lifecycle.advance("revalidated")
                        revalidated = True
                    worker_managed_budget = spec.hunt_executor == "worker_replay"
                    worker_durable_budget = spec.hunt_executor in {
                        "worker_network", "worker_scanner", "worker_browser",
                        "worker_auth", "worker_http",
                    }
                    api_managed_budget = spec.hunt_executor in {
                        "inline", "device_control", "device_http", "device_queue",
                        "device_ssh_proposal",
                    }
                    durable_budget = api_managed_budget or worker_durable_budget
                    if worker_managed_budget:
                        durable_action_digest = hunt_capability_action_digest(
                            hunt_id=run["id"],
                            action_id=action_id,
                            capability_name=name,
                            target_kind=str(run["target_kind"]),
                            target_id=run["device_target_id"] or run["target_id"],
                            capability_input=request.input,
                            requested_budget=charges,
                            scope_receipt_id=validated_scope_receipt_id,
                            approval_receipt_id=policy.get("approval_receipt_id"),
                        )
                    if is_device_http:
                        await conn.execute(
                            "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
                            f"device-http:{run['device_target_id']}",
                        )
                        device_http_in_flight = await conn.fetchval(
                            """SELECT EXISTS(
                                   SELECT 1
                                   FROM budget_reservations r
                                   JOIN hunt_runs h
                                     ON r.owner_kind='hunt' AND r.owner_id=h.id::text
                                   WHERE h.device_target_id=$1
                                     AND r.capability_name='device.http.probe'
                                     AND r.status IN ('reserved','running')
                               )""",
                            run["device_target_id"],
                        )
                        if device_http_in_flight:
                            raise HTTPException(
                                status_code=409,
                                detail="A device HTTP probe is already in flight for this Hunt",
                            )
                    if is_device_ssh_proposal:
                        ssh_proposal_in_flight = await conn.fetchval(
                            """SELECT EXISTS(
                                   SELECT 1 FROM budget_reservations
                                   WHERE owner_kind='hunt' AND owner_id=$1
                                     AND capability_name='device.ssh.propose'
                                     AND status IN ('reserved','running')
                               )""",
                            str(run["id"]),
                        )
                        if ssh_proposal_in_flight:
                            raise HTTPException(
                                status_code=409,
                                detail="An SSH proposal is already in flight for this Hunt",
                            )
                    if name in {"ssh.exec", "ssh.close"} and request.input.get("session_id"):
                        from .ssh_stream import require_ssh_session_available
                        require_ssh_session_available(get_redis(), base_queue=_get("AGENT_TOOL_QUEUE_NAME"),
                            hunt_id=hunt_id, session_id=request.input["session_id"])
                    # Long worker actions take at most two of each worker's three slots; a Hunt
                    # that already has the long slots of every live worker in flight is told to
                    # collect one first, at no cost. A call is long by the wall it is about to
                    # reserve.
                    await require_long_action_slot(conn, run, name, charges.get("tool_wall_seconds"),
                                                   workers=live_agent_tool_workers(get_redis),
                                                   engine_work=is_engine_work())
                    if durable_budget:
                        durable_action_digest = hunt_capability_action_digest(
                            hunt_id=run["id"],
                            action_id=action_id,
                            capability_name=name,
                            target_kind=str(run["target_kind"]),
                            target_id=run["device_target_id"] or run["target_id"],
                            capability_input=request.input,
                            requested_budget=charges,
                            scope_receipt_id=validated_scope_receipt_id,
                            approval_receipt_id=policy.get("approval_receipt_id"),
                        )
                        requested_reservation = DurableBudgetReservation.request(
                            owner_kind="hunt",
                            owner_id=str(run["id"]),
                            capability_name=name,
                            amounts=charges,
                        )
                        stored_reservation = await durable_store.create_requested(
                            conn,
                            action_id=str(action_id),
                            action_digest=durable_action_digest,
                            record=requested_reservation,
                        )
                        if stored_reservation.record.status != "requested":
                            raise HTTPException(
                                status_code=409,
                                detail="Hunt capability reservation is already active",
                            )
                        durable_lease_seconds = hunt_capability_lease_seconds(
                            charges, concurrent_wait=name == "candidate.verify",
                        )
                        try:
                            reserved_record, reserved_used = (
                                stored_reservation.record.reserve_against(
                                    limits=limits,
                                    consumed={
                                        key: int(used.get(key) or 0) for key in limits
                                    },
                                    lease_seconds=durable_lease_seconds,
                                )
                            )
                        except BudgetExceeded as exc:
                            # Refused before anything was reserved: the transaction rolls back
                            # (no reservation row), and the action is parked under its key for
                            # a budget.raise instead of a failed row that replayed the refusal
                            # forever, even after the budget was raised.
                            raise budget_refusal(
                                run, limits=limits, used=used, shortages=exc.shortages,
                                charges=charges, stops_hunt=not evidence_recording(name),
                            ) from exc
                        else:
                            durable_reservation = await durable_store.persist_transition(
                                conn,
                                previous=stored_reservation,
                                current=reserved_record,
                                ledger_after_hold=reserved_used,
                            )
                            used.update(reserved_used)
                            await conn.execute(
                                "UPDATE hunt_runs SET budget_used_json=$2, status=CASE WHEN status='budget_exhausted' THEN status ELSE 'active' END, "
                                "updated_at=NOW() WHERE id=$1",
                                run["id"],
                                json.dumps(used),
                            )
                            admission_action_status = "reserved"
                    elif not worker_managed_budget:
                        try:
                            reserved_used = reserve_budget_snapshot(
                                limits, {key: int(used.get(key) or 0) for key in limits}, charges,
                            )
                        except BudgetExceeded as exc:
                            raise budget_refusal(
                                run, limits=limits, used=used, shortages=exc.shortages,
                                charges=charges, stops_hunt=not evidence_recording(name),
                            ) from exc
                        else:
                            used.update(reserved_used)
                            await conn.execute("UPDATE hunt_runs SET budget_used_json=$2, status='active', updated_at=NOW() WHERE id=$1", run["id"], json.dumps(used))
                    # Once per request: an admission attempt that rolled back may have met it already.
                    for granted_request in {str(item["id"]): item for item in granted_requests}.values():
                        await record_grant_use(
                            conn, hunt_id=run["id"], action_id=action_id, request=granted_request,
                        )
                    await conn.execute(
                        """INSERT INTO hunt_actions (
                               id, hunt_run_id, capability_name, status, input_summary,
                               result_summary, completed_at
                           ) VALUES ($1,$2,$3,$4,$5,$6,
                                     CASE WHEN $4='failed' THEN NOW() ELSE NULL END)""",
                        action_id, run["id"], name,
                        admission_action_status,
                        json.dumps(admission_input_summary()),
                        json.dumps(admission_result_summary),
                    )
                    if admission_action_status != "failed":
                        await record_credential_uses(
                            conn, hunt_id=run["id"], action_id=action_id, uses=credential_uses,
                        )
                        if default_credential_claim is not None:
                            try:
                                from hunt.default_credentials import record_attempt
                            except ModuleNotFoundError:
                                from api.hunt.default_credentials import record_attempt
                            await record_attempt(conn, hunt_id=run["id"], action_id=action_id,
                                                 claim=default_credential_claim)
        except HuntRefusal as refusal:
            if getattr(refusal, "recheck_origin", None) is not None:
                granted_destination_refusal = await granted_destination_recheck(
                    _pool(), hunt_id, refusal.recheck_origin,
                ) or ""
                attempts -= 1
                continue
            if action_id is None or (not refusal.recorded and refusal.kind is None):
                raise
            # A refusal is recorded (or its action parked) in its own transaction: the one
            # that refused rolled back, so nothing was reserved or charged.
            granted_requests.append(await settle_refusal(
                _pool(), hunt_id=hunt_id, action_id=action_id, name=name,
                input_summary=admission_input_summary(), input_digest=capability_input_digest,
                refusal=refusal,
            ))
            continue
        break
    else:
        raise HTTPException(status_code=409, detail="Hunt admission did not settle; retry the same key")

    lifecycle.advance("admitted")
    assert action_id is not None

    if api_managed_budget:
        if durable_reservation is None or durable_action_digest is None:
            raise HTTPException(
                status_code=500,
                detail="Hunt capability reservation was not initialized",
            )
        pre_dispatch_terminal_status: str | None = None
        async with _pool().acquire() as conn:
            async with conn.transaction():
                dispatch_run = await _hunt_run_or_404(conn, hunt_id, for_update=True)
                latest_reservation = await durable_store.load(
                    conn,
                    durable_reservation.record.reservation_id,
                    for_update=True,
                )
                if dispatch_run["status"] not in {
                    "active", "awaiting_planner", "budget_exhausted"
                }:
                    pre_dispatch_terminal_status = str(dispatch_run["status"])
                    if (
                        latest_reservation is not None
                        and latest_reservation.record.status == "reserved"
                    ):
                        released = latest_reservation.record.release(
                            proof_not_started=True,
                            reason=f"hunt_{pre_dispatch_terminal_status}_before_dispatch",
                        )
                        await durable_store.persist_transition(
                            conn, previous=latest_reservation, current=released,
                        )
                        current_used = _hunt_json(dispatch_run["budget_used_json"], {})
                        current_ledger = {
                            key: int(current_used.get(key) or 0) for key in limits
                        }
                        reconciled_ledger = reconcile_budget_snapshot(
                            current_ledger, charges, {key: 0 for key in charges},
                        )
                        current_used.update(reconciled_ledger)
                        await conn.execute(
                            "UPDATE hunt_runs SET budget_used_json=$2, updated_at=NOW() WHERE id=$1",
                            dispatch_run["id"], json.dumps(current_used),
                        )
                        await conn.execute(
                            """UPDATE hunt_actions
                               SET status='cancelled', completed_at=NOW()
                               WHERE id=$1 AND hunt_run_id=$2 AND status='reserved'""",
                            action_id, dispatch_run["id"],
                        )
                else:
                    if (
                        latest_reservation is None
                        or latest_reservation.record.state_digest
                        != durable_reservation.record.state_digest
                        or latest_reservation.record.status != "reserved"
                    ):
                        raise HTTPException(
                            status_code=409,
                            detail="Hunt capability reservation changed before dispatch",
                        )
                    running_reservation = latest_reservation.record.start(
                        worker_id=durable_worker_id,
                        lease_seconds=durable_lease_seconds,
                    )
                    durable_reservation = await durable_store.persist_transition(
                        conn,
                        previous=latest_reservation,
                        current=running_reservation,
                    )
                    updated_action = await conn.execute(
                        """UPDATE hunt_actions
                           SET status='running', timeline_at=COALESCE(timeline_at, started_at), started_at=NOW()
                           WHERE id=$1 AND hunt_run_id=$2 AND status='reserved'""",
                        action_id,
                        dispatch_run["id"],
                    )
                    if not str(updated_action).endswith(" 1"):
                        raise HTTPException(
                            status_code=409,
                            detail="Hunt capability action changed before dispatch",
                        )
        if pre_dispatch_terminal_status is not None:
            raise HTTPException(
                status_code=409,
                detail=f"Hunt is {pre_dispatch_terminal_status}",
            )

    lifecycle.advance("dispatching")
    context = _hunt_json(run["context_pack"], {})

    def inline_web_target_binding() -> TargetBinding:
        return web_hunt_target(run, context, policy)[0]

    def inline_device_target_binding() -> TargetBinding:
        target_context = (
            dict(context.get("target") or {})
            if isinstance(context.get("target"), Mapping)
            else {}
        )
        locator = str(target_context.get("locator") or "").strip()
        return TargetBinding(
            target_id=str(run["device_target_id"]),
            target_kind="device",
            canonical_host=locator,
            environment=str(target_context.get("environment") or "unknown"),
            scope_receipt_id=validated_scope_receipt_id,
        )

    def inline_hunt_target_binding() -> TargetBinding:
        return (
            inline_device_target_binding()
            if str(run["target_kind"]) == "device"
            else inline_web_target_binding()
        )

    async def dispatch_registered_adapter(
        adapter: Any,
        *,
        target: TargetBinding,
        requested_budget: Mapping[str, int],
        adapter_managed_cancellation: bool = False,
    ) -> Any:
        """Execute a local adapter through the same native Hunt dispatcher."""
        action_request = HuntActionRequest(
            hunt_id=str(run["id"]),
            action_id=str(action_id),
            capability_name=name,
            target=target,
            capability_input=request.input,
            requested_budget=requested_budget,
            reservation_id=(
                durable_reservation.record.reservation_id
                if durable_reservation is not None
                else None
            ),
            action_digest=durable_action_digest,
            traffic_attribution=(policy.get("traffic_attribution") is not False),
        )
        factory = RegisteredHuntAdapterFactory({
            spec.adapter: lambda _spec, _request: adapter,
        })
        # Prime once before dispatch: the executor's pre-execution barrier is the only chance to
        # stop an adapter that never heartbeats, and a Hunt cancelled while this action queued
        # must not reach the target at all.
        watch = HuntCancellationWatch(_pool, run["id"])
        await watch.refresh(force=True)
        return await HUNT_ACTION_DISPATCHER.execute(
            action_request,
            factory,
            heartbeat=watch.heartbeat(),
            cancelled=watch.cancelled,
            adapter_managed_cancellation=adapter_managed_cancellation,
        )

    async def inspect_bound_collections() -> dict[str, Any]:
        refs = [
            dict(item)
            for item in context.get("request_collections") or []
            if isinstance(item, Mapping)
        ]
        return {
            "ok": True,
            "collections": refs[:200],
            "count": len(refs),
            "secret_values_visible": False,
        }

    device_adapter_state: dict[str, Any] | None = None
    if is_device_adapter:
        try:
            native_device_policy = DeviceHuntPolicyState.from_mapping(
                context.get("device_policy_state") or {}
            )
        except ValueError as exc:
            # Historical device-agent state is readable through its legacy
            # routes, but it never becomes executable authority for V2 Hunt.
            raise HTTPException(
                status_code=409,
                detail="Native device Hunt policy state is unavailable",
            ) from exc
        device_adapter_state = native_device_policy.adapter_state(
            credential_refs=[
                dict(item)
                for item in context.get("credential_refs") or []
                if isinstance(item, Mapping)
            ],
            collection_refs=[
                dict(item)
                for item in context.get("request_collections") or []
                if isinstance(item, Mapping)
            ],
            runtime=(
                context.get("device_runtime")
                if isinstance(context.get("device_runtime"), Mapping)
                else {}
            ),
            allow_state_changing_requests=bool(
                policy.get("allow_state_changing_http")
            ),
        )

    device_adapter_state_before = (
        copy.deepcopy(device_adapter_state)
        if device_adapter_state is not None
        else {}
    )
    execution_started = time.perf_counter()
    status, result = "failed", {}
    capability_execution = None
    tls_attempted_pair: tuple[str, int] | None = None
    # Set when the verifier refused before any request reached the target: settlement then
    # releases the whole reservation and the verification slot instead of the conservative hold.
    verification_refused_before_traffic = False
    try:
        if name == "candidate.verify":
            assert candidate_record is not None

            async def verify_hunt_candidate_operation() -> dict[str, Any]:
                candidate_uuid = _uuid_or_400(
                    str(request.input.get("candidate_id") or ""), "candidate id",
                )
                verification = await _execute_hunt_candidate_verification(
                    run=run,
                    context=context,
                    policy=policy,
                    candidate_uuid=candidate_uuid,
                    action_id=action_id,
                    start_by=verification_start_by(
                        durable_reservation.record.lease_expires_at,
                        durable_reservation.record.requested,
                    ),
                    family=str(candidate_record["family"] or ""),
                )
                return _candidate_verification_action_result(candidate_uuid, verification)

            candidate_adapter = ControlPlaneExecutionAdapter(
                specification=spec,
                operation=verify_hunt_candidate_operation,
                requested_budget=durable_reservation.record.requested,
                redacted_execution=_hunt_redacted_capability_input(
                    name, request.input,
                ),
                blocked_exceptions=(HTTPException,),
                conservative_full_budget=True,
                unstarted_exceptions=(VerificationRefused,),
                measured_wall=True,
                # Requests and state-changing requests settle to what the workflow reports it sent.
                settle=verification_traffic_charge,
            )
            capability_execution = await dispatch_registered_adapter(
                candidate_adapter,
                target=inline_hunt_target_binding(),
                requested_budget=durable_reservation.record.requested,
            )
            result = candidate_adapter.result
            verification_refused_before_traffic = isinstance(
                candidate_adapter.blocked_exception, VerificationRefused,
            )
            refusal_detail = getattr(candidate_adapter.blocked_exception, "detail", None)
            if verification_refused_before_traffic and isinstance(refusal_detail, Mapping):
                # D34: the code stays machine-readable in the action, not a repr string.
                result = {**result, **{
                    key: refusal_detail[key]
                    for key in ("reason_code", "message", "slot", "profile_id", "violation", "next_call", "missing_for")
                    if key in refusal_detail
                }, "error": str(refusal_detail.get("reason_code") or refusal_detail.get("error") or "")[:120]}
            if candidate_adapter.blocked_exception is not None:
                raise candidate_adapter.blocked_exception
        elif name in ASSET_ACTION_NAMES:
            from .asset_actions import execute_asset_action
            asset_adapter = ControlPlaneExecutionAdapter(
                specification=spec,
                operation=lambda: execute_asset_action(_pool(), run, name, request.input),
                requested_budget=durable_reservation.record.requested,
                redacted_execution=_hunt_redacted_capability_input(name, request.input),
                blocked_exceptions=(HTTPException,),
                conservative_full_budget=True,
            )
            capability_execution = await dispatch_registered_adapter(asset_adapter,
                target=inline_hunt_target_binding(), requested_budget=durable_reservation.record.requested)
            result = asset_adapter.result
            if asset_adapter.blocked_exception is not None:
                raise asset_adapter.blocked_exception
        elif name == "collections.inspect":
            collection_adapter = ControlPlaneExecutionAdapter(
                specification=spec,
                operation=inspect_bound_collections,
                requested_budget=durable_reservation.record.requested,
                redacted_execution={},
                blocked_exceptions=(HTTPException,),
            )
            capability_execution = await dispatch_registered_adapter(
                collection_adapter,
                target=inline_hunt_target_binding(),
                requested_budget=durable_reservation.record.requested,
            )
            result = collection_adapter.result
        elif name == "secrets.inspect":
            async def inspect_discovered_secrets() -> dict[str, Any]:
                try:
                    from hunt.discovered_secrets import list_for_target
                except ModuleNotFoundError:
                    from api.hunt.discovered_secrets import list_for_target
                try:
                    from hunt.discovered_secrets import planner_view
                except ModuleNotFoundError:
                    from api.hunt.discovered_secrets import planner_view
                try:
                    from hunt.secret_try import related_secrets
                except ModuleNotFoundError:
                    from api.hunt.secret_try import related_secrets
                async with _pool().acquire() as conn:
                    listed = [planner_view(row, run.get("target_id")) for row in
                              await list_for_target(conn, run.get("target_id"), usable_only=True)]
                    # Secrets of related targets (same root domain or host asset), metadata only:
                    # a person decides each try on this Hunt's login (secret.try).
                    related = await related_secrets(conn, run["target_id"]) if run.get("target_id") else []
                return {
                    "ok": True,
                    "secrets": listed,
                    "count": len(listed),
                    "related_target_secrets": related,
                    "secret_values_visible": False,
                    "observation": {
                        "kind": "discovered_secret_observation",
                        "capability": "secrets.inspect",
                        "status": "success",
                        "count": len(listed),
                    },
                }

            secrets_adapter = ControlPlaneExecutionAdapter(
                specification=spec,
                operation=inspect_discovered_secrets,
                requested_budget=durable_reservation.record.requested,
                redacted_execution={},
                blocked_exceptions=(HTTPException,),
            )
            capability_execution = await dispatch_registered_adapter(
                secrets_adapter,
                target=inline_hunt_target_binding(),
                requested_budget=durable_reservation.record.requested,
            )
            result = secrets_adapter.result
        elif name in {"findings.create", "findings.update", "findings.delete"}:
            async def mutate_hunt_finding() -> dict[str, Any]:
                try:
                    if name == "findings.create":
                        operation = _hunt_finding_actions.create_hunt_finding
                    elif name == "findings.update":
                        operation = _hunt_finding_actions.update_hunt_finding
                    else:
                        operation = _hunt_finding_actions.delete_hunt_finding
                    return await operation(
                        _pool(),
                        hunt_id=run["id"],
                        action_id=action_id,
                        values=request.input,
                    )
                except _hunt_finding_actions.HuntFindingActionError as exc:
                    raise HTTPException(status_code=422, detail=str(exc)) from exc

            finding_adapter = ControlPlaneExecutionAdapter(
                specification=spec,
                operation=mutate_hunt_finding,
                requested_budget=durable_reservation.record.requested,
                redacted_execution=_hunt_redacted_capability_input(
                    name, request.input,
                ),
                blocked_exceptions=(HTTPException,),
                conservative_full_budget=True,
                # A refused write rolled back before recording anything, and an existing record
                # returned unchanged wrote nothing: neither spends a record unit.
                unstarted_exceptions=(HTTPException,),
                settle=recorded_charge,
            )
            capability_execution = await dispatch_registered_adapter(
                finding_adapter,
                target=inline_hunt_target_binding(),
                requested_budget=durable_reservation.record.requested,
            )
            result = finding_adapter.result
            if finding_adapter.blocked_exception is not None:
                raise finding_adapter.blocked_exception
        elif name == "collections.select":
            collection_adapter = ControlPlaneExecutionAdapter(
                specification=spec,
                operation=lambda: _hunt_select_collection(
                    run, context, request.input,
                ),
                requested_budget=durable_reservation.record.requested,
                redacted_execution=_hunt_redacted_capability_input(
                    name, request.input,
                ),
                blocked_exceptions=(HTTPException,),
            )
            capability_execution = await dispatch_registered_adapter(
                collection_adapter,
                target=inline_hunt_target_binding(),
                requested_budget=durable_reservation.record.requested,
            )
            result = collection_adapter.result
            if collection_adapter.blocked_exception is not None:
                raise collection_adapter.blocked_exception
        elif name in {"collections.replay_safe", "collections.replay_active"}:
            if durable_action_digest is None:
                raise RuntimeError("Replay action digest was not initialized")
            result = await _enqueue_hunt_replay_capability(
                run,
                context,
                request.input,
                action_id=action_id,
                action_digest=durable_action_digest,
                capability_name=name,
            )
        elif device_adapter_name is not None and validated_device_input is not None:
            # Chosen above by the capability's placement, so a web capability in a device Hunt
            # takes the ordinary path below rather than asserting its way into this one.
            device_state = device_adapter_state
            if not isinstance(device_state, dict):
                raise HTTPException(
                    status_code=409,
                    detail="Native device Hunt adapter state is unavailable",
                )
            queue_correlation_token = None
            if is_device_queue:
                if durable_reservation is None or durable_action_digest is None:
                    raise RuntimeError(
                        "Device queue reservation disappeared before dispatch"
                    )
                queue_correlation_token = _devices._HUNT_DEVICE_QUEUE_CORRELATION.set({
                    "schema_version": "hunt-device-dispatch/v1",
                    "hunt_id": str(run["id"]),
                    "hunt_action_id": str(action_id),
                    "budget_reservation_id": (
                        durable_reservation.record.reservation_id
                    ),
                    "action_digest": durable_action_digest,
                    "capability_name": name,
                })
            try:
                device_adapter = DeviceExecutionAdapter(
                    specification=spec,
                    operation=lambda: _devices._execute_device_capability_operation(
                        run_id=run["id"],
                        device_target_id=run["device_target_id"],
                        safety_profile=str(
                            policy.get("device_fragility_profile")
                            or "safe_remote"
                        ),
                        approval_receipt_id=policy.get("approval_receipt_id"),
                        state=device_state,
                        name=device_adapter_name,
                        args=validated_device_input,
                    ),
                    requested_budget=(
                        durable_reservation.record.requested
                        if durable_reservation is not None
                        else charges
                    ),
                    redacted_execution=_hunt_redacted_capability_input(
                        name, validated_device_input,
                    ),
                    state=device_state,
                    blocked_exceptions=(HTTPException,),
                )
                capability_execution = await dispatch_registered_adapter(
                    device_adapter,
                    target=inline_device_target_binding(),
                    requested_budget=(
                        durable_reservation.record.requested
                        if durable_reservation is not None
                        else charges
                    ),
                )
                result = device_adapter.result
                if device_adapter.blocked_exception is not None:
                    raise device_adapter.blocked_exception
            finally:
                if queue_correlation_token is not None:
                    _devices._HUNT_DEVICE_QUEUE_CORRELATION.reset(
                        queue_correlation_token
                    )
        elif is_http_worker:
            if durable_reservation is None or durable_action_digest is None:
                raise RuntimeError(
                    "HTTP capability reservation was not initialized"
                )
            result = await _enqueue_canonical_http_capability(
                capability_name=name,
                capability_input=request.input,
                expected_budget=durable_reservation.record.requested,
                timeout_ms=int(spec.default_timeout_ms),
                hunt_id=str(run["id"]),
                action_id=str(action_id),
                reservation_id=durable_reservation.record.reservation_id,
                action_digest=durable_action_digest,
                queue_seconds=durable_lease_seconds,
            )
        elif is_browser:
            if (
                durable_reservation is None
                or durable_action_digest is None
                or prepared_browser is None
                or browser_target is None
            ):
                raise RuntimeError(
                    "Browser capability reservation was not initialized"
                )
            result = await _enqueue_canonical_browser_capability(
                capability_name=name,
                capability_input=request.input,
                expected_input_digest=prepared_browser.input_digest,
                expected_budget=prepared_browser.estimated_budget,
                timeout_ms=max(
                    1_000,
                    int(
                        prepared_browser.estimated_budget.get(
                            "tool_wall_seconds"
                        ) or 1
                    ) * 1_000,
                ),
                hunt_id=str(run["id"]),
                action_id=str(action_id),
                reservation_id=durable_reservation.record.reservation_id,
                action_digest=durable_action_digest,
                queue_seconds=durable_lease_seconds,
            )
        elif is_network:
            assert prepared_network is not None and network_target is not None and network_policy is not None
            if durable_reservation is None or durable_action_digest is None:
                raise RuntimeError("Network capability reservation was not initialized")
            result = await _enqueue_canonical_network_capability(
                capability_name=name, capability_input=request.input,
                expected_input_digest=prepared_network.input_digest,
                expected_budget=prepared_network.estimated_budget,
                timeout_ms=max(1_000, int(prepared_network.estimated_budget.get("tool_wall_seconds") or 1) * 1_000),
                hunt_id=str(run["id"]), action_id=str(action_id),
                reservation_id=durable_reservation.record.reservation_id,
                action_digest=durable_action_digest, queue_seconds=durable_lease_seconds,
            )
        elif is_scanner:
            if durable_reservation is None or durable_action_digest is None:
                raise RuntimeError(
                    "Scanner capability reservation was not initialized"
                )
            result = await _enqueue_canonical_scanner_capability(
                capability_name=name,
                capability_input=request.input,
                # The wait follows the reserved wall, so a longer per-profile hold is not
                # cancelled at the registry default while it is still running.
                timeout_ms=agent_tools.hunt_scanner_timeout_ms(
                    spec.default_timeout_ms, durable_reservation.record.requested,
                ),
                hunt_id=str(run["id"]),
                action_id=str(action_id),
                reservation_id=durable_reservation.record.reservation_id,
                action_digest=durable_action_digest,
                queue_seconds=durable_lease_seconds,
            )
        elif name == "tls.inspect":
            # A device Hunt records a bare locator, not a "url": resolve the
            # origin the same way the HTTP binding does so this does not raise
            # KeyError, and bind as the actual target kind (device/network are
            # allowed by the adapter, not only web/api).
            tls_target, tls_origin = web_hunt_target(run, context, policy)
            # An explicit HTTPS service origin on the same authorized host lets
            # tls.inspect examine a service on any port (e.g. https://host:8443)
            # instead of only the target's stored origin.
            if request.input.get("origin") is not None:
                try:
                    tls_target = resolve_hunt_http_origin(
                        tls_target, request.input["origin"], policy,
                    )
                except ValueError as exc:
                    raise HTTPException(status_code=422, detail=str(exc)) from exc
                tls_origin = str(request.input["origin"])
            tls_budget = (
                durable_reservation.record.requested
                if durable_reservation is not None
                else charges
            )
            tls_attempted_pair = tls_pair(tls_target, tls_origin)

            async def inspect_tls_port() -> dict[str, Any]:
                # The handshakes attempt one port: charged once per Hunt (hunt/port_accounting.py).
                return tls_port_usage(await inspect_tls_origin(
                    tls_origin, target=tls_target,
                    timeout_seconds=int(tls_budget.get("tool_wall_seconds") or 1),
                ), tls_budget)

            tls_adapter = TlsInspectionExecutionAdapter(
                specification=spec,
                operation=inspect_tls_port,
                requested_budget=tls_budget,
                redacted_execution=_hunt_redacted_capability_input(
                    name, request.input,
                ),
            )
            capability_execution = await dispatch_registered_adapter(
                tls_adapter,
                target=tls_target,
                requested_budget=tls_budget,
            )
            result = tls_adapter.result
        else:
            raise HTTPException(status_code=422, detail="Capability adapter is not executable")
        if capability_execution is not None:
            status = (
                "completed"
                if capability_execution.status == "success"
                else capability_execution.status
            )
        elif result.get("status") == "cancelled":
            status = "cancelled"
        elif result.get("refusal_stage") == "dispatch":
            status = "blocked"  # the worker refused it before any traffic and released it (D39)
        elif result.get("partial") or result.get("status") == "partial":
            status = "partial"
        else:
            status = "completed" if result.get("ok") or result.get("status") in {"success", "queued"} else "failed"
    except HTTPException:
        status = "blocked"
        raise
    except Exception as exc:
        status = "failed"
        result = {"ok": False, "error": f"capability_fault:{type(exc).__name__}"}
    finally:
        lifecycle.advance("persisting")
        async with _pool().acquire() as conn:
            receipt_id = None
            receipt_payload = locals().get("result", {})
            device_queue_state_advanced = bool(
                is_device_queue
                and int(
                    (device_adapter_state or {}).get("scans_queued") or 0
                )
                > int(
                    device_adapter_state_before.get("scans_queued")
                    or 0
                )
            )
            device_queue_enqueued = device_queue_state_advanced
            if is_device_queue:
                correlated_scans = await conn.fetch(
                    """SELECT id, job_id, status, run_kind, options
                       FROM scans
                       WHERE device_target_id=$1
                         AND options->'hunt_dispatch'->>'hunt_action_id'=$2
                         AND options->'hunt_dispatch'->>'capability_name'=$3
                       ORDER BY created_at DESC LIMIT 2""",
                    run["device_target_id"],
                    str(action_id),
                    name,
                )
                if len(correlated_scans) > 1:
                    raise RuntimeError(
                        "Device queue action created more than one downstream scan"
                    )
                correlated_scan = correlated_scans[0] if correlated_scans else None
                device_queue_enqueued = bool(
                    correlated_scan
                    and _devices._scan_queue_handoff_confirmed(correlated_scan)
                )
                if device_queue_state_advanced and not device_queue_enqueued:
                    raise RuntimeError(
                        "Device queue reported success without a downstream scan"
                    )
                if device_queue_enqueued and not device_queue_state_advanced:
                    device_state = dict(device_adapter_state or {})
                    device_state["scans_queued"] = (
                        int(device_state.get("scans_queued") or 0) + 1
                    )
                    device_adapter_state = device_state
                    recovered_queue = {
                        "scan_id": str(correlated_scan["id"]),
                        "job_id": str(correlated_scan["job_id"]),
                        "status": "queued",
                        "run_kind": str(correlated_scan["run_kind"]),
                        "device_target_id": str(run["device_target_id"]),
                    }
                    result = {
                        "ok": True,
                        "queued": recovered_queue,
                        "partial": True,
                        "audit_warning": (
                            "Downstream device job was queued before response "
                            "finalization failed"
                        ),
                    }
                    receipt_payload = result
                    status = "partial"
            proposed_ssh_plan: dict[str, Any] | None = None
            if is_device_ssh_proposal:
                try:
                    proposed_ssh_plan = _hunt_device_ssh_proposal_delta(
                        device_adapter_state_before,
                        device_adapter_state or {},
                        receipt_payload if isinstance(receipt_payload, Mapping) else {},
                        hunt_id=run["id"],
                        device_target_id=run["device_target_id"],
                    )
                except (TypeError, ValueError):
                    logger.exception(
                        "SSH proposal did not produce one receipt-bound immutable plan",
                        extra={"hunt_id": hunt_id, "action_id": str(action_id)},
                    )
                    status = "failed"
                    result = {
                        "ok": False,
                        "error": "ssh_proposal_receipt_mismatch",
                    }
                    receipt_payload = result
            device_ssh_plan_proposed = proposed_ssh_plan is not None
            device_http_attempted = bool(
                is_device_http
                and int(
                    (device_adapter_state or {}).get(
                        "device_http_requests_used"
                    )
                    or 0
                )
                > int(
                    device_adapter_state_before.get(
                        "device_http_requests_used"
                    )
                    or 0
                )
            )
            actual_charges: dict[str, int] = {"agent_actions": 1}
            if requires_call_approval:
                actual_charges["active_actions"] = 1
            measured = (
                receipt_payload.get("budget_consumed")
                if isinstance(receipt_payload, dict) and isinstance(receipt_payload.get("budget_consumed"), Mapping)
                else {}
            )
            for dimension, amount in measured.items():
                if dimension in charges:
                    actual_charges[dimension] = min(int(charges[dimension]), max(0, int(amount)))
            if worker_managed_budget:
                actual_charges = _worker_replay_actual(
                    charges, receipt_payload if isinstance(receipt_payload, Mapping) else {},
                )
            if capability_execution is not None:
                actual_charges = dict(capability_execution.actual_budget)
            elapsed_wall = max(0, math.ceil(time.perf_counter() - execution_started))
            if (
                api_managed_budget
                and capability_execution is None
                and (status != "blocked" or device_http_attempted)
                and "tool_wall_seconds" in charges
            ):
                actual_charges["tool_wall_seconds"] = min(
                    int(charges["tool_wall_seconds"]), max(1, elapsed_wall),
                )
            if (
                is_device_queue
                and device_queue_enqueued
            ):
                for dimension in (
                    "tcp_ports_attempted",
                    "udp_ports_attempted",
                    "device_fragility_points",
                ):
                    if dimension in charges:
                        actual_charges[dimension] = int(charges[dimension])
            if status == "blocked" and not worker_managed_budget:
                actual_charges = _hunt_blocked_actual(
                    charges,
                    actual_charges,
                    executed=capability_execution is not None,
                    enqueued=bool(device_queue_enqueued),
                    device_http_attempted=bool(device_http_attempted),
                    elapsed_wall=elapsed_wall,
                )
            if verification_refused_before_traffic:
                actual_charges = unstarted_refusal_charges(charges)
            if (
                is_device_queue
                and not device_queue_enqueued
            ):
                actual_charges = _hunt_nonexecuting_actual(charges)
            elif (
                is_device_ssh_proposal
                and not device_ssh_plan_proposed
            ):
                actual_charges = _hunt_nonexecuting_actual(charges)
            elif is_device_ssh_proposal:
                actual_charges["tool_wall_seconds"] = min(
                    int(charges.get("tool_wall_seconds") or 0),
                    max(1, elapsed_wall),
                )
            elif is_device_http:
                actual_charges["http_requests"] = min(
                    1 if device_http_attempted else 0,
                    int(charges.get("http_requests") or 0),
                )
                actual_charges["device_fragility_points"] = min(
                    1 if device_http_attempted else 0,
                    int(charges.get("device_fragility_points") or 0),
                )
            elif name == "http.request" and capability_execution is None:
                followed = max(
                    0,
                    min(
                        MAX_REDIRECT_HOPS,
                        int(
                            (receipt_payload.get("hops_followed") or 0)
                            if isinstance(receipt_payload, Mapping) else 0
                        ),
                    ),
                )
                prefetched = min(1, int((receipt_payload.get("prefetch_requests") or 0)
                                        if isinstance(receipt_payload, Mapping) else 0))
                actual_charges["http_requests"] = min(
                    int(charges.get("http_requests") or 0), 1 + followed + prefetched,
                )
            elif name in {"collections.replay_safe", "collections.replay_active"} and not worker_managed_budget and isinstance(receipt_payload, dict):
                actual_charges["http_requests"] = min(
                    int(charges.get("http_requests") or 0), max(0, int(receipt_payload.get("replayed") or 0)),
                )
                actual_charges["tool_wall_seconds"] = min(int(charges.get("tool_wall_seconds") or 0), elapsed_wall)
            if is_device_adapter and isinstance(device_adapter_state, dict):
                before_device_state = dict(device_adapter_state_before)
                device_adapter_state["fragility_used"] = (
                    int(before_device_state.get("fragility_used") or 0)
                    + int(actual_charges.get("device_fragility_points") or 0)
                )
                if is_device_http and device_http_attempted:
                    device_adapter_state["health_observed"] = True
                    device_adapter_state["health_failed"] = status in {
                        "failed", "blocked"
                    }
            reconciled_used = dict(used)
            settlement_status = "not_attempted"
            is_partial = bool(
                isinstance(receipt_payload, dict)
                and (receipt_payload.get("partial") or receipt_payload.get("status") == "partial")
            )
            receipt_capability_input = _hunt_redacted_capability_input(
                name,
                request.input,
            )
            receipt_contract_payload = (
                dict(receipt_payload)
                if isinstance(receipt_payload, Mapping)
                else {}
            )
            if verification_refused_before_traffic:
                receipt_contract_payload["execution_started"] = False
            if capability_execution is not None:
                normalized_observations = [
                    dict(item) for item in capability_execution.observations
                ]
                receipt_contract_payload["receipt_observations"] = (
                    normalized_observations
                )
                if isinstance(receipt_payload, dict):
                    # The action summary powers idempotent API/CLI/UI replays;
                    # keep the same normalized, content-free observations as
                    # the immutable capability receipt.
                    receipt_payload["observations"] = normalized_observations
                    receipt_payload["partial"] = bool(
                        capability_execution.partial
                    )
                    receipt_payload["timed_out"] = bool(
                        capability_execution.timed_out
                    )
                if (
                    capability_execution.errors
                    and not receipt_contract_payload.get("error")
                ):
                    # Keep the bounded public guard reason in the durable action
                    # so an idempotent replay and the Hunt UI explain why a
                    # capability was blocked.  Adapter faults are already
                    # normalized to non-sensitive type-only errors.
                    receipt_contract_payload["error"] = str(
                        capability_execution.errors[0]
                    )[:500]
                    if isinstance(receipt_payload, dict):
                        receipt_payload["error"] = receipt_contract_payload[
                            "error"
                        ]
            downstream_receipt: dict[str, Any] = {}
            if is_device_queue:
                queued_result = (
                    dict(receipt_contract_payload.get("queued") or {})
                    if isinstance(receipt_contract_payload.get("queued"), Mapping)
                    else {}
                )
                if device_queue_enqueued and queued_result.get("scan_id"):
                    downstream_receipt = {
                        "scan_id": str(queued_result["scan_id"]),
                        "job_id": str(queued_result.get("job_id") or "") or None,
                        "run_kind": str(queued_result.get("run_kind") or "") or None,
                    }
                    receipt_contract_payload["receipt_observations"] = [{
                        "kind": "scan_receipt",
                        "status": "queued",
                        **downstream_receipt,
                    }]
            ssh_plan_receipt: dict[str, Any] = {}
            if (
                is_device_ssh_proposal
                and proposed_ssh_plan is not None
            ):
                ssh_plan_receipt = {
                    "plan_id": str(proposed_ssh_plan["plan_id"]),
                    "plan_digest": str(proposed_ssh_plan["plan_digest"]),
                    "requires_user_confirmation": True,
                }
                receipt_contract_payload["receipt_observations"] = [{
                    "kind": "immutable_shell_plan",
                    "status": "proposed",
                    **ssh_plan_receipt,
                }]
            if api_managed_budget:
                if durable_reservation is None or durable_action_digest is None:
                    raise RuntimeError(
                        "Hunt capability reservation disappeared before settlement"
                    )
                async with conn.transaction():
                    locked = await _hunt_run_or_404(conn, hunt_id, for_update=True)
                    current_used = _hunt_json(locked["budget_used_json"], {})
                    if verification_refused_before_traffic:
                        refund_verification(current_used)
                    merged_device_context = None
                    if is_device_adapter:
                        merge_device_context = (
                            _merge_hunt_device_ssh_proposal_context
                            if (
                                is_device_ssh_proposal
                                and proposed_ssh_plan is not None
                            )
                            else _merge_hunt_device_queue_context
                            if is_device_queue
                            else _merge_hunt_device_http_context
                            if is_device_http
                            else _merge_hunt_device_control_context
                        )
                        merged_device_context, evidence_ref_map = (
                            merge_device_context(
                                _hunt_json(locked["context_pack"], {}),
                                device_adapter_state_before,
                                device_adapter_state or {},
                            )
                        )
                        if (
                            isinstance(receipt_payload, dict)
                            and str(receipt_payload.get("evidence_ref") or "")
                            in evidence_ref_map
                        ):
                            receipt_payload["evidence_ref"] = evidence_ref_map[
                                str(receipt_payload["evidence_ref"])
                            ]
                    latest_reservation = await durable_store.load(
                        conn,
                        durable_reservation.record.reservation_id,
                        for_update=True,
                    )
                    if (
                        latest_reservation is None
                        or latest_reservation.record.state_digest
                        != durable_reservation.record.state_digest
                        or latest_reservation.record.status != "running"
                        or latest_reservation.record.worker_id != durable_worker_id
                    ):
                        raise RuntimeError(
                            "Hunt capability reservation changed before settlement"
                        )
                    current_ledger = {
                        key: int(current_used.get(key) or 0) for key in limits
                    }
                    if not is_device_adapter:
                        await settle_device_traffic(conn, locked, charges, actual_charges, status=status)
                    prospective_ledger = reconcile_budget_snapshot(
                        current_ledger,
                        latest_reservation.record.requested,
                        actual_charges,
                    )
                    prospective_used = dict(current_used)
                    prospective_used.update(prospective_ledger)
                    receipt_result = await _arsenal_routes._record_tool_receipt(
                        conn,
                        _arsenal_routes.ToolReceiptRequest(
                            tool_name=str(spec.adapter),
                            capability_name=name,
                            adapter_name=str(spec.adapter),
                            adapter_version=str(spec.adapter_version),
                            redacted_argv=[receipt_capability_input],
                            target_scope={
                                "target_kind": str(run["target_kind"]),
                                "target_id": str(
                                    run["device_target_id"] or run["target_id"]
                                ),
                            },
                            scope_receipt_id=validated_scope_receipt_id,
                            approval_receipt_id=policy.get("approval_receipt_id"),
                            status=(
                                "success"
                                if status in {"completed", "partial"}
                                else "failed"
                            ),
                            parser_status=(
                                "partial"
                                if is_partial
                                else "parsed"
                                if status == "completed"
                                else "failed"
                            ),
                            budget_json={
                                "reserved": charges,
                                "actual": actual_charges,
                                "used_after_reconciliation": prospective_used,
                            },
                            partial=is_partial,
                            hunt_id=str(run["id"]),
                            metadata_json={
                                "hunt_action_id": str(action_id),
                                "result_status": status,
                                "durable_budget_reservation_id": (
                                    latest_reservation.record.reservation_id
                                ),
                                "downstream": downstream_receipt or None,
                                "ssh_plan": ssh_plan_receipt or None,
                            },
                            created_by=f"hunt_v2:{hunt_id}",
                        ),
                    )
                    receipt_id = receipt_result.get("tool_receipt", {}).get("id")
                    if not receipt_id:
                        raise RuntimeError(
                            "Hunt capability receipt was not persisted"
                        )
                    terminal_record, capability_receipt = (
                        terminalize_hunt_capability(
                            latest_reservation.record,
                            action_digest=durable_action_digest,
                            capability_name=name,
                            adapter_name=str(spec.adapter),
                            adapter_version=str(spec.adapter_version),
                            parser_version=(
                                capability_execution.parser_version
                                if capability_execution is not None
                                else None
                            ),
                            target_id=(
                                run["device_target_id"] or run["target_id"]
                            ),
                            target_kind=str(run["target_kind"]),
                            capability_input=receipt_capability_input,
                            action_status=status,
                            actual_budget=actual_charges,
                            worker_id=durable_worker_id,
                            started_at=(
                                latest_reservation.record.started_at.isoformat()
                                if latest_reservation.record.started_at
                                else datetime.now(timezone.utc).isoformat()
                            ),
                            finished_at=datetime.now(timezone.utc).isoformat(),
                            receipt_id=str(receipt_id),
                            scope_receipt_id=validated_scope_receipt_id,
                            approval_receipt_id=policy.get(
                                "approval_receipt_id"
                            ),
                            result=(
                                receipt_contract_payload
                            ),
                        )
                    )
                    reconciled_ledger = terminal_record.reconcile_consumed(
                        current_ledger
                    )
                    if reconciled_ledger != prospective_ledger:
                        raise RuntimeError(
                            "Hunt capability reconciliation changed during settlement"
                        )
                    durable_reservation = await durable_store.persist_terminal(
                        conn,
                        previous=latest_reservation,
                        terminal=terminal_record,
                        ledger_after_settlement=reconciled_ledger,
                        receipt=capability_receipt,
                    )
                    current_used.update(reconciled_ledger)
                    reconciled_used = current_used
                    if merged_device_context is not None:
                        await conn.execute(
                            "UPDATE hunt_runs SET budget_used_json=$2, "
                            "context_pack=$3, updated_at=NOW() WHERE id=$1",
                            locked["id"],
                            json.dumps(current_used),
                            json.dumps(merged_device_context, default=str),
                        )
                    else:
                        await conn.execute(
                            "UPDATE hunt_runs SET budget_used_json=$2, "
                            "updated_at=NOW() WHERE id=$1",
                            locked["id"],
                            json.dumps(current_used),
                        )
                    await record_attempted_pairs(conn, hunt_id=locked["id"], run=locked,
                                                 pairs=tls_attempted_pairs(tls_attempted_pair, result))
                    if isinstance(receipt_payload, dict):
                        receipt_payload["receipt_id"] = str(receipt_id)
                        receipt_payload["budget_reservation_id"] = (
                            terminal_record.reservation_id
                        )
                        receipt_payload["budget_reservation_state"] = (
                            terminal_record.status
                        )
                        receipt_payload["durable_budget_settled"] = True
                        receipt_payload["budget_consumed"] = dict(
                            terminal_record.actual
                        )
                        receipt_payload["budget_accounting"] = (
                            _hunt_budget_accounting(
                                terminal_record.requested,
                                terminal_record.actual,
                                reconciled_used,
                                charge_basis=capability_charge_basis(
                                    name,
                                    refused_before_traffic=verification_refused_before_traffic,
                                ),
                                settlement_status="succeeded",
                                reservation_id=terminal_record.reservation_id,
                            )
                        )
                    updated_action = await conn.execute(
                        """UPDATE hunt_actions
                           SET status=$2, result_summary=$3, receipt_id=$4,
                               completed_at=NOW()
                           WHERE id=$1 AND hunt_run_id=$5 AND status='running'""",
                        action_id,
                        status,
                        json.dumps(
                            _arsenal_routes._redact_agent_payload(receipt_payload), default=str
                        ),
                        _optional_uuid(str(receipt_id)),
                        locked["id"],
                    )
                    if not str(updated_action).endswith(" 1"):
                        raise RuntimeError(
                            "Hunt capability action changed before settlement"
                        )
            elif (
                worker_managed_budget
                and isinstance(receipt_payload, Mapping)
                and receipt_payload.get("durable_budget_settled") is True
                and receipt_payload.get("receipt_id")
            ):
                if durable_action_digest is None:
                    raise RuntimeError("Replay action digest disappeared after dispatch")
                async with conn.transaction():
                    stored = await durable_store.load(
                        conn, str(receipt_payload.get("reservation_id") or ""),
                        for_update=True,
                    )
                    action = await conn.fetchrow(
                        """SELECT status, receipt_id, result_summary FROM hunt_actions
                           WHERE id=$1 AND hunt_run_id=$2 FOR UPDATE""",
                        action_id, run["id"],
                    )
                    if not worker_replay_settlement_matches(
                        receipt_payload, stored, dict(action) if action else None,
                        action_digest=durable_action_digest,
                    ):
                        raise RuntimeError(
                            "Replay capability settlement is not internally consistent"
                        )
                # The worker has already persisted the exact action outcome and
                # receipt atomically with its reservation. Do not replace them.
            elif worker_managed_budget:
                # When the replay job was dispatched to the worker and the API wait timed out,
                # the worker owns the durable reservation, receipt, and hunt_actions transition:
                # leave the live row untouched so the worker (or stale recovery) settles it.
                # When execution failed before any worker reservation was dispatched, transition
                # hunt_actions to terminal status here so the row is not left stuck running.
                if (
                    isinstance(receipt_payload, Mapping)
                    and receipt_payload.get("status") == "timeout"
                    and receipt_payload.get("reservation_id")
                ):
                    settlement_status = "worker_managed"
                else:
                    settlement_status = "worker_managed"
                    await conn.execute(
                        """UPDATE hunt_actions
                           SET status=$2, result_summary=$3, completed_at=NOW()
                           WHERE id=$1 AND hunt_run_id=$4 AND status IN ('reserved', 'running')""",
                        action_id,
                        status,
                        json.dumps(
                            _arsenal_routes._redact_agent_payload(receipt_payload),
                            default=str,
                        ),
                        run["id"],
                    )
            elif worker_durable_budget:
                if (
                    isinstance(receipt_payload, dict)
                    and receipt_payload.get("durable_budget_settled") is True
                ):
                    if durable_reservation is None or durable_action_digest is None:
                        raise RuntimeError(
                            "Network capability reservation disappeared after dispatch"
                        )
                    async with conn.transaction():
                        stored = await durable_store.load(
                            conn,
                            durable_reservation.record.reservation_id,
                            for_update=True,
                        )
                        action = await conn.fetchrow(
                            """SELECT status, receipt_id FROM hunt_actions
                               WHERE id=$1 AND hunt_run_id=$2 FOR UPDATE""",
                            action_id,
                            run["id"],
                        )
                        stored_receipt = (
                            dict(stored.receipt or {}) if stored is not None else {}
                        )
                        receipt_id = str(
                            receipt_payload.get("receipt_id") or ""
                        ) or None
                        if (
                            stored is None
                            or not stored.record.terminal
                            or stored.action_digest != durable_action_digest
                            or str(receipt_payload.get("budget_reservation_id") or "")
                            != stored.record.reservation_id
                            or str(receipt_payload.get("budget_reservation_state") or "")
                            != stored.record.status
                            or str(stored_receipt.get("receipt_id") or "")
                            != str(receipt_id or "")
                            or action is None
                            or str(action["status"])
                            not in {"completed", "partial", "blocked", "cancelled", "failed"}
                            or str(action["receipt_id"] or "")
                            != str(receipt_id or "")
                        ):
                            raise RuntimeError(
                                "Network capability settlement is not internally consistent"
                            )
                # The worker owns every durable transition and the atomic
                # reservation/receipt/ledger/action settlement. An API timeout
                # deliberately leaves the live lease for the worker or sweeper.
            else:
                try:
                    async with conn.transaction():
                        locked = await _hunt_run_or_404(conn, hunt_id, for_update=True)
                        current_used = _hunt_json(locked["budget_used_json"], {})
                        if worker_managed_budget:
                            # The worker already replaced its exact hold with measured
                            # usage in the same transaction as the canonical receipt,
                            # or still owns the live reservation after an API timeout.
                            reconciled_used = current_used
                            settlement_status = "worker_managed"
                        else:
                            current_ledger = {
                                key: int(current_used.get(key) or 0)
                                for key in limits
                            }
                            reconciled_ledger = reconcile_budget_snapshot(
                                current_ledger, charges, actual_charges,
                            )
                            current_used.update(reconciled_ledger)
                            await conn.execute(
                                "UPDATE hunt_runs SET budget_used_json=$2, "
                                "updated_at=NOW() WHERE id=$1",
                                locked["id"], json.dumps(current_used),
                            )
                            reconciled_used = current_used
                            settlement_status = "succeeded"
                except Exception:
                    settlement_status = "failed"
                    logger.exception(
                        "Failed to reconcile Hunt capability budget",
                        extra={"hunt_id": hunt_id, "action_id": str(action_id)},
                    )
                try:
                    receipt_result = await _arsenal_routes._record_tool_receipt(conn, _arsenal_routes.ToolReceiptRequest(
                        tool_name=str(spec.adapter),
                        capability_name=name,
                        adapter_name=str(spec.adapter),
                        adapter_version=str(spec.adapter_version),
                        redacted_argv=[request.input],
                        target_scope={
                            "target_kind": str(run["target_kind"]),
                            "target_id": str(run["device_target_id"] or run["target_id"]),
                        },
                        approval_receipt_id=policy.get("approval_receipt_id"),
                        status="success" if status in {"completed", "partial"} else "failed",
                        parser_status="partial" if is_partial else "parsed" if status == "completed" else "failed",
                        budget_json={
                            "reserved": charges, "actual": actual_charges,
                            "used_after_reconciliation": reconciled_used,
                        },
                        partial=is_partial,
                        hunt_id=str(run["id"]),
                        metadata_json={
                            "hunt_action_id": str(action_id),
                            "result_status": status,
                            "durable_budget_reservation_id": (
                                receipt_payload.get("reservation_id")
                                if isinstance(receipt_payload, dict) else None
                            ),
                        },
                        created_by=f"hunt_v2:{hunt_id}",
                    ))
                    receipt_id = receipt_result.get("tool_receipt", {}).get("id")
                except Exception:
                    logger.exception("Failed to record Hunt capability receipt", extra={"hunt_id": hunt_id, "action_id": str(action_id)})
                if isinstance(receipt_payload, dict):
                    receipt_payload["budget_consumed"] = dict(actual_charges)
                    receipt_payload["budget_accounting"] = _hunt_budget_accounting(
                        charges,
                        actual_charges,
                        reconciled_used,
                        charge_basis=capability_charge_basis(
                            name,
                            refused_before_traffic=verification_refused_before_traffic,
                        ),
                        settlement_status=settlement_status,
                        reservation_id=(
                            durable_reservation.record.reservation_id
                            if durable_reservation is not None else None
                        ),
                    )
                await conn.execute(
                    """UPDATE hunt_actions SET status=$2, result_summary=$3, receipt_id=$4, completed_at=NOW() WHERE id=$1""",
                    action_id, status, json.dumps(_arsenal_routes._redact_agent_payload(receipt_payload), default=str),
                    _optional_uuid(receipt_id) if receipt_id else None,
                )
        if not (worker_durable_budget or worker_managed_budget) or (
            isinstance(receipt_payload, Mapping) and receipt_payload.get("durable_budget_settled") is True
        ):
            lifecycle.advance("settled")
        else:
            lifecycle.mark_failure(RuntimeError("worker settlement is incomplete"))
    canonical_action_result = (
        capability_execution.public_dict()
        if capability_execution is not None
        else HuntActionResult(
            hunt_id=str(run["id"]),
            action_id=str(action_id),
            capability_name=name,
            target_kind=str(run["target_kind"]),
            placement=placement,
            status=(
                "success" if status == "completed" else str(status)
            ),
            observations=tuple(
                dict(item)
                for item in (
                    result.get("observations")
                    or (result.get("typed_output") or {}).get("records")
                    or ()
                )
                if isinstance(item, Mapping)
            ),
            errors=worker_result_errors(result) if isinstance(result, Mapping) else (),
            actual_budget=(
                dict(result.get("budget_consumed") or {})
                if isinstance(result, Mapping)
                else {}
            ),
            partial=bool(
                isinstance(result, Mapping) and result.get("partial")
            ),
            timed_out=bool(
                isinstance(result, Mapping) and result.get("timed_out")
            ),
            execution_started=any(
                int(amount or 0) > 0
                for dimension, amount in (
                    (result.get("budget_consumed") or {}).items()
                    if isinstance(result, Mapping)
                    and isinstance(result.get("budget_consumed"), Mapping)
                    else ()
                )
                if dimension not in {"agent_actions", "active_actions"}
            ),
            parser_version=str(
                ((result.get("typed_output") or {}).get("parser") or spec.output_schema)
                if isinstance(result, Mapping)
                else spec.output_schema
            ),
            redacted_execution=_hunt_redacted_capability_input(
                name, request.input,
            ),
        ).public_dict()
    )
    if name == "secrets.inspect" and status == "completed" and policy.get("secret_values_visible") is True:
        # The starting person let this Hunt's agent see the values: added to this live answer
        # only, after the action, receipt and ledger were stored without them.
        try:
            from hunt.discovered_secrets import values_for_agent
        except ModuleNotFoundError:
            from api.hunt.discovered_secrets import values_for_agent
        async with _pool().acquire() as conn:
            shown = await values_for_agent(
                conn, hunt_run_id=run["id"], target_id=run.get("target_id"), action_id=action_id,
                refs=[str(item.get("ref")) for item in result.get("secrets") or () if isinstance(item, Mapping)],
            )
        result = {
            **result, "secret_values_visible": True, "values_in_this_answer_only": True,
            "secrets": [{**item, "value": shown[item["ref"]]} if item.get("ref") in shown else dict(item)
                        for item in result.get("secrets") or () if isinstance(item, Mapping)],
        }
    return {
        "hunt_id": hunt_id,
        "capability": name,
        "action_id": str(action_id),
        "idempotent_replay": False,
        "action_result": canonical_action_result,
        "result": result,
    }


class _WorkerResultWait:
    """How long the API waits for one queued Hunt capability's result.

    The call's own allowance, its timeout plus 30 s, counts from when a worker starts its work
    (``work_started_at``, stamped after any wait for a long slot), not from enqueue: a short call
    queued behind other work, or a long action waiting for one of the long slots, keeps all of
    it. Until a worker starts it the API waits as long as its reservation could still start (the
    admission lease, plus the same 30 s); a worker refuses a job whose lease ran out before it
    started, and the reservation is released without a charge."""

    def __init__(self, redis_client: Any, job_id: str, *, timeout_ms: int,
                 queue_seconds: float | None = None) -> None:
        self._loop = asyncio.get_running_loop()
        self._redis, self._key = redis_client, f"job:{job_id}"
        self._run_seconds = timeout_ms / 1000.0 + 30.0
        queued = self._run_seconds if queue_seconds is None else float(queue_seconds) + 30.0
        self._deadline = self._loop.time() + max(self._run_seconds, queued)
        self._started = False
        self._next_read = 0.0

    def open(self) -> bool:
        """Whether the API still waits; reads the work's start at most once a second."""
        now = self._loop.time()
        if not self._started and now >= self._next_read:
            self._next_read = now + 1.0
            try:
                started = self._redis.hget(self._key, "work_started_at")
            except Exception:  # metadata only: without it the wait keeps its queued bound
                started = None
            if started:
                self._started = True
                self._deadline = now + self._run_seconds
        return now < self._deadline


def _agent_tool_lane(payload: dict[str, Any]) -> str:
    """The agent-tool queue lane for a Hunt capability job (``agent_job_concurrency.lane_queue``):
    a short call on the short lane, a long action on the agent-tool queue. The job names its lane,
    so a requeue keeps it there."""
    queue = lane_queue(_get("AGENT_TOOL_QUEUE_NAME"), payload)
    payload["_base_queue_name"] = queue
    return queue


async def _enqueue_canonical_network_capability(
    *, capability_name: str, capability_input: Mapping[str, Any],
    expected_input_digest: str, expected_budget: Mapping[str, int],
    timeout_ms: int, hunt_id: str, action_id: str, reservation_id: str,
    action_digest: str, queue_seconds: float | None = None,
) -> dict[str, Any]:
    """Queue declarative canonical work; the worker independently reconstructs its argv."""
    from .ssh_routing import route_session, seal_input, owner_available
    redis_client = get_redis()
    queue_name = _get("AGENT_TOOL_QUEUE_NAME")
    if capability_name in {"ssh.exec", "ssh.close"} and capability_input.get("session_id"):
        queue_name = route_session(redis_client, base_queue=queue_name,
            hunt_id=hunt_id, session_id=capability_input["session_id"])
    job_id = str(uuid.uuid4())
    result_key = f"agent_tool_result:{job_id}"
    cancel_key = f"agent_tool_cancel:{job_id}"
    # A worker-placed job polls this key, and its id exists only here, so a Hunt cancellation can
    # reach it only if the id is recorded against the Hunt now.
    await record_cancellable_job_durable(_pool(), redis_client, hunt_id, job_id)
    payload = {
        "job_id": job_id, "type": "canonical_network_capability",
        "capability_name": capability_name, "capability_input": seal_input(capability_name, capability_input),
        "expected_input_digest": expected_input_digest,
        "expected_budget": {str(k): int(v) for k, v in expected_budget.items()},
        "hunt_id": str(hunt_id), "action_id": str(action_id),
        "budget_reservation_id": str(reservation_id),
        "action_digest": str(action_digest),
        "submitted_at": utc_now_iso(), "_base_queue_name": queue_name,
    }
    if queue_name == _get("AGENT_TOOL_QUEUE_NAME"):  # an SSH command keeps its session's worker
        queue_name = _agent_tool_lane(payload)
    redis_client.hset(f"job:{job_id}", mapping={
        "status": "queued", "current_phase": "canonical_capability_queued",
        "tool": capability_name,
    })
    redis_client.expire(f"job:{job_id}", max(3600, math.ceil(timeout_ms / 1000) + 300))
    enqueue_job(redis_client, queue_name, payload)
    wait = _WorkerResultWait(redis_client, job_id, timeout_ms=timeout_ms, queue_seconds=queue_seconds)
    try:
        while wait.open():
            raw = redis_client.get(result_key)
            if raw is not None:
                redis_client.delete(result_key)
                value = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
                parsed = json.loads(value)
                if not isinstance(parsed, dict):
                    raise RuntimeError("canonical capability worker returned a malformed result")
                return parsed
            if not owner_available(redis_client, queue_name, _get("AGENT_TOOL_QUEUE_NAME")):
                redis_client.set(cancel_key, "1", ex=max(60, math.ceil(timeout_ms / 1000) + 30))
                return {"status":"failed", "error":"ssh_session_worker_unavailable", "partial":False,
                        "typed_output":{"parser_status":"failed","records":[],"record_count":0},
                        "budget_consumed":{}, "durable_budget_settled":False}
            await asyncio.sleep(0.1 if capability_name.startswith('ssh.') else 0.2)
    except asyncio.CancelledError:
        redis_client.set(cancel_key, "1", ex=max(60, math.ceil(timeout_ms / 1000) + 30))
        raise
    redis_client.set(cancel_key, "1", ex=max(60, math.ceil(timeout_ms / 1000) + 30))
    return {
        "status": "timeout", "error": "worker_result_timeout", "partial": False,
        "typed_output": {"parser_status": "failed", "records": [], "record_count": 0},
        "budget_consumed": {},
    }


async def _enqueue_canonical_http_capability(
    *,
    capability_name: str,
    capability_input: Mapping[str, Any],
    expected_budget: Mapping[str, int],
    timeout_ms: int,
    hunt_id: str,
    action_id: str,
    reservation_id: str,
    action_digest: str,
    queue_seconds: float | None = None,
) -> dict[str, Any]:
    """Queue opaque session/HTTP work without credentials or target authority."""
    redis_client = get_redis()
    job_id = str(uuid.uuid4())
    result_key = f"agent_tool_result:{job_id}"
    cancel_key = f"agent_tool_cancel:{job_id}"
    await record_cancellable_job_durable(_pool(), redis_client, hunt_id, job_id)
    payload = {
        "job_id": job_id,
        "type": "canonical_http_capability",
        "capability_name": capability_name,
        "capability_input": dict(capability_input),
        "expected_budget": {
            str(key): int(value) for key, value in expected_budget.items()
        },
        "hunt_id": str(hunt_id),
        "action_id": str(action_id),
        "budget_reservation_id": str(reservation_id),
        "action_digest": str(action_digest),
        "submitted_at": utc_now_iso(),
        "_base_queue_name": _get("AGENT_TOOL_QUEUE_NAME"),
    }
    redis_client.hset(
        f"job:{job_id}",
        mapping={
            "status": "queued",
            "current_phase": "canonical_http_capability_queued",
            "tool": capability_name,
        },
    )
    redis_client.expire(
        f"job:{job_id}", max(3600, math.ceil(timeout_ms / 1000) + 300),
    )
    enqueue_job(redis_client, _agent_tool_lane(payload), payload)
    wait = _WorkerResultWait(redis_client, job_id, timeout_ms=timeout_ms, queue_seconds=queue_seconds)
    try:
        while wait.open():
            raw = redis_client.get(result_key)
            if raw is not None:
                redis_client.delete(result_key)
                value = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
                parsed = json.loads(value)
                if not isinstance(parsed, dict):
                    raise RuntimeError(
                        "canonical HTTP worker returned a malformed result"
                    )
                return parsed
            await asyncio.sleep(0.2)
    except asyncio.CancelledError:
        redis_client.set(
            cancel_key, "1", ex=max(60, math.ceil(timeout_ms / 1000) + 30),
        )
        raise
    redis_client.set(
        cancel_key, "1", ex=max(60, math.ceil(timeout_ms / 1000) + 30),
    )
    return {
        "status": "timeout",
        "error": "worker_result_timeout",
        "partial": False,
        "budget_consumed": {},
        "durable_budget_settled": False,
    }


async def _enqueue_canonical_browser_capability(
    *, capability_name: str, capability_input: Mapping[str, Any],
    expected_input_digest: str, expected_budget: Mapping[str, int],
    timeout_ms: int, hunt_id: str, action_id: str, reservation_id: str,
    action_digest: str, queue_seconds: float | None = None,
) -> dict[str, Any]:
    """Queue browser work carrying identity and digests, never target authority."""
    redis_client = get_redis()
    job_id = str(uuid.uuid4())
    result_key = f"agent_tool_result:{job_id}"
    cancel_key = f"agent_tool_cancel:{job_id}"
    await record_cancellable_job_durable(_pool(), redis_client, hunt_id, job_id)
    payload = {
        "job_id": job_id,
        "type": "canonical_browser_capability",
        "capability_name": capability_name,
        "capability_input": dict(capability_input),
        "expected_input_digest": expected_input_digest,
        "expected_budget": {
            str(key): int(value) for key, value in expected_budget.items()
        },
        "hunt_id": str(hunt_id),
        "action_id": str(action_id),
        "budget_reservation_id": str(reservation_id),
        "action_digest": str(action_digest),
        "submitted_at": utc_now_iso(),
        "_base_queue_name": _get("AGENT_TOOL_QUEUE_NAME"),
    }
    redis_client.hset(
        f"job:{job_id}",
        mapping={
            "status": "queued",
            "current_phase": "canonical_browser_capability_queued",
            "tool": capability_name,
        },
    )
    redis_client.expire(
        f"job:{job_id}", max(3600, math.ceil(timeout_ms / 1000) + 300),
    )
    enqueue_job(redis_client, _agent_tool_lane(payload), payload)
    wait = _WorkerResultWait(redis_client, job_id, timeout_ms=timeout_ms, queue_seconds=queue_seconds)
    try:
        while wait.open():
            raw = redis_client.get(result_key)
            if raw is not None:
                redis_client.delete(result_key)
                value = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
                parsed = json.loads(value)
                if not isinstance(parsed, dict):
                    raise RuntimeError(
                        "canonical browser worker returned a malformed result"
                    )
                return parsed
            await asyncio.sleep(0.2)
    except asyncio.CancelledError:
        redis_client.set(
            cancel_key, "1", ex=max(60, math.ceil(timeout_ms / 1000) + 30),
        )
        raise
    redis_client.set(
        cancel_key, "1", ex=max(60, math.ceil(timeout_ms / 1000) + 30),
    )
    return {
        "status": "timeout",
        "error": "worker_result_timeout",
        "partial": False,
        "typed_output": {
            "parser_status": "failed", "records": [], "record_count": 0,
        },
        "budget_consumed": {},
    }


async def _enqueue_canonical_scanner_capability(
    *, capability_name: str, capability_input: Mapping[str, Any],
    timeout_ms: int, hunt_id: str, action_id: str, reservation_id: str,
    action_digest: str, queue_seconds: float | None = None,
) -> dict[str, Any]:
    """Queue a canonical external scanner without queue-carried target authority."""
    redis_client = get_redis()
    job_id = str(uuid.uuid4())
    result_key = f"agent_tool_result:{job_id}"
    cancel_key = f"agent_tool_cancel:{job_id}"
    await record_cancellable_job_durable(_pool(), redis_client, hunt_id, job_id)
    payload = {
        "job_id": job_id,
        "type": "canonical_scanner_capability",
        "capability_name": capability_name,
        "capability_input": dict(capability_input),
        # Scheduling only: the wall this call may run, so the worker runs a long one in a long slot.
        "reserved_wall_seconds": math.ceil(timeout_ms / 1000),
        "hunt_id": str(hunt_id),
        "action_id": str(action_id),
        "budget_reservation_id": str(reservation_id),
        "action_digest": str(action_digest),
        "submitted_at": utc_now_iso(),
        "_base_queue_name": _get("AGENT_TOOL_QUEUE_NAME"),
    }
    redis_client.hset(
        f"job:{job_id}",
        mapping={
            "status": "queued",
            "current_phase": "canonical_scanner_capability_queued",
            "tool": capability_name,
        },
    )
    redis_client.expire(
        f"job:{job_id}",
        max(3600, math.ceil(timeout_ms / 1000) + 300),
    )
    enqueue_job(redis_client, _agent_tool_lane(payload), payload)
    wait = _WorkerResultWait(redis_client, job_id, timeout_ms=timeout_ms, queue_seconds=queue_seconds)
    try:
        while wait.open():
            raw = redis_client.get(result_key)
            if raw is not None:
                redis_client.delete(result_key)
                value = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
                parsed = json.loads(value)
                if not isinstance(parsed, dict):
                    raise RuntimeError(
                        "canonical scanner capability worker returned a malformed result"
                    )
                return parsed
            await asyncio.sleep(0.2)
    except asyncio.CancelledError:
        redis_client.set(
            cancel_key,
            "1",
            ex=max(60, math.ceil(timeout_ms / 1000) + 30),
        )
        raise
    redis_client.set(
        cancel_key,
        "1",
        ex=max(60, math.ceil(timeout_ms / 1000) + 30),
    )
    return {
        "status": "timeout",
        "error": "worker_result_timeout",
        "partial": False,
        "typed_output": {
            "parser_status": "failed",
            "records": [],
            "record_count": 0,
        },
        "budget_consumed": {},
    }


def _hunt_json(value: Any, default: Any) -> Any:
    decoded = _decode_json_value(value)
    return decoded if isinstance(decoded, type(default)) else default


def _merge_hunt_device_control_context(
    persisted_context: Mapping[str, Any],
    execution_context_before: Mapping[str, Any],
    execution_context_after: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, str]]:
    """Merge one registered device adapter into typed V2 device Hunt state."""
    merged = copy.deepcopy(dict(persisted_context or {}))
    persisted_runtime = (
        copy.deepcopy(dict(merged.get("device_runtime") or {}))
        if isinstance(merged.get("device_runtime"), Mapping)
        else {}
    )
    before_state = _hunt_device_adapter_execution_state(
        execution_context_before
    )
    after_state = _hunt_device_adapter_execution_state(execution_context_after)
    before_evidence = (
        dict(before_state.get("evidence") or {})
        if isinstance(before_state.get("evidence"), Mapping)
        else {}
    )
    after_evidence = (
        dict(after_state.get("evidence") or {})
        if isinstance(after_state.get("evidence"), Mapping)
        else {}
    )
    persisted_evidence = (
        copy.deepcopy(dict(persisted_runtime.get("evidence") or {}))
        if isinstance(persisted_runtime.get("evidence"), Mapping)
        else {}
    )
    next_sequence = max(1, int(persisted_runtime.get("next_evidence_ref") or 1))
    for reference in persisted_evidence:
        match = re.fullmatch(r"devref_(\d+)", str(reference))
        if match:
            next_sequence = max(next_sequence, int(match.group(1)) + 1)

    remapped: dict[str, str] = {}
    for reference, payload in after_evidence.items():
        if reference in before_evidence and before_evidence[reference] == payload:
            continue
        assigned = str(reference)
        if assigned in persisted_evidence:
            while f"devref_{next_sequence}" in persisted_evidence:
                next_sequence += 1
            assigned = f"devref_{next_sequence}"
            next_sequence += 1
        persisted_evidence[assigned] = copy.deepcopy(payload)
        remapped[str(reference)] = assigned

    persisted_runtime.update({
        "schema_version": "hunt-device-runtime/v2",
        "evidence": persisted_evidence,
    })
    persisted_runtime["next_evidence_ref"] = max(
        next_sequence,
        int(persisted_runtime.get("next_evidence_ref") or 1),
    )
    policy_state = DeviceHuntPolicyState.from_mapping(
        merged.get("device_policy_state") or {}
    )
    fragility_delta = max(
        0,
        int(after_state.get("fragility_used") or 0)
        - int(before_state.get("fragility_used") or 0),
    )
    policy_state = policy_state.reconcile_adapter_state(
        before_state,
        after_state,
        actual_fragility=fragility_delta,
        health_failed=bool(after_state.get("health_failed")),
    )
    merged["device_policy_state"] = policy_state.public_dict()
    merged["device_runtime"] = persisted_runtime
    merged.pop("device_state", None)
    return merged, remapped


def _merge_hunt_device_http_context(
    persisted_context: Mapping[str, Any],
    execution_context_before: Mapping[str, Any],
    execution_context_after: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, str]]:
    """Merge a device HTTP result through the typed policy state."""
    return _merge_hunt_device_control_context(
        persisted_context,
        execution_context_before,
        execution_context_after,
    )


def _merge_hunt_device_queue_context(
    persisted_context: Mapping[str, Any],
    execution_context_before: Mapping[str, Any],
    execution_context_after: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, str]]:
    """Merge a queued device result through the typed policy state."""
    return _merge_hunt_device_control_context(
        persisted_context,
        execution_context_before,
        execution_context_after,
    )


def _merge_hunt_device_ssh_proposal_context(
    persisted_context: Mapping[str, Any],
    execution_context_before: Mapping[str, Any],
    execution_context_after: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, str]]:
    """Append one immutable SSH proposal while preserving concurrent device state."""
    merged, remapped = _merge_hunt_device_control_context(
        persisted_context,
        execution_context_before,
        execution_context_after,
    )
    persisted_runtime = dict(merged.get("device_runtime") or {})
    before_state = _hunt_device_adapter_execution_state(
        execution_context_before
    )
    after_state = _hunt_device_adapter_execution_state(execution_context_after)
    before_plan_ids = {
        str(item.get("plan_id") or "")
        for item in before_state.get("shell_plans") or []
        if isinstance(item, Mapping) and item.get("plan_id")
    }
    appended = [
        copy.deepcopy(dict(item))
        for item in after_state.get("shell_plans") or []
        if isinstance(item, Mapping)
        and str(item.get("plan_id") or "") not in before_plan_ids
    ]
    persisted_plans = [
        copy.deepcopy(dict(item))
        for item in persisted_runtime.get("shell_plans") or []
        if isinstance(item, Mapping)
    ]
    persisted_by_id = {
        str(item.get("plan_id") or ""): item
        for item in persisted_plans
        if item.get("plan_id")
    }
    active_signatures = {
        str(item.get("proposal_signature") or "")
        for item in persisted_plans
        if item.get("status") in {"proposed", "queueing", "queued"}
        and item.get("proposal_signature")
    }
    for plan in appended:
        plan_id = str(plan.get("plan_id") or "")
        signature = str(plan.get("proposal_signature") or "")
        if not plan_id or not signature:
            raise ValueError("SSH proposal is missing its immutable identity")
        existing = persisted_by_id.get(plan_id)
        if existing is not None:
            if existing != plan:
                raise ValueError("SSH proposal identity collided during settlement")
            continue
        if signature in active_signatures:
            raise ValueError("Equivalent SSH proposal appeared during settlement")
        persisted_plans.append(plan)
        persisted_by_id[plan_id] = plan
        active_signatures.add(signature)
    persisted_runtime["shell_plans"] = persisted_plans[-10:]
    merged["device_runtime"] = persisted_runtime
    return merged, remapped


def _hunt_device_ssh_proposal_delta(
    execution_context_before: Mapping[str, Any],
    execution_context_after: Mapping[str, Any],
    result: Mapping[str, Any],
    *,
    hunt_id: Any,
    device_target_id: Any,
) -> dict[str, Any] | None:
    """Return the one validated plan appended by an inert SSH proposal."""
    before_state = _hunt_device_adapter_execution_state(
        execution_context_before
    )
    after_state = _hunt_device_adapter_execution_state(execution_context_after)
    before_plan_ids = {
        str(item.get("plan_id") or "")
        for item in before_state.get("shell_plans") or []
        if isinstance(item, Mapping) and item.get("plan_id")
    }
    appended = [
        dict(item)
        for item in after_state.get("shell_plans") or []
        if isinstance(item, Mapping)
        and str(item.get("plan_id") or "") not in before_plan_ids
    ]
    if not appended:
        return None
    if len(appended) != 1:
        raise ValueError("SSH proposal appended more than one immutable plan")
    plan = device_shell.validate_shell_plan(appended[0])
    if not str(plan.get("proposal_signature") or ""):
        raise ValueError("SSH proposal is missing its immutable identity")
    if (
        str(plan.get("run_id") or "") != str(hunt_id)
        or str(plan.get("device_target_id") or "") != str(device_target_id)
        or str(plan.get("status") or "") != "proposed"
    ):
        raise ValueError("SSH proposal scope or state does not match the Hunt")
    if (
        result.get("ok") is not True
        or result.get("requires_user_confirmation") is not True
    ):
        raise ValueError("SSH proposal result is not confirmation-gated")
    returned_plan = result.get("plan")
    if not isinstance(returned_plan, Mapping) or (
        str(returned_plan.get("plan_id") or "") != str(plan["plan_id"])
        or str(returned_plan.get("plan_digest") or "")
        != str(plan["plan_digest"])
    ):
        raise ValueError("SSH proposal result does not match the appended plan")
    return plan


def _hunt_redacted_capability_input(
    capability_name: str,
    capability_input: Mapping[str, Any],
) -> dict[str, Any]:
    """Return the bounded planner/audit projection of one capability input."""
    values = dict(capability_input or {})
    if capability_name == "ssh.exec":
        from .ssh_command_audit import redact_ssh_command
        values = redact_ssh_command(values)
    if capability_name in {'targets.skill.create', 'targets.skill.update', 'targets.skill.propose'} and 'methodology' in values:
        body = str(values.pop('methodology'))
        values.update(body_sha256=hashlib.sha256(body.encode('utf-8')).hexdigest(), characters=len(body))
    if capability_name == 'knowledge.record':
        # The ledger keeps digests of free text (it may quote the target); the entry itself is stored once.
        for key in ('title', 'body'):
            if key in values:
                text = str(values.pop(key))
                values[key + '_sha256'] = hashlib.sha256(text.encode('utf-8')).hexdigest()
                values[key + '_characters'] = len(text)
    if capability_name in {'hypothesis.propose', 'hypothesis.transition'}:
        # Lead text is stored once on the lead (and withheld on retraction); the ledger keeps digests.
        for key in ('title', 'description', 'falsifier', 'expected_signal'):
            if key in values:
                text = str(values.pop(key))
                values[key + '_sha256'] = hashlib.sha256(text.encode('utf-8')).hexdigest()
                values[key + '_characters'] = len(text)
        if isinstance(values.get('dedupe_dimensions'), dict):
            values['dedupe_dimensions_sha256'] = hashlib.sha256(json.dumps(
                values.pop('dedupe_dimensions'), sort_keys=True, default=str).encode()).hexdigest()
    if capability_name in {'knowledge.record', 'knowledge.check_experiment'} and 'conditions' in values:
        values['conditions_sha256'] = hashlib.sha256(json.dumps(
            values.pop('conditions'), sort_keys=True, default=str).encode()).hexdigest()
    if capability_name in {'targets.actions.create', 'targets.actions.update'}:
        for key in ('steps','instructions','parameters'):
            body = json.dumps(values.pop(key, None), sort_keys=True, default=str)
            values[key + '_sha256'] = hashlib.sha256(body.encode()).hexdigest()
    if capability_name in {"http.request", "request.verify"}:
        values = redact_http_request_body(values)
    if capability_name == "http.concurrent_batch":
        if isinstance(values.get("request"), Mapping):
            item = redact_http_request_body(values["request"])
            if item.get("path"):
                item["path"] = _devices._redact_hunt_path_query(item["path"])
            values["request"] = item
        if isinstance(values.get("requests"), list):
            redacted_items = []
            for raw_item in values["requests"]:
                if isinstance(raw_item, Mapping):
                    item = redact_http_request_body(raw_item)
                    if item.get("path"):
                        item["path"] = _devices._redact_hunt_path_query(item["path"])
                    redacted_items.append(item)
                else:
                    redacted_items.append(raw_item)
            values["requests"] = redacted_items
    if capability_name == "authz.verify":
        if "json_body" in values:
            values = redact_http_request_body(values)
        if isinstance(values.get("routes"), list):
            values["routes"] = [
                _devices._redact_hunt_path_query(item) if isinstance(item, str) else item
                for item in values["routes"]
            ]
    if capability_name == "request.verify" and "xml_body" in values:
        values.pop("xml_body")
        values.update(body_kind="xml", body_values_visible=False)
    redacted = _arsenal_routes._redact_agent_payload(values)
    if isinstance(redacted, dict) and redacted.get("path"):
        redacted["path"] = _devices._redact_hunt_path_query(redacted["path"])
    return redacted if isinstance(redacted, dict) else {}


async def _hunt_select_collection(run: Any, context: Mapping[str, Any], values: Mapping[str, Any]) -> dict[str, Any]:
    selector = _hunt_collection_selector(values, hard_limit=200, safe_methods_only=False)
    async with _pool().acquire() as conn:
        row, ref = await _hunt_bound_collection(
            conn, run, context, values.get("collection_id")
        )
        index_rows = await conn.fetch(
            """SELECT request_id, ordinal, folder, name, method, redacted_url, normalized_path,
                      body_mode, auth_type, tags_json, safe_method, supported
               FROM request_collection_requests WHERE collection_id=$1 ORDER BY ordinal LIMIT 20000""",
            row["id"],
        )
    base_selected = _select_request_collection_index_rows(
        index_rows, _hunt_bound_selector(ref, hard_limit=2_000, safe_methods_only=False),
    )
    selected = []
    ids, folders = set(selector.request_ids), set(selector.folders)
    methods, tags = set(selector.methods), set(selector.tags)
    for item in base_selected:
        if ids and item.get("request_id") not in ids:
            continue
        if folders and item.get("folder") not in folders:
            continue
        if methods and item.get("method") not in methods:
            continue
        if tags and not tags.intersection(str(tag) for tag in item.get("tags") or []):
            continue
        if not selector.matches_path(str(item.get("normalized_path") or "")):
            continue
        selected.append(item)
        if len(selected) >= selector.limit:
            break
    return {"ok": True, "collection_id": str(row["id"]), "requests": selected,
            "selection_id": ref.get("selection_id"),
            "count": len(selected), "secret_values_visible": False}


def _hunt_managed_principal_reference(
    context: Mapping[str, Any], value: Any, *, capability: str = "collections.replay_safe",
) -> dict[str, Any] | None:
    try:
        return select_hunt_principal_reference(
            context,
            value,
            capability=capability,
        )
    except CredentialReferenceError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


async def _enqueue_hunt_replay_capability(
    run: Any,
    context: Mapping[str, Any],
    values: Mapping[str, Any],
    *,
    action_id: uuid.UUID,
    action_digest: str,
    capability_name: str = "collections.replay_safe",
) -> dict[str, Any]:
    """Place replay on a worker that executes the shared execute_replay_plan engine."""
    from hunt.replay_selection import select_hunt_replay
    principal = _hunt_managed_principal_reference(context, values.get("as_principal"), capability=capability_name)
    async with _pool().acquire() as conn:
        selection = await select_hunt_replay(conn, run=run, context=context, values=values,
            capability_name=capability_name, load_collection=_hunt_bound_collection)
    row, ref, replay_ids = selection.collection, selection.reference, list(selection.request_ids)
    redis_client = get_redis()
    job_id = str(uuid.uuid4())
    await record_cancellable_job_durable(_pool(), redis_client, str(run["id"]), job_id)
    reservation_id = str(uuid.uuid4())
    result_key = f"agent_tool_result:{job_id}"
    timeout_seconds = 60
    payload = {
        "job_id": job_id,
        "type": "request_collection_replay",
        "capability_name": capability_name,
        "hunt_id": str(run["id"]),
        "action_id": str(action_id),
        "action_digest": action_digest,
        "reservation_id": reservation_id,
        "collection_id": str(row["id"]),
        "expected_payload_sha256": str(row["payload_sha256"] or ""),
        "binding_id": ref.get("binding_id"),
        "selection_id": ref.get("selection_id"),
        "selection_digest": ref.get("selection_digest"),
        "environment_id": ref.get("environment_id"),
        "expected_environment_sha256": ref.get("environment_sha256"),
        "allowed_origins": list(ref.get("allowed_origins") or []),
        "replay_policy": ref.get("replay_policy"),
        "selector": {
            "request_ids": replay_ids,
            "methods": [],
            "path_regex": None,
            "limit": len(replay_ids),
        },
        "tool_wall_seconds": timeout_seconds,
        "submitted_at": utc_now_iso(),
        "_base_queue_name": _get("AGENT_TOOL_QUEUE_NAME"),
    }
    if principal is not None:
        payload.update({
            "credential_profile_id": principal["profile_id"],
            "principal_slot": principal["principal_slot"],
            "expected_profile_version": principal["profile_version"],
        })
    redis_client.hset(f"job:{job_id}", mapping={
        "status": "queued",
        "current_phase": "request_collection_replay_queued",
        "tool": capability_name,
    })
    redis_client.expire(f"job:{job_id}", timeout_seconds + 300)
    enqueue_job(redis_client, _get("AGENT_TOOL_QUEUE_NAME"), payload)
    deadline = asyncio.get_running_loop().time() + timeout_seconds + 30
    try:
        while asyncio.get_running_loop().time() < deadline:
            raw = redis_client.get(result_key)
            if raw is not None:
                redis_client.delete(result_key)
                text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
                parsed = json.loads(text)
                if not isinstance(parsed, dict):
                    raise RuntimeError("request replay worker returned a malformed result")
                parsed.setdefault("collection_id", str(row["id"]))
                return parsed
            await asyncio.sleep(0.2)
    except asyncio.CancelledError:
        # The worker owns durable settlement and must finish even if the API caller
        # disconnects after dispatch.
        raise
    return {
        "status": "timeout",
        "error": "worker_result_timeout",
        "collection_id": str(row["id"]),
        "reservation_id": reservation_id,
        "durable_budget_settled": False,
        "observations": [],
        "budget_consumed": {},
    }


async def _execute_hunt_candidate_verification(**kwargs: Any) -> dict[str, Any]:
    """A candidate verification runs in the API process: its requests share the target origin's
    Hunt rate (runtime/origin_pace) with the workers' senders."""
    try:
        from runtime import origin_pace
    except ModuleNotFoundError:  # package import layout
        from ..runtime import origin_pace
    from .budget_pace import wire_requests_per_second
    try:
        redis_client = get_redis()
    except Exception:  # noqa: BLE001 - without the shared store the pace is this process's own
        redis_client = None
    with origin_pace.activate(redis_client, wire_requests_per_second()):
        return await _execute_hunt_candidate_verification_paced(**kwargs)


async def _execute_hunt_candidate_verification_paced(
    *,
    run: Mapping[str, Any],
    context: Mapping[str, Any],
    policy: Mapping[str, Any],
    candidate_uuid: uuid.UUID,
    action_id: uuid.UUID,
    start_by: float | None = None,
    family: str | None = None,
) -> dict[str, Any]:
    """Execute the server-owned verifier after canonical action admission.

    ``start_by`` (event-loop time) is the last moment a proof may start and still end inside the
    action's reservation lease (D40 wait)."""
    if run["device_target_id"]:
        try:
            native_device_policy = DeviceHuntPolicyState.from_mapping(
                context.get("device_policy_state") or {}
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=409,
                detail="Native device Hunt policy state is unavailable",
            ) from exc
        state = native_device_policy.adapter_state(
            credential_refs=[
                dict(item)
                for item in context.get("credential_refs") or []
                if isinstance(item, Mapping)
            ],
            collection_refs=[
                dict(item)
                for item in context.get("request_collections") or []
                if isinstance(item, Mapping)
            ],
            runtime=(
                context.get("device_runtime")
                if isinstance(context.get("device_runtime"), Mapping)
                else {}
            ),
            allow_state_changing_requests=bool(
                policy.get("allow_state_changing_http")
            ),
        )
        result = await _devices._device_verify_candidate_tool(
            run_id=run["id"], device_target_id=run["device_target_id"],
            safety_profile=str(policy.get("device_fragility_profile") or "authenticated_active"),
            approval_receipt_id=policy["approval_receipt_id"], state=state,
            candidate_id=str(candidate_uuid), reason="Hunt V2 deterministic verification",
        )
    elif injection_proof.is_injection_family(family):
        # An injection candidate: the Scan's own differential proofs over the route and parameter
        # the candidate names (hunt/injection_proof.py). A refusal before anything is sent costs
        # nothing.
        watch = HuntCancellationWatch(_pool, run["id"])
        try:
            result = await injection_proof.verify_candidate(
                _pool(), run=run, context=context, policy=policy,
                candidate_uuid=candidate_uuid, action_id=action_id,
                cancelled=watch.cancelled, heartbeat=watch.refresh,
                service_origin=verification_service_origin,
            )
        except injection_proof.InjectionProofRefused as exc:
            raise VerificationRefused(status_code=422, detail={
                "error": exc.reason, "reason_code": exc.reason, "message": exc.message,
            }) from None
    elif _is_default_credential_family(family):
        # A default-credential candidate: the server sends the accepted pair again and a
        # random-password control on the same login, under the attempt bounds
        # (hunt/default_credential_proof.py). A refusal before anything is sent costs nothing.
        try:
            from hunt.default_credential_proof import DefaultCredentialProofRefused, verify_candidate
        except ModuleNotFoundError:
            from api.hunt.default_credential_proof import DefaultCredentialProofRefused, verify_candidate
        try:
            result = await verify_candidate(
                _pool(), run=run, context=context, policy=policy,
                candidate_uuid=candidate_uuid, action_id=action_id,
            )
        except DefaultCredentialProofRefused as exc:
            raise VerificationRefused(status_code=422, detail={
                "error": exc.reason, "reason_code": exc.reason, "message": exc.message,
            }) from None
    else:
        # A Hunt verification is requested by its operator or planner inside the Hunt's own
        # authority, budget and proof contract, so it is not autonomous router execution and does
        # not depend on AI_OPS_ROUTER_EXECUTE_ENABLED. Every other verifier gate still applies.
        # The verifier resolves this Hunt's attached credential list and records each use
        # against this action; the same verifier outside a Hunt is unchanged.
        # Another Hunt verifying the same finding at this moment holds its lock: wait for it,
        # within a bound, then verify as a later verifier does (D40). A Hunt cancelled during
        # the wait starts no proof, and no proof starts that the lease cannot cover.
        watch = HuntCancellationWatch(_pool, run["id"])
        with refused_before_traffic(), hunt_credential_scope(
            HuntCredentialScope.for_action(run, context, action_id)
        ):
            result = await verify_after_concurrent_verifier(
                lambda: _verify_suspected_finding_workflow(
                    candidate_uuid,
                    str(policy["approval_receipt_id"]),
                    created_by=f"hunt_v2:{run['id']}",
                    autonomous=False,
                ),
                cancelled=lambda: watch.refresh(force=True),
                stop_reason=lambda: watch.stop_reason,
                start_by=start_by,
            )
        raise_returned_refusal(result)
        verified_finding_id = (
            result.get("verified_finding_id") if isinstance(result, Mapping) else None
        )
        if verified_finding_id:
            attribution = await _attribute_verified_finding(run, verified_finding_id, action_id)
            result = {**result, "hunt_attributed": attribution is not None}
            if attribution is not None:
                # owner: this Hunt owns the finding; additional: another Hunt verified it first.
                result["hunt_attribution"] = attribution
    return result


def _is_default_credential_family(family: Any) -> bool:
    try:
        from hunt.default_credential_proof import is_default_credential_family
    except ModuleNotFoundError:
        from api.hunt.default_credential_proof import is_default_credential_family
    return is_default_credential_family(family)


def _candidate_verification_action_result(
    candidate_uuid: uuid.UUID, verification: Any,
) -> dict[str, Any]:
    """The candidate.verify action result whose typed references name real findings only."""
    if isinstance(verification, Mapping):
        # The web verifier echoes the candidate under ``finding_id`` for older callers; it is not
        # a finding, so it must not reach the action's finding references.
        verification = {
            key: value for key, value in verification.items()
            if not (key == "finding_id" and str(value) == str(candidate_uuid))
        }
    return {
        "ok": True,
        "status": "success",
        "candidate_id": str(candidate_uuid),
        "verification": verification,
    }


async def _attribute_verified_finding(
    run: Mapping[str, Any], finding_id: Any, action_id: Any,
) -> dict[str, Any] | None:
    """Record this Hunt's deterministic verification of a finding (D21).

    The same rule as authz.verify materialization (E2E H-19): a finding names the Hunt whose
    proof first produced it. A finding another Hunt already owns stays that Hunt's; this
    verification is appended to finding_hunt_verifications, so both Hunts list the finding.
    Attribution grants no edit authority: Hunt finding controls refuse any finding with
    verification history. A failure here never turns a completed verification into a failed
    action.
    """
    try:
        async with _pool().acquire() as conn:
            attribution = await attribute_verified_finding(
                conn, run=run, finding_id=finding_id, action_id=action_id,
            )
    except Exception as exc:  # noqa: BLE001 - attribution is bookkeeping, not proof
        print(
            f"[hunt] verified finding attribution skipped: {type(exc).__name__}",
            file=sys.stderr, flush=True,
        )
        return None
    if attribution is not None:
        from .followup_leads import produce_quietly
        async with _pool().acquire() as conn:
            leads = await produce_quietly(conn, run.get("device_target_id") or run.get("target_id"))
        if leads and leads["created"]:
            attribution = {**attribution, "followup_leads_created": leads["created"]}
    return attribution


_AGENT_MUTATING_VERIFY_FAMILIES: frozenset[str] = STATE_CHANGING_VERIFY_FAMILIES
def _hunt_device_adapter_execution_state(value: Mapping[str, Any]) -> dict[str, Any]:
    """Read a transient adapter state without making it persisted Hunt context.

    The nested ``device_state`` form is accepted only for historical helper
    callers and migration tests. New Hunt execution passes the typed transient
    ``hunt-device-adapter-state/v2`` mapping directly.
    """
    legacy = value.get("device_state")
    if isinstance(legacy, Mapping):
        return dict(legacy)
    if value.get("schema_version") == "hunt-device-adapter-state/v2":
        return dict(value)
    return {}


def _hunt_collection_selector(values: Mapping[str, Any], *, hard_limit: int, safe_methods_only: bool = True) -> RequestSelector:
    try:
        return RequestSelector(
            request_ids=tuple(str(item) for item in values.get("request_ids") or [])[:2_000],
            folders=tuple(str(item) for item in values.get("folders") or [])[:200],
            methods=tuple(str(item) for item in values.get("methods") or [])[:20],
            path_regex=str(values.get("path_regex") or "").strip() or None,
            tags=tuple(str(item) for item in values.get("tags") or [])[:200],
            safe_methods_only=safe_methods_only,
            limit=max(1, min(int(values.get("limit") or hard_limit), hard_limit)),
        )
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


async def _hunt_bound_collection(
    conn: Any, run: Any, context: Mapping[str, Any], collection_id: Any,
) -> tuple[Any, dict[str, Any]]:
    collection_uuid = _uuid_or_400(str(collection_id or ""), "request collection id")
    refs = [
        dict(item) for item in context.get("request_collections") or []
        if isinstance(item, Mapping)
    ]
    ref = next((
        item for item in refs
        if str(item.get("collection_id") or "") == str(collection_uuid)
        or str(item.get("selection_id") or "") == str(collection_uuid)
    ), None)
    if ref is None:
        raise HuntRefusal(
            "collection_not_bound",
            "Request collection is not bound to this Hunt; an operator binds collections to the "
            "target (POST /targets/{id}/request-collections) before a Hunt starts.",
        )
    actual_collection_uuid = _uuid_or_400(
        str(ref.get("collection_id") or ""), "bound request collection id",
    )
    if ref.get('binding_id'):
        binding = await conn.fetchrow("""SELECT allowed_origins,environment_id FROM request_collection_bindings
            WHERE id=$1 AND collection_id=$2 AND target_id=$3 AND is_active=true
              AND target_collection_visible(collection_id,target_id)""",
            _uuid_or_400(str(ref['binding_id']), 'collection binding id'),actual_collection_uuid,
            run['device_target_id'] or run['target_id'])
        if not binding:
            raise HTTPException(403,'Request collection execution binding was revoked or changed')
        origins = binding['allowed_origins']
        if isinstance(origins,str):
            origins = json.loads(origins)
        if (list(origins) != list(ref.get('allowed_origins') or []) or
                str(binding['environment_id'] or '') != str(ref.get('environment_id') or '')):
            raise HTTPException(409,'Request collection execution binding changed after Hunt admission')
        row = await conn.fetchrow('SELECT * FROM request_collections WHERE id=$1 AND is_active=true',actual_collection_uuid)
        if not row:
            raise HTTPException(404,'Bound request collection is unavailable')
        if str(row.get('payload_sha256') or '') != str(ref.get('payload_sha256') or ''):
            raise HTTPException(409,'Bound request collection changed after Hunt admission')
        return row,ref
    row = await conn.fetchrow(
        """SELECT * FROM request_collections WHERE id=$1 AND is_active=true
           AND (($2::uuid IS NOT NULL AND target_id=$2) OR
                ($3::uuid IS NOT NULL AND device_target_id=$3))""",
        actual_collection_uuid, run["target_id"], run["device_target_id"],
    )
    if not row:
        raise HTTPException(status_code=404, detail="Bound request collection is unavailable")
    if str(row.get("payload_sha256") or "") != str(ref.get("payload_sha256") or ""):
        raise HTTPException(
            status_code=409,
            detail="Bound request collection changed after Hunt admission",
        )
    return row, ref


def _hunt_bound_selector(ref: Mapping[str, Any], *, hard_limit: int, safe_methods_only: bool = True) -> RequestCollectionSelection:
    try:
        selector = RequestCollectionSelection.from_mapping(
            ref.get("selector") if isinstance(ref.get("selector"), Mapping) else {}
        )
    except RequestCollectionContractError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return RequestCollectionSelection(
        request_ids=selector.request_ids,
        folders=selector.folders,
        methods=selector.methods,
        path_regex=selector.path_regex,
        tags=selector.tags,
        safe_methods_only=selector.safe_methods_only or safe_methods_only,
        max_requests=min(selector.max_requests, hard_limit),
    )


from .ssh_stream import router as ssh_stream_router, configure_ssh_stream
configure_ssh_stream(_pool=_pool, _hunt_run_or_404=_hunt_run_or_404,
    execute_hunt_capability=execute_hunt_capability,
    HuntCapabilityRequest=HuntCapabilityRequest, get_redis=get_redis)
router.include_router(ssh_stream_router)
