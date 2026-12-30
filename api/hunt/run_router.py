"""Public router for canonical Hunt admission, reads, and transitions."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import datetime
import json
import uuid
from typing import Any, Literal, Mapping

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .run_service import HuntRunService
from .kit_identity import current_kit, verify_kit

try:
    from list_compat import direct
    from list_contract import PageDep
except ModuleNotFoundError:  # package import layout
    from ..list_compat import direct
    from ..list_contract import PageDep

try:
    from runtime.http_archive_reader import EXPORT_RETRY_AFTER_SECONDS, ExportBusy, ExportUnavailable
    from runtime.http_archive_router import export_caller
except ModuleNotFoundError:  # package import layout
    from ..runtime.http_archive_reader import EXPORT_RETRY_AFTER_SECONDS, ExportBusy, ExportUnavailable
    from ..runtime.http_archive_router import export_caller
from .budget_amendments import HuntBudgetAmendmentRequest
from .coverage_ledger import COVERAGE_LOCUS_KEYS, CoverageLedgerError
from .skills import HuntSkillError, skill_library
from .start_guidance import with_start_guidance
from .permission_bounds import MAX_BOUNDS
from .seed_advisories import MAX_SEED_ADVISORIES
from .seed_findings import MAX_SEED_FINDINGS
from .start_contract import (
    HUNT_START_SCHEMA,
    MAX_CAPABILITIES,
    MAX_COLLECTIONS,
    MAX_CREDENTIAL_REFS,
    MAX_DIRECT_ORIGIN_ADDRESSES,
    MAX_GOAL_CHARS,
    MAX_HUNT_BODY_BYTES,
    MAX_SKILLS,
    HuntStartContract,
    HuntStartContractError,
    hunt_start_public_contract,
    normalize_hunt_start_payload,
)


class HuntStartV2PolicyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    active_testing: bool = False
    allow_state_changing_http: bool | None = None
    network_discovery: bool | None = None
    allow_oob_interactions: bool | None = None
    allow_account_creation: bool = False
    allow_identity_headers: bool = False
    allow_proxy_override_headers: bool | None = None
    allow_crafted_auth_headers: bool | None = None
    allow_auth_path_probes: bool | None = None
    allow_direct_origin: bool = False
    traffic_attribution: bool | None = None
    authorization_confirmed: bool = False
    approval_receipt_id: str | None = Field(default=None, max_length=256)
    scope_receipt_id: str | None = Field(default=None, max_length=256)


class HuntAllowAssertion(BaseModel):
    """Who set ``allow``: the Enterprise gateway sets it after the person's step-up and strips any
    value a client sent (PR G1). On local OSS the operator is the trust boundary (``local``)."""

    model_config = ConfigDict(extra="forbid")
    person: str = Field(min_length=1, max_length=200)
    proof: Literal["stepup", "launch_stepup", "local"]


class HuntSavedLoginRequest(BaseModel):
    """A saved login a person attaches at start (hunt/saved_logins.py)."""

    model_config = ConfigDict(extra="forbid")
    profile_id: str = Field(min_length=36, max_length=36)
    max_logins: int = Field(default=3, ge=1, le=50)


class HuntStartV2Request(BaseModel):
    """Typed public request for the one native Hunt start boundary."""

    model_config = ConfigDict(extra="forbid")
    schema_version: Literal["hunt-start/v2"] = HUNT_START_SCHEMA
    target_id: str = Field(min_length=1, max_length=256)
    target_kind: Literal["web", "api", "device", "network"]
    # Every bound below is the authority constant itself, never a copy of its value. A literal
    # here silently became the real limit: the request model rejected a fifth skill and a ninth
    # direct-origin address before the contract that owns those limits ever saw the request, so
    # raising them in one place changed nothing a caller could observe.
    goal: str | None = Field(default=None, max_length=MAX_GOAL_CHARS)
    objective: str | None = Field(default=None, max_length=MAX_GOAL_CHARS)
    budget_profile: Literal["fast", "balanced", "thorough"] | None = None
    policy_profile: Literal["fast", "balanced", "thorough"] | None = None
    budgets: dict[str, int] = Field(default_factory=dict, max_length=32)
    policy: HuntStartV2PolicyRequest = Field(default_factory=HuntStartV2PolicyRequest)
    credential_refs: dict[str, str] = Field(
        default_factory=dict, max_length=MAX_CREDENTIAL_REFS,
    )
    capabilities: list[str] = Field(default_factory=list, max_length=MAX_CAPABILITIES)
    request_collection_ids: list[str] = Field(
        default_factory=list, max_length=MAX_COLLECTIONS,
    )
    skill_ids: list[str] = Field(default_factory=list, max_length=MAX_SKILLS)
    direct_origin_addresses: list[str] = Field(
        default_factory=list, max_length=MAX_DIRECT_ORIGIN_ADDRESSES,
    )
    approval_receipt_id: str | None = Field(default=None, max_length=256)
    scope_receipt_id: str | None = Field(default=None, max_length=256)
    # Pre-authorization bounds (``--allow``). ``allow`` is a person's, recorded as theirs;
    # ``proposed_allow`` (the MCP start tool) becomes one pending request for a person.
    allow: list[str] | None = Field(default=None, max_length=MAX_BOUNDS)
    proposed_allow: list[str] | None = Field(default=None, max_length=MAX_BOUNDS)
    allow_asserted_by: HuntAllowAssertion | None = None
    # A person's choice, off by default: may the planner read discovered secret values through
    # secrets.inspect in this Hunt? Accepted only with allow_asserted_by (start_contract).
    secret_visibility: Literal["withheld", "agent_may_see"] | None = None
    # The sender's id for this start, kept with the Hunt (``GET /hunts?handoff_id=``).
    handoff_id: str | None = Field(default=None, max_length=36)
    # Saved logins a person attaches for this Hunt: the planner signs in with them by reference.
    saved_logins: list[HuntSavedLoginRequest] | None = Field(default=None, max_length=10)
    # Optional per-Hunt opt-out of background auto-discovery/sweep (defaults to True for active web/API Hunts).
    auto_discovery: bool | None = Field(default=None)
    # Findings of the target this Hunt starts from: the briefing opens with them (seed_findings.py).
    seed_finding_ids: list[str] | None = Field(default=None, max_length=MAX_SEED_FINDINGS)
    # Advisories (CVE ids) this Hunt starts from: briefing and lead board open with them (seed_advisories.py).
    seed_advisory_ids: list[str] | None = Field(default=None, max_length=MAX_SEED_ADVISORIES)
    # Convenience top-level override for policy.traffic_attribution (False = stealth browser mode).
    traffic_attribution: bool | None = Field(default=None)
    # Optional Enterprise execution placement (e.g. {"network": "base" | "<slug>" | "pool:<slug>"}).
    # Stripped by the Enterprise Gateway before reaching the engine; standalone OSS accepts local/base.
    placement: dict[str, Any] | None = Field(default=None, max_length=16)


class HuntStartV2Response(BaseModel):
    """Stable Hunt-start response with room for additive public metadata."""

    model_config = ConfigDict(extra="allow")
    hunt_id: str | None = None
    target_kind: str | None = None
    target_id: str | None = None
    objective: str | None = None
    status: str | None = None
    budget_profile: str | None = None
    policy: dict[str, Any] = Field(default_factory=dict)
    budget: dict[str, Any] = Field(default_factory=dict)
    budget_used: dict[str, Any] = Field(default_factory=dict)
    capabilities: list[dict[str, Any]] = Field(default_factory=list)
    skills: list[dict[str, Any]] = Field(default_factory=list)
    context_pack: dict[str, Any] = Field(default_factory=dict)


class HuntFinishRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    summary: str = Field(min_length=1, max_length=20_000)
    next_actions: list[str] = Field(default_factory=list, max_length=100)
    force: bool = Field(
        default=False,
        description=(
            "Finish a web Hunt although coverage is still open (discovery not finished, or known "
            "endpoints with untested test classes) and wall and budget remain; needs force_reason."
        ),
    )
    force_reason: str | None = Field(
        default=None, max_length=2_000,
        description="Why the open coverage is left untested; recorded in the debrief with it.",
    )


class HuntCoverageAngleRequest(BaseModel):
    """One exact investigation angle; never a finding or proof assertion."""

    model_config = ConfigDict(extra="forbid")
    family: str = Field(min_length=1, max_length=80)
    locus: dict[str, Any] = Field(
        default_factory=dict,
        description=(
            "Concrete dimensions of this angle (string or integer values). Accepted keys: "
            + ", ".join(COVERAGE_LOCUS_KEYS)
            + ". Unknown keys and an empty locus are refused."
        ),
        json_schema_extra={
            "propertyNames": {"enum": list(COVERAGE_LOCUS_KEYS)},
            "additionalProperties": {"type": ["string", "integer"]},
            "minProperties": 1,
        },
    )
    mechanism: str = Field(default="", max_length=1000)
    principal_context: dict[str, Any] = Field(default_factory=dict)
    hypothesis: str = Field(default="", max_length=8000)
    status: Literal["planned", "testing", "negative", "partial", "blocked", "candidate"]
    evidence_action_ids: list[str] = Field(default_factory=list, max_length=50)
    contradictory_evidence_action_ids: list[str] = Field(default_factory=list, max_length=50)
    candidate_id: str | None = Field(default=None, max_length=80)
    hypothesis_id: str | None = Field(
        default=None, max_length=80,
        description=(
            "The lead on the target's lead board this angle works. Recording the angle then moves "
            "the lead: planned holds it, testing starts it, negative counts a test that found nothing "
            "and hands it back, candidate marks it supported, blocked releases it."
        ),
    )
    blocker: str = Field(default="", max_length=2000)
    proof_gap: str = Field(default="", max_length=4000)


class HuntSkillSuggestionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    signals: list[str] = Field(default_factory=list, max_length=20)


class HuntSkillBindRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(default="", max_length=500)
    evidence_refs: list[str] = Field(default_factory=list, max_length=20)
    auto_read: bool = Field(
        default=False,
        description="If true, record the methodology read event automatically before binding so binding succeeds in one call.",
    )


class HuntSkillUsageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    state: Literal["used", "completed", "deferred"]
    action_id: str | None = Field(default=None, max_length=256)
    evidence_refs: list[str] = Field(default_factory=list, max_length=20)
    reason: str = Field(default="", max_length=500)


router = APIRouter()
_service_provider: Callable[[], HuntRunService] | None = None
_start_handler: Callable[[HuntStartContract], Awaitable[dict[str, Any]]] | None = None
_metrics_provider: Callable[[], Mapping[str, Any]] | None = None
_standing_authorization_resolver: Callable[[str], Awaitable[Mapping[str, Any] | None]] | None = None
_target_scope_refusal_resolver: Callable[[str], Awaitable[Mapping[str, Any] | None]] | None = None

PRIVILEGED_POLICY_FLAGS = (
    "active_testing", "allow_state_changing_http", "network_discovery",
    "allow_oob_interactions", "allow_account_creation", "allow_identity_headers",
    "allow_proxy_override_headers", "allow_crafted_auth_headers", "allow_auth_path_probes",
    "allow_direct_origin",
)


def configure_hunt_run_router(
    service_provider: Callable[[], HuntRunService],
    *,
    start_handler: Callable[[HuntStartContract], Awaitable[dict[str, Any]]] | None = None,
    metrics_provider: Callable[[], Mapping[str, Any]] | None = None,
    standing_authorization_resolver: (
        Callable[[str], Awaitable[Mapping[str, Any] | None]] | None
    ) = None,
    target_scope_refusal_resolver: (
        Callable[[str], Awaitable[Mapping[str, Any] | None]] | None
    ) = None,
) -> None:
    global _metrics_provider, _service_provider, _start_handler, _standing_authorization_resolver
    global _target_scope_refusal_resolver
    _service_provider = service_provider
    _start_handler = start_handler
    _metrics_provider = metrics_provider
    _standing_authorization_resolver = standing_authorization_resolver
    _target_scope_refusal_resolver = target_scope_refusal_resolver


def _needs_receipt(payload: Mapping[str, Any]) -> bool:
    """Whether the start asks for privileged authority without naming an approval receipt."""
    policy = payload.get("policy")
    if not isinstance(policy, Mapping) or policy.get("approval_receipt_id") or payload.get("approval_receipt_id"):
        return False
    return bool(payload.get("credential_refs")) or any(policy.get(flag) for flag in PRIVILEGED_POLICY_FLAGS)


async def apply_standing_authorization(
    payload: dict[str, Any],
    resolver: Callable[[str], Awaitable[Mapping[str, Any] | None]] | None,
) -> dict[str, Any]:
    """Fill a privileged Hunt policy from the target's standing authorization.

    Authorize once per target: when the policy asks for active, network, mutation, OOB,
    identity-header or direct-origin authority without naming a receipt, the target's standing
    authorization (recorded through the target authorization endpoint) supplies the approval
    and scope receipt ids and stands as the confirmed authorization, including credentials
    explicitly selected for this target. A policy naming its own receipt is left untouched.
    """
    policy = payload.get("policy")
    if resolver is None or not isinstance(policy, dict) or not _needs_receipt(payload):
        return payload
    target_id = str(payload.get("target_id") or "").strip()
    if not target_id:
        return payload
    standing = await resolver(target_id)
    if not standing or not standing.get("approval_receipt_id"):
        return payload
    policy = dict(policy)
    policy["approval_receipt_id"] = str(standing["approval_receipt_id"])
    if standing.get("scope_receipt_id"):
        policy["scope_receipt_id"] = str(standing["scope_receipt_id"])
    policy["authorization_confirmed"] = True
    return {**payload, "policy": policy}


async def refuse_blocked_target_scope(
    payload: Mapping[str, Any],
    resolver: Callable[[str], Awaitable[Mapping[str, Any] | None]] | None,
) -> None:
    """Refuse a privileged start whose target scope is blocked, before asking for a receipt.

    Without a receipt the contract tells the caller to authorize the target. When the target's
    scope is blocked (a private address under ``SHAKERSCAN_PRIVATE_NETWORK_TARGETS=refuse``) the
    authorization endpoint refuses too, so that remedy can never work; the scope verdict and its
    reason are the answer. Starts that name a receipt -- explicit or standing -- are decided by
    receipt validation as before. The resolver only ever refuses: None admits nothing here.
    """
    if resolver is None or not _needs_receipt(payload):
        return
    target_id = str(payload.get("target_id") or "").strip()
    if not target_id:
        return
    refusal = await resolver(target_id)
    if not refusal:
        return
    raise HTTPException(
        status_code=422,
        detail={
            "error": "target_scope_blocked",
            "message": str(refusal.get("message") or "the target's scope is blocked"),
            "blocked_by": list(refusal.get("blocked_by") or []),
            "schema_version": HUNT_START_SCHEMA,
        },
    )


def _service() -> HuntRunService:
    service = _service_provider() if _service_provider is not None else None
    if service is None:
        raise HTTPException(status_code=503, detail="Hunt service is not ready")
    return service


async def parse_hunt_start_body(request: Request) -> HuntStartV2Request:
    raw_body = await request.body()
    if len(raw_body) > MAX_HUNT_BODY_BYTES:
        raise HTTPException(
            status_code=413,
            detail={
                "error": "request_body_too_large",
                "message": "Hunt request body exceeds the public API limit.",
                "max_bytes": MAX_HUNT_BODY_BYTES,
            },
        )
    try:
        decoded = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "invalid_json",
                "message": "Hunt request body must be valid JSON.",
            },
        ) from exc
    if not isinstance(decoded, Mapping):
        raise HTTPException(
            status_code=422,
            detail={
                "error": "invalid_request_shape",
                "message": "Hunt request body must be an object.",
            },
        )
    if "policy" not in decoded:
        raise HTTPException(
            status_code=422,
            detail={
                "error": "explicit_v2_policy_required",
                "message": "Hunt starts must include the hunt-start/v2 policy object",
                "schema_version": HUNT_START_SCHEMA,
            },
        )
    try:
        return HuntStartV2Request.model_validate(decoded)
    except ValidationError as exc:
        raise RequestValidationError(exc.errors()) from exc


@router.post(
    "/hunts",
    response_model=HuntStartV2Response,
    tags=["Hunt"],
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "application/json": {
                    "schema": HuntStartV2Request.model_json_schema(),
                },
            },
        },
    },
)
async def start_hunt(request: Request, response: Response):
    """Create one target-kind-aware Hunt through the native V2 authority boundary."""
    if _start_handler is None:
        raise HTTPException(status_code=503, detail="Hunt start service is not ready")
    parsed = await parse_hunt_start_body(request)
    auto_discovery_requested = parsed.auto_discovery
    try:
        raw_payload = parsed.model_dump(mode="python", exclude_none=True)
        raw_payload.pop("auto_discovery", None)
        raw_placement = raw_payload.pop("placement", None)
        if isinstance(raw_placement, Mapping):
            net = str(raw_placement.get("network") or "").strip().lower()
            if net and net not in {"base", "server", "local", "auto"}:
                raise HTTPException(
                    status_code=422,
                    detail={
                        "error": "enterprise_required",
                        "message": (
                            f"Remote execution location '{net}' requires ShakerScan Enterprise "
                            "with a connected Network Agent; omit placement or use 'base' on standalone OSS."
                        ),
                    },
                )
        top_ta = raw_payload.pop("traffic_attribution", None)
        pol = dict(raw_payload.get("policy") or {})
        if top_ta is not None and "traffic_attribution" not in pol:
            pol["traffic_attribution"] = bool(top_ta)
        elif "traffic_attribution" not in pol:
            try:
                from settings_routes.router import default_traffic_attribution_enabled_durable
            except ModuleNotFoundError:
                from ..settings_routes.router import default_traffic_attribution_enabled_durable
            pol["traffic_attribution"] = await default_traffic_attribution_enabled_durable()
        raw_payload["policy"] = pol
        payload = await apply_standing_authorization(
            raw_payload,
            _standing_authorization_resolver,
        )
        await refuse_blocked_target_scope(payload, _target_scope_refusal_resolver)
        contract = normalize_hunt_start_payload(payload)
        header = getattr(request, "headers", {}).get("x-shakerscan-kit")
        token = current_kit.set(verify_kit(header, await request.body() if header is not None else b""))
        try:
            result = await _start_handler(contract)
        finally:
            current_kit.reset(token)
    except HuntStartContractError as exc:
        raise HTTPException(
            status_code=422,
            detail={
                "message": str(exc), "schema_version": HUNT_START_SCHEMA,
                **({"error": exc.code, "reason_code": exc.code} if exc.code else {}),
            },
        ) from exc
    response.headers["x-shakerscan-hunt-contract"] = "v2"
    # The target's lead board, brought up to date for the new Hunt. Never fails or delays a start
    # beyond its bound.
    if isinstance(result, Mapping) and result.get("hunt_id"):
        from .lead_seeding import seed_started_hunt
        await seed_started_hunt(result["hunt_id"])
        # A web Hunt with active testing authority maps its target itself (crawl, content
        # discovery, description and product probes, templates), in the background, through its
        # own capability calls. A passive Hunt keeps its zero authority: the engine adds nothing.
        from .auto_discovery import start as start_auto_discovery, testing_authority
        from .coverage_map import COVERAGE_TARGET_KINDS
        if auto_discovery_requested is False and isinstance(result, dict):
            result["auto_discovery"] = {
                "started": False,
                "reason": "disabled_by_request",
            }
        elif (str(result.get("target_kind") or "") in COVERAGE_TARGET_KINDS and isinstance(result, dict)
                and testing_authority(result)
                and start_auto_discovery(str(result["hunt_id"])) is not None):
            result["auto_discovery"] = {
                "started": True,
                "progress": f"GET /hunts/{result['hunt_id']}/coverage",
                "note": ("The engine is crawling, running content discovery and probing for API "
                         "descriptions and known products in this Hunt; its actions appear in the "
                         "record. Test what it maps: the coverage report lists what is untested."),
            }
    # Budget warnings and the verifiable families: advisory, never a refusal.
    return with_start_guidance(result)


@router.get("/hunts/contract", tags=["Hunt"])
async def get_hunt_contract():
    return hunt_start_public_contract()


@router.get("/hunts/permission-requests", tags=["Hunt"])
async def list_permission_requests(
    page: PageDep,
    status: str | None = Query(None),
    hunt_id: str | None = Query(None),
):
    """Permission requests of every Hunt (or of ``hunt_id``) as one ``list/v1`` feed, oldest
    first; ``since=`` the previous page's ``generated_at`` for what was raised or decided since.
    Declared here, ahead of ``/hunts/{hunt_id}``, which would otherwise take the path."""
    from .permission_router import list_permission_request_feed

    return await list_permission_request_feed(page, status=status, hunt_id=hunt_id)


@router.get("/hunt/skills", tags=["Hunt"])
async def list_hunt_skills(
    target_kind: str | None = Query(None),
    support: str | None = Query(None),
    goal: str | None = Query(None, max_length=2000),
):
    """List the testing methodology a hunt can bind, with an honest support level.

    Unbindable skills are listed too. ShakerScan has no capability for several adapters the
    methodology assumes, and naming that gap here is what stops a planner committing to a
    procedure it cannot execute.
    """
    library = skill_library()
    try:
        specs = library.list(target_kind=target_kind, support=support)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    result = {
        "skills": [spec.catalog_entry() for spec in specs],
        "count": len(specs),
        "bindable_count": sum(1 for spec in specs if spec.bindable),
        "catalog": library.health(),
    }
    if goal is not None:
        result["suggested"] = list(library.suggest(
            goal=goal, target_kind=target_kind or "web",
        ))
        result["suggestions_are_advisory"] = True
    from .skills import list_core_guides
    result["core_guides"] = list_core_guides()
    return result


@router.get("/hunt/skills/core", tags=["Hunt"])
async def list_hunt_skill_core_guides():
    """List the prose core methodology guides referenced by skills/web/*.md."""
    from .skills import list_core_guides
    return {"guides": list_core_guides()}


@router.get("/hunt/skills/core/{guide_id}", tags=["Hunt"])
async def get_hunt_skill_core_guide(guide_id: str):
    """Return one core methodology guide from skills/web/core/."""
    from .skills import read_core_guide
    try:
        return read_core_guide(guide_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=f"unknown core guide {guide_id}") from exc


@router.get("/hunt/skills/{skill_id}", tags=["Hunt"])
async def get_hunt_skill(skill_id: str, include_methodology: bool = Query(True)):
    """Return one skill, with its methodology text unless the caller opts out."""
    try:
        spec = skill_library().require(skill_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=f"unknown skill {skill_id}") from exc
    try:
        return spec.public(include_body=include_methodology)
    except (OSError, UnicodeError, HuntSkillError) as exc:
        raise HTTPException(
            status_code=503, detail="skill methodology is unavailable"
        ) from exc


@router.get("/hunts/lifecycle-metrics", tags=["Hunt"])
async def get_hunt_lifecycle_metrics():
    if _metrics_provider is None:
        raise HTTPException(status_code=503, detail="Hunt lifecycle metrics are not ready")
    return dict(_metrics_provider())


@router.post("/hunts/{hunt_id}/skills/suggestions", tags=["Hunt"])
async def suggest_hunt_skills(
    hunt_id: str, request: HuntSkillSuggestionRequest,
):
    """Return a compact, evidence-aware shortlist without loading skill bodies."""
    return await _service().skill_suggestions(hunt_id, signals=request.signals)


@router.post("/hunts/{hunt_id}/skills/{skill_id}/read", tags=["Hunt"])
async def read_hunt_skill(hunt_id: str, skill_id: str):
    """Load exactly one methodology and record the explicit context spend."""
    return await _service().read_skill(hunt_id, skill_id)


@router.post("/hunts/{hunt_id}/skills/{skill_id}/bind", tags=["Hunt"])
async def bind_hunt_skill(
    hunt_id: str, skill_id: str, request: HuntSkillBindRequest,
    include_actions: bool = Query(True),
):
    return await _service().bind_skill(
        hunt_id, skill_id, reason=request.reason,
        evidence_refs=request.evidence_refs,
        include_actions=include_actions,
        auto_read=request.auto_read,
    )


@router.delete("/hunts/{hunt_id}/skills/{skill_id}", tags=["Hunt"])
async def unbind_hunt_skill(
    hunt_id: str, skill_id: str,
    reason: str = Query("", max_length=500),
    include_actions: bool = Query(True),
):
    return await _service().unbind_skill(
        hunt_id, skill_id, reason=reason, include_actions=include_actions,
    )


@router.post("/hunts/{hunt_id}/skills/{skill_id}/usage", tags=["Hunt"])
async def record_hunt_skill_usage(
    hunt_id: str, skill_id: str, request: HuntSkillUsageRequest,
    include_actions: bool = Query(True),
):
    return await _service().record_skill_usage(
        hunt_id, skill_id, state=request.state, action_id=request.action_id,
        evidence_refs=request.evidence_refs, reason=request.reason,
        include_actions=include_actions,
    )


@router.get("/hunts/{hunt_id}")
async def get_hunt(
    hunt_id: str,
    include_actions: bool = Query(True),
    actions_limit: int | None = Query(None, ge=0, le=500),
    actions_offset: int = Query(0, ge=0),
    actions_after: uuid.UUID | None = Query(None, description="Page after this action in the same Hunt."),
):
    return await _service().get(
        hunt_id,
        include_actions=include_actions,
        actions_limit=actions_limit,
        actions_offset=actions_offset,
        **({"actions_after": actions_after} if isinstance(actions_after, uuid.UUID) else {}),
    )


def _coverage_http_error(exc: CoverageLedgerError) -> HTTPException:
    return HTTPException(
        status_code=exc.status_code,
        detail={**exc.details, "error": exc.code, "message": str(exc)},
    )


@router.post("/hunts/{hunt_id}/coverage-angles", tags=["Hunt"])
async def record_hunt_coverage_angle(
    hunt_id: str, request: HuntCoverageAngleRequest,
):
    """Append a server-bound coverage event for one concrete investigation angle."""
    try:
        return await _service().record_coverage_angle(
            hunt_id, values=request.model_dump(mode="python"),
        )
    except CoverageLedgerError as exc:
        raise _coverage_http_error(exc) from exc


@router.get("/hunts/{hunt_id}/coverage-angles", tags=["Hunt"])
async def get_hunt_coverage_angles(
    hunt_id: str,
    status: str | None = Query(None, max_length=40),
    family: str | None = Query(None, max_length=80),
    limit: int = Query(200, ge=1, le=500),
):
    """Read the newest state of each exact angle; history remains append-only in storage."""
    try:
        return await _service().coverage_angles(
            hunt_id, status=status, family=family, limit=limit,
        )
    except CoverageLedgerError as exc:
        raise _coverage_http_error(exc) from exc


@router.get("/hunts/{hunt_id}/checkpoint", tags=["Hunt"])
async def get_hunt_checkpoint(hunt_id: str):
    """Return a bounded server-derived handoff for resume or context compaction."""
    return await _service().checkpoint(hunt_id)


@router.get("/hunts/{hunt_id}/record", tags=["Hunt"])
async def export_hunt_record(
    hunt_id: str,
    request: Request,
    include_http_archive: bool = Query(default=True),
):
    """Download the redacted explicit decision trace plus (by default) archived HTTP calls."""
    try:
        content = await _service().export_record_json(
            hunt_id, caller=export_caller(request), include_http_archive=include_http_archive,
        )
    except (ExportBusy, ExportUnavailable) as exc:
        raise HTTPException(
            status_code=503, detail="archive exports are busy; retry shortly",
            headers={"Retry-After": str(EXPORT_RETRY_AFTER_SECONDS)},
        ) from exc
    return Response(
        content,
        media_type="application/json",
        headers={
            "content-disposition": f'attachment; filename="shakerscan-hunt-{hunt_id}.json"',
            "x-shakerscan-trace-kind": "explicit_decision_trace",
        },
    )


@router.get("/hunts")
async def list_hunts(
    target_id: list[str] | None = Query(
        None, description="A target or device id; repeat it (or separate ids with commas) for several, at most 500.",
    ),
    status: str | None = Query(None),
    target_kind: str | None = Query(None),
    budget_profile: str | None = Query(None),
    root_domain: str | None = Query(None),
    search: str | None = Query(None, max_length=200),
    sort_by: str = Query("created_at"),
    sort_order: str = Query("desc"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    handoff_id: str | None = Query(None, max_length=36),
    updated_after: datetime | None = Query(
        None, description="Return hunts created or updated at or after this ISO-8601 timestamp.",
    ),
):
    """List hunts across every target, filtered, sorted and paged. ``handoff_id``: the Hunt a
    start with that handoff id created (``hunt_start_public_contract`` ``handoff``)."""
    updated_after_val = direct(updated_after)
    handoff_id_val = direct(handoff_id)
    return await _service().list(
        target_id=direct(target_id), status=direct(status), target_kind=direct(target_kind),
        budget_profile=direct(budget_profile), root_domain=direct(root_domain), search=direct(search),
        sort_by=direct(sort_by), sort_order=direct(sort_order), limit=direct(limit), offset=direct(offset),
        **({"handoff_id": handoff_id_val} if handoff_id_val else {}),
        **({"updated_after": updated_after_val} if updated_after_val is not None else {}),
    )


@router.post("/hunts/{hunt_id}/finish")
async def finish_hunt(hunt_id: str, request: HuntFinishRequest):
    """Finish with a debrief. A web Hunt with open coverage and time and budget left is refused
    (409, naming what is open) unless ``force`` with a ``force_reason``; the debrief records the
    coverage at finish."""
    effective_force = bool(request.force or (request.force_reason and request.force_reason.strip()))
    return await _service().finish(
        hunt_id, summary=request.summary, next_actions=request.next_actions,
        force=effective_force, force_reason=request.force_reason,
    )


@router.get("/hunts/{hunt_id}/coverage", tags=["Hunt"])
async def get_hunt_coverage(
    hunt_id: str,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    test_class: str | None = Query(None, max_length=40, alias="class"),
):
    """Open coverage of a web Hunt: discovery steps, known endpoints and the test classes not yet
    run on them, each with the check that closes it (``class_guide``). A worklist, never proof."""
    return await _service().coverage(hunt_id, limit=limit, offset=offset, class_filter=test_class)


@router.post("/hunts/{hunt_id}/cancel")
async def cancel_hunt(hunt_id: str):
    return await _service().cancel(hunt_id)


@router.post("/hunts/{hunt_id}/resume")
async def resume_hunt(hunt_id: str):
    return await _service().resume(hunt_id)


@router.post("/hunts/{hunt_id}/budget-amendments", tags=["Hunt"])
async def amend_hunt_budget(hunt_id: str, request: HuntBudgetAmendmentRequest):
    """Apply explicit operator-selected total limits, without granting permissions."""
    return await _service().amend_budget(hunt_id, request)


@router.get("/hunts/{hunt_id}/budget-amendments", tags=["Hunt"])
async def get_hunt_budget_amendments(
    hunt_id: str, after_revision: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=200),
):
    return await _service().budget_amendments(hunt_id, after_revision=after_revision, limit=limit)


__all__ = [
    "HuntCoverageAngleRequest",
    "HuntFinishRequest",
    "HuntStartV2PolicyRequest",
    "HuntStartV2Request",
    "HuntStartV2Response",
    "HuntSkillBindRequest",
    "HuntSkillSuggestionRequest",
    "HuntSkillUsageRequest",
    "bind_hunt_skill",
    "cancel_hunt",
    "configure_hunt_run_router",
    "finish_hunt",
    "get_hunt",
    "get_hunt_checkpoint",
    "get_hunt_coverage",
    "get_hunt_coverage_angles",
    "get_hunt_contract",
    "get_hunt_lifecycle_metrics",
    "get_hunt_skill",
    "list_hunt_skills",
    "list_hunts",
    "parse_hunt_start_body",
    "resume_hunt",
    "read_hunt_skill",
    "record_hunt_coverage_angle",
    "record_hunt_skill_usage",
    "router",
    "start_hunt",
    "suggest_hunt_skills",
    "unbind_hunt_skill",
]


from .authorization_router import router as _authorization_router

router.include_router(_authorization_router)

# Permission requests: reads, long-poll, a person's decision and revocation. No create route.
from .permission_router import configure_permission_router, router as _permission_router  # noqa: E402

configure_permission_router(lambda: _service()._pool())
router.include_router(_permission_router)
