"""Durable Hunt run reads and terminal lifecycle transitions."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import importlib
import logging
import json
import re
from typing import Any, Mapping
import uuid

from fastapi import HTTPException

from .budget_amendments import (
    HuntBudgetAmendmentRequest, amendable_dimensions, apply_budget_amendment, read_amendments,
    require_resume_headroom,
)

from .activity import IN_FLIGHT_STATES
from .briefing import reproject_snapshot, static_briefing, with_live_briefing
try:
    from targets.skill_trust import action_trust
except ModuleNotFoundError:  # pragma: no cover - package import layout
    from ..targets.skill_trust import action_trust
from .credential_uses import read_credential_uses
from .start_contract import HANDOFF_ID_RE
from .discovered_secrets import read_hunt_uses
from .hypothesis_release import release_hunt_claims
from .permission_grants import settle_for_ended_hunt
from .permission_store import decided_summary, pending_summary
from .finding_verifications import HUNT_FINDINGS_QUERY
from .auto_discovery import (
    DEFERRED_FINISH_NOTE, deferred_finish_values, deferred_from_notes, deferred_note, engine_busy,
    defer_finish, stop as stop_engine_work, sweep_following, sweep_running, testing_authority, wait_stopped,
)
from .coverage_map import (
    COVERAGE_TARGET_KINDS,
    MIN_FORCE_REASON_CHARS,
    compact_open_coverage,
    coverage_page,
    debrief_coverage,
    finish_guard,
    load_coverage,
)
from .coverage_ledger import (
    COVERAGE_WRITABLE_RUN_STATUSES,
    build_hunt_checkpoint,
    coverage_history as _coverage_history,
    list_coverage_angles as _list_coverage_angles,
    record_coverage_angle as _record_coverage_angle,
)

from .skills import (
    MAX_CONTEXT_SKILL_SUGGESTIONS,
    MAX_SKILLS_PER_HUNT,
    HuntSkillError,
    HuntSkillSpec,
    read_skill_body,
    skill_library,
    skill_context_section,
)

logger = logging.getLogger(__name__)
# How long a finish waits for the engine's stopped discovery calls to settle (a client's finish
# call must still answer well within its own timeout).
ENGINE_STOP_SETTLE_SECONDS = 15.0
# A finish the planner recorded and no engine work in this process will complete (the API
# restarted) is completed once the Hunt has had no action for this long: a sweep still running in
# another API process is never cut short (its calls are at most seconds apart, and a long one is
# an action in flight).
DEFERRED_RECOVERY_QUIET_SECONDS = 300.0

try:
    from runtime.hunt_http_exchange_contract import public_capture_references
except ModuleNotFoundError:
    from ..runtime.hunt_http_exchange_contract import public_capture_references

try:
    from redaction import redact_sensitive
except ModuleNotFoundError:  # package import layout
    from scanner.redaction import redact_sensitive

try:
    from runtime.http_archive_reader import (
        MAX_EXPORT_ROWS,
        build_export,
        count_transactions,
        export_admission,
        export_read_budget,
        read_archive_stats,
        read_transaction_payloads,
        read_transactions,
    )
except ModuleNotFoundError:  # package import layout
    from ..runtime.http_archive_reader import (
        MAX_EXPORT_ROWS,
        build_export,
        count_transactions,
        export_admission,
        export_read_budget,
        read_archive_stats,
        read_transaction_payloads,
        read_transactions,
    )

try:
    from runtime.archive_body_masking import withhold_in_document
    from runtime.hunt_http_exchange import hunt_saved_login_secrets
    from runtime.scan_archive_secrets import hunt_credential_secrets
except ModuleNotFoundError:  # package import layout
    from ..runtime.archive_body_masking import withhold_in_document
    from ..runtime.hunt_http_exchange import hunt_saved_login_secrets
    from ..runtime.scan_archive_secrets import hunt_credential_secrets

agent_tools = importlib.import_module(
    "agent_tools" if __package__ == "hunt" else "api.agent_tools"
)

try:
    from hunt.cancellation import signal_cancelled_jobs
except ModuleNotFoundError:  # package import in host-side tests
    from .cancellation import signal_cancelled_jobs


HUNT_TARGET_KINDS = frozenset({"web", "api", "device", "network"})
HUNT_BUDGET_PROFILE_NAMES = frozenset({"fast", "balanced", "thorough"})
# Sortable columns, mapped explicitly so a client cannot name an arbitrary expression.
HUNT_SORT_COLUMNS = {
    "created_at": "h.created_at",
    "updated_at": "h.updated_at",
    "completed_at": "h.completed_at",
    "status": "h.status",
    "objective": "h.objective",
    "target_url": "COALESCE(t.url, d.primary_locator)",
}
HUNT_RUN_STATUSES = frozenset({
    "created",
    "active",
    "awaiting_planner",
    "completed",
    "cancelled",
    "failed",
    "budget_exhausted",
})
ACTIVE_HUNT_STATUSES = frozenset({"active", "awaiting_planner"})
HUNT_SKILL_USAGE_STATES = frozenset({"used", "completed", "deferred"})
_SKILL_SIGNAL_KEYS = frozenset({
    "auth", "authentication", "content_type", "endpoint", "endpoints", "framework",
    "frameworks", "protocol", "protocols", "route", "routes", "service", "services",
    "service_name", "product", "tunnel",
    "stack", "tags", "technologies", "technology",
})

_ACTION_REFERENCE_FIELDS = {
    "scan_id": "scan_ids",
    "scan_ids": "scan_ids",
    "queued_scan_id": "scan_ids",
    "finding_id": "finding_ids",
    "finding_ids": "finding_ids",
    "verified_finding_id": "finding_ids",
    "verified_finding_ids": "finding_ids",
    "candidate_id": "candidate_ids",
    "candidate_ids": "candidate_ids",
    "evidence_id": "evidence_ids",
    "evidence_ids": "evidence_ids",
    "evidence_ref": "evidence_ids",
    "evidence_instance_id": "evidence_ids",
    "evidence_instance_ids": "evidence_ids",
}


def _uuid_or_400(value: str, label: str) -> uuid.UUID:
    try:
        return uuid.UUID(str(value))
    except (TypeError, ValueError, AttributeError) as exc:
        raise HTTPException(status_code=400, detail=f"Invalid {label}") from exc


def _decode_json(value: Any, default: Any) -> Any:
    decoded = value
    if isinstance(value, str):
        try:
            decoded = json.loads(value)
        except json.JSONDecodeError:
            decoded = value
    return decoded if isinstance(decoded, type(default)) else default


def _row_dict(row: Any) -> dict[str, Any]:
    item = dict(row or {})
    for key, value in tuple(item.items()):
        if isinstance(value, uuid.UUID):
            item[key] = str(value)
        elif isinstance(value, datetime):
            item[key] = value.isoformat()
    return item


def _bounded_text(value: Any, *, maximum: int) -> str:
    return str(value or "").strip()[:maximum]


def _json_object_copy(value: Any) -> dict[str, Any]:
    return json.loads(json.dumps(_decode_json(value, {})))


def _skill_signal_values(context: Mapping[str, Any]) -> tuple[str, ...]:
    """Extract a small technology/surface vocabulary without copying context into prompts."""
    values: list[str] = []

    def visit(node: Any, *, key: str = "", depth: int = 0) -> None:
        if depth > 5 or len(values) >= 40:
            return
        if isinstance(node, Mapping):
            for raw_key, child in node.items():
                name = str(raw_key).strip().lower()
                if name in {"skills", "capabilities", "policy", "budget"}:
                    continue  # Suggestions and schemas are not observed target evidence.
                if name == "seed_advisories" and isinstance(child, Mapping):
                    items = child.get("items") or child.get("advisories") or []
                    if isinstance(items, (list, tuple)) and items:
                        for token in ("advisory", "cve"):
                            if token not in values and len(values) < 40:
                                values.append(token)
                        visit(items, key=name, depth=depth + 1)
                    continue
                if name in {"web_origin", "service_origin"} and isinstance(child, str):
                    if child.startswith(("http://", "https://")) and "http" not in values:
                        values.append("http")  # A surface signal, not a raw target URL.
                elif name in _SKILL_SIGNAL_KEYS:
                    visit(child, key=name, depth=depth + 1)
                elif isinstance(child, (Mapping, list, tuple)):
                    visit(child, key=name, depth=depth + 1)
        elif isinstance(node, (list, tuple)):
            for child in node[:20]:
                visit(child, key=key, depth=depth + 1)
        elif key in _SKILL_SIGNAL_KEYS:
            text = _bounded_text(node, maximum=160)
            if text and text not in values:
                values.append(text)

    visit(context)
    return tuple(values)


def public_hunt_skill_event(row: Any) -> dict[str, Any]:
    item = _row_dict(row)
    return {
        "event_id": str(item.get("id")) if item.get("id") else None,
        "skill_id": item.get("skill_id"),
        "event_type": item.get("event_type"),
        "skill_version": item.get("skill_version"),
        "body_sha256": item.get("body_sha256"),
        "reason": item.get("reason"),
        "evidence_refs": _decode_json(item.get("evidence_refs"), []),
        "action_id": str(item.get("action_id")) if item.get("action_id") else None,
        "created_at": item.get("created_at"),
    }


def _requested_skill_ids(context: Mapping[str, Any]) -> list[str]:
    skills = context.get("skills") if isinstance(context.get("skills"), Mapping) else {}
    selection = (
        skills.get("selection") if isinstance(skills.get("selection"), Mapping) else {}
    )
    values = selection.get("requested_skill_ids")
    if not isinstance(values, list):
        values = [
            item.get("skill_id")
            for item in skills.get("bound") or []
            if isinstance(item, Mapping) and item.get("requested") is True
        ]
    return list(dict.fromkeys(
        str(item).strip() for item in values if str(item or "").strip()
    ))


def _resolve_skill_url_templates(context: dict[str, Any], hunt_id: str) -> dict[str, Any]:
    skills = context.get("skills")
    if not isinstance(skills, Mapping):
        return context
    copied = json.loads(json.dumps(context))

    def visit(node: Any) -> Any:
        if isinstance(node, dict):
            return {key: visit(value) for key, value in node.items()}
        if isinstance(node, list):
            return [visit(value) for value in node]
        if isinstance(node, str):
            return node.replace("{hunt_id}", hunt_id)
        return node

    copied["skills"] = visit(copied["skills"])
    return copied


def _refresh_skill_context(
    context: dict[str, Any], *, objective: str, target_kind: str,
    allowed_capabilities: list[str], requested: list[str], signals: tuple[str, ...] = (),
) -> tuple[dict[str, Any], tuple[HuntSkillSpec, ...]]:
    library = skill_library()
    specs = library.resolve_for_hunt(requested, target_kind=target_kind)
    # Start, mid-run bind, and unbind share the same advisory context. Only execution
    # enforces capability authority; unavailable techniques remain explicit coverage gaps.
    context["skills"] = skill_context_section(
        specs, requested=requested, library=library, target_kind=target_kind,
        allowed_capabilities=allowed_capabilities, goal=objective, signals=signals,
    )
    return context, specs


def _uuid_reference(value: Any) -> str | None:
    try:
        return str(uuid.UUID(str(value)))
    except (TypeError, ValueError, AttributeError):
        return None


def _action_reference_ids(value: Any) -> dict[str, list[str]]:
    """Extract only typed UUID references from a redacted action result."""

    references: dict[str, list[str]] = {
        "scan_ids": [],
        "finding_ids": [],
        "candidate_ids": [],
        "evidence_ids": [],
    }

    def visit(node: Any, *, depth: int = 0) -> None:
        if depth > 6:
            return
        if isinstance(node, Mapping):
            for raw_key, raw_value in node.items():
                key = str(raw_key)
                reference_kind = _ACTION_REFERENCE_FIELDS.get(key)
                if reference_kind:
                    values = raw_value if isinstance(raw_value, (list, tuple)) else [raw_value]
                    for candidate in values:
                        reference = _uuid_reference(candidate)
                        if reference and reference not in references[reference_kind]:
                            references[reference_kind].append(reference)
                if isinstance(raw_value, (Mapping, list, tuple)):
                    visit(raw_value, depth=depth + 1)
        elif isinstance(node, (list, tuple)):
            for child in node:
                visit(child, depth=depth + 1)

    visit(value)
    return references


BUDGET_REFUSAL_PREFIXES = ("budget_exhausted:", "budget_insufficient_for_action:")


def _public_action_error(summary: Mapping[str, Any], refusal_stage: str | None) -> dict[str, Any]:
    """The bounded reason an action failed or was refused; absent when none was recorded.

    ``refusal_stage`` is ``admission`` for a Hunt budget refusal and ``verification`` for a
    verifier that refused before sending any request; both were charged nothing.
    """
    error = str(summary.get("error") or "").strip()
    if not error:
        return {}
    public: dict[str, Any] = {"error": error[:500]}
    coded = {
        key: str(summary[key])[:500] for key in ("reason_code", "message", "permission_request_id", "slot")
        if isinstance(summary.get(key), str) and summary.get(key)
    }
    public.update(coded)
    if refusal_stage:
        public["refusal"] = {
            "stage": refusal_stage,
            "reason": error[:500],
            **coded,
            "retryable_with_smaller_action": bool(summary.get("retryable_with_smaller_action")),
            "shortages": {
                str(key): int(value) for key, value in dict(summary.get("shortages") or {}).items()
                if isinstance(value, int) and not isinstance(value, bool)
            },
            "remaining": {
                str(key): int(value) for key, value in dict(summary.get("remaining") or {}).items()
                if isinstance(value, int) and not isinstance(value, bool)
            },
        }
    return public


def public_hunt_action(row: Any) -> dict[str, Any]:
    """Return a content-safe projection of one canonical capability action."""

    item = _row_dict(row)
    input_summary = _decode_json(item.get("input_summary"), {})
    result_summary = _decode_json(item.get("result_summary"), {})
    experiment_key = input_summary.get("experiment_key")
    if not isinstance(experiment_key, str) or not re.fullmatch(r"[0-9a-f]{32}", experiment_key):
        experiment_key = None
    def numeric_budget(value: Any) -> dict[str, int | float]:
        if not isinstance(value, Mapping):
            return {}
        return {
            str(key): amount
            for key, amount in value.items()
            if isinstance(amount, (int, float)) and not isinstance(amount, bool)
        }

    budget_consumed = numeric_budget(result_summary.get("budget_consumed"))
    raw_accounting = result_summary.get("budget_accounting")
    has_accounting = isinstance(raw_accounting, Mapping)
    accounting = dict(raw_accounting) if has_accounting else {}
    reservation_id = str(accounting.get("reservation_id") or "") or None
    settlement_status = str(accounting.get("settlement_status") or "legacy")
    # Older worker records stored a committed reservation alongside the accounting
    # object. Recover its exact settlement only when the action has a receipt and
    # the worker's terminal reservation state agrees with the completed action.
    if (
        has_accounting
        and not reservation_id
        and settlement_status == "legacy"
        and item.get("status") == "completed"
        and item.get("receipt_id")
        and result_summary.get("budget_reservation_state") == "committed"
        and str(result_summary.get("receipt_id") or "") == str(item["receipt_id"])
        and isinstance(accounting.get("actual"), Mapping)
    ):
        reservation_id = str(result_summary.get("budget_reservation_id") or "") or None
        if reservation_id:
            settlement_status = "succeeded"
    has_measured_actual = isinstance(accounting.get("actual"), Mapping)
    has_exact_accounting = bool(
        reservation_id and settlement_status == "succeeded" and has_measured_actual
    )
    budget_actual = numeric_budget(accounting.get("actual"))
    conservative = str(accounting.get("charge_basis") or "").startswith("conservative")
    # A verifier that refused before any request reached the target settled with nothing charged.
    refused_before_execution = (
        has_exact_accounting
        and item.get("status") == "blocked"
        and str(accounting.get("charge_basis") or "") == "not_charged"
    )
    # A budget shortage refuses the action at admission: it never dispatched, holds no receipt
    # and was charged nothing. Report that, with the reason, rather than a reason-less legacy row.
    refused_at_admission = (
        item.get("status") == "failed"
        and not item.get("receipt_id")
        and not has_accounting
        and str(result_summary.get("error") or "").startswith(BUDGET_REFUSAL_PREFIXES)
    ) or (
        # A coded admission refusal: recorded blocked, or parked awaiting a permission.
        item.get("status") in {"blocked", "awaiting_permission"}
        and not item.get("receipt_id")
        and result_summary.get("refusal_stage") == "admission"
    )
    if refused_at_admission:
        reservation_id = str(result_summary.get("budget_reservation_id") or "") or None
        settlement_status = str(result_summary.get("budget_reservation_state") or "not_reserved")
    accounting_basis = (
        "refused_at_admission" if refused_at_admission
        else "refused_before_execution" if refused_before_execution
        else "conservative_settlement" if has_exact_accounting and conservative
        else "exact_settlement" if has_exact_accounting
        else "settlement_failed" if settlement_status == "failed"
        else "no_reservation" if has_accounting and not reservation_id
        else "legacy_reported_charge"
    )
    observations = result_summary.get("observations")
    if isinstance(observations, list):
        observation_count = len(observations)
    else:
        # Worker-owned network/scanner actions intentionally persist only a
        # content-safe count, not their complete observation bodies. Older
        # rows used ``record_count`` while current rows use the canonical
        # ``observation_count`` name. Preserve both so the UI does not turn a
        # successful probe or crawl into a misleading "0 observations" card.
        raw_observation_count = result_summary.get(
            "observation_count", result_summary.get("record_count", 0)
        )
        observation_count = (
            int(raw_observation_count)
            if isinstance(raw_observation_count, int)
            and not isinstance(raw_observation_count, bool)
            and raw_observation_count >= 0
            else 0
        )
    return {
        "action_id": str(item.get("id")) if item.get("id") else None,
        "capability_name": item.get("capability_name"),
        "status": item.get("status"),
        "input_digest": (
            None
            if item.get("capability_name") == "http.request"
            and str((input_summary.get("input") or {}).get("method") or "").upper()
                in {"POST", "PUT", "PATCH", "DELETE"}
            else input_summary.get("input_digest")
        ),
        "idempotency_key_sha256": input_summary.get("idempotency_key_sha256"),
        "experiment_key": experiment_key,
        "receipt_id": str(item.get("receipt_id")) if item.get("receipt_id") else None,
        "started_at": item.get("started_at"),
        "completed_at": item.get("completed_at"),
        "result": {
            # Missing is unknown, not failure. Several worker adapters historically stored an
            # execution status but no semantic `ok` field; coercing that absence to False made
            # the public record contradict its own completed status.
            "ok": (
                result_summary.get("ok")
                if isinstance(result_summary.get("ok"), bool)
                else False if refused_at_admission
                else result_summary.get("status") == "success"
                if has_exact_accounting and item.get("status") == "completed"
                else None
            ),
            "partial": result_summary.get("partial") is True,
            "timed_out": result_summary.get("timed_out") is True,
            # False only when the action provably never ran (refused at admission); None when
            # the record does not say.
            "execution_started": (
                False if refused_at_admission or refused_before_execution
                else result_summary.get("execution_started")
                if isinstance(result_summary.get("execution_started"), bool)
                else None
            ),
            "observation_count": observation_count,
            # Compatibility field. New clients should use budget_accounting so a
            # reservation ceiling can never be presented as measured consumption.
            "budget_consumed": budget_actual if has_exact_accounting else budget_consumed,
            "budget_accounting": {
                "schema_version": "hunt-budget-settlement/v1",
                "basis": accounting_basis,
                "settlement_status": settlement_status,
                "reservation_id": reservation_id,
                "charge_basis": (
                    str(accounting.get("charge_basis") or "capability_reported_settlement")
                    if has_exact_accounting
                    else "not_charged" if refused_at_admission
                    else "legacy_unknown"
                ),
                "reserved": numeric_budget(accounting.get("reserved")),
                "actual": budget_actual,
                "released": numeric_budget(accounting.get("released")),
                "overspent": numeric_budget(accounting.get("overspent")),
                "used_after_reconciliation": numeric_budget(
                    accounting.get("used_after_reconciliation")
                ),
            },
            "reference_ids": _action_reference_ids(result_summary),
            **_public_action_error(
                result_summary,
                "admission" if refused_at_admission
                else "verification" if refused_before_execution
                else None,
            ),
            "captures": public_capture_references(result_summary.get("captures"), source_action_id=item.get("id"))
                if item.get("status") == "completed" and item.get("capability_name") == "http.request" else [],
        },
    }


def hunt_action_outcome_summary(actions: list[dict[str, Any]]) -> dict[str, Any]:
    """Derive a factual Hunt outcome from the immutable action ledger."""
    statuses: dict[str, int] = {}
    references = {
        "finding_ids": set(), "candidate_ids": set(), "evidence_ids": set(),
    }
    observations = 0
    successful_calls = 0
    executed_calls = 0
    rejected_calls = 0
    unsuccessful_calls = 0
    indeterminate_calls = 0
    partial_calls = 0
    for action in actions:
        status = str(action.get("status") or "unknown")
        statuses[status] = statuses.get(status, 0) + 1
        result = action.get("result") if isinstance(action.get("result"), Mapping) else {}
        if status in {"failed", "blocked"} and result.get("execution_started") is False:
            # Refused before it ran (for example at budget admission): attempted, not executed.
            rejected_calls += 1
            continue
        if status not in {"completed", "failed", "partial"}:
            continue
        executed_calls += 1
        semantic_ok = result.get("ok") if isinstance(result.get("ok"), bool) else None
        if status == "partial":
            partial_calls += 1
        elif status == "failed" or semantic_ok is False:
            unsuccessful_calls += 1
        elif status == "completed" and semantic_ok is True:
            successful_calls += 1
        else:
            indeterminate_calls += 1
        observations += max(0, int(result.get("observation_count") or 0))
        typed = result.get("reference_ids") if isinstance(result.get("reference_ids"), Mapping) else {}
        for key in references:
            for reference in typed.get(key) or []:
                if _uuid_reference(reference):
                    references[key].add(str(reference))
    return {
        "schema_version": "hunt-outcome-summary/v3",
        # Compatibility field retained for existing clients. Unlike v2 it now means what its
        # UI label always claimed: semantically successful calls, not merely completed dispatch.
        "capability_calls": successful_calls,
        "total_capability_calls": len(actions),
        "attempted_calls": len(actions),
        # attempted = executed + rejected + other (running, reserved, cancelled, or a blocked
        # action whose record does not say whether it ran).
        "executed_calls": executed_calls,
        "rejected_calls": rejected_calls,
        "other_calls": len(actions) - executed_calls - rejected_calls,
        "successful_calls": successful_calls,
        "unsuccessful_calls": unsuccessful_calls,
        "indeterminate_calls": indeterminate_calls,
        "partial_calls": partial_calls,
        "action_statuses": statuses,
        "observation_count": observations,
        "finding_ids": sorted(references["finding_ids"]),
        "candidate_ids": sorted(references["candidate_ids"]),
        "evidence_ids": sorted(references["evidence_ids"]),
    }


def public_hunt_action_trace(row: Any) -> dict[str, Any]:
    """One redacted action, its persisted outcome and its own proof records.

    This is deliberately not hidden model chain-of-thought. It contains the operator-visible
    capability choice, planner-supplied input, durable receipt references and outcome that
    ShakerScan actually used to authorize and settle the action.
    """
    item = _row_dict(row)
    input_summary = _decode_json(item.get("input_summary"), {})
    result_summary = _decode_json(item.get("result_summary"), {})
    decision_input = input_summary.get("input")
    if not isinstance(decision_input, Mapping):
        decision_input = {}
    public = public_hunt_action(row)
    # A reference in a result can be an existing finding. Only the verification
    # ledger tells us which findings this particular action actually verified.
    engine = input_summary.get("engine_work")
    return {
        **public,
        "verified_finding_ids": [str(value) for value in item.get("verified_finding_ids") or ()],
        "decision": {
            "kind": "explicit_capability_selection",
            "origin": "engine" if engine is True else "external" if engine is False else "unknown",
            "input": redact_sensitive(
                dict(decision_input), redact_strings=True, scrub_text=True,
            ),
            "input_digest": public["input_digest"],
            "idempotency_key_sha256": input_summary.get("idempotency_key_sha256"),
        },
        "outcome": redact_sensitive(
            result_summary, redact_strings=True, scrub_text=True,
        ),
    }


# What an agent does first on a web Hunt (2026-11: agents read only the start answer, and a bare
# "POST /hunts/{id}/query" left them testing single requests before anything was mapped). The calls
# are ready to send with shakerscan_hunt_capability (or POST /hunts/{id}/capabilities/{name});
# only the capabilities this Hunt's policy allows are listed.
FIRST_WEB_ACTION = (
    "Map first, then verify: send next_calls in order, then request the pages and API routes they "
    "find (signed in as each principal where a sign-in exists); record a candidate for each "
    "evidence-backed signal and prove it with the server's deterministic verifiers (request.verify "
    "with its 22 checks, candidate.verify, sqli.verify or xss.verify for injection, authz.verify "
    "across principals)."
)
# A Hunt the engine maps and tests itself (``auto_discovery.testing_authority``): the planner's
# first minutes go to what no deterministic check does, and its requests feed the engine's sweep.
ENGINE_WEB_ACTION = (
    "The engine maps this target and runs its own checks (crawl, content discovery, every mapped "
    "route and input, default credentials, known products), and it tests every route and input your "
    "own requests reach. Do what it cannot: use the application as its users do. Create an account "
    "and sign in where it lets you, walk each feature through its pages and API with real values "
    "(each request maps a route and its inputs for the engine), compare what two accounts can read "
    "and change, and try multi-step and business-logic paths. With no attached principals, make two "
    "accounts yourself: capture each sign-in's session (http.request capture of the Set-Cookie or the "
    "token) and send signed-in requests with request_bindings; authz.verify takes the two as "
    "primary_bindings and secondary_bindings, and request.verify checks jwt, sql_injection, ssrf, "
    "path_traversal, command_injection, template_injection, xxe, nosql_injection, ldap_injection, "
    "crlf_injection, graphql, mass_assignment, file_upload, unauthenticated_api, exposure and more "
    "(use xss.verify for XSS). Query coverage (shakerscan_hunt_query kind=coverage or GET /hunts/{id}/coverage) "
    "for what is mapped and untested; record a candidate for each evidence-backed signal and prove "
    "it (candidate.verify / request.verify)."
)
FIRST_NETWORK_ACTION = (
    "Discover exposed ports and services first (send next_calls), then probe discovered HTTP/TLS "
    "and native services (service.nse_check, http.request, ssh.exec when granted), record "
    "evidence-backed candidates, and prove them with the server's verifiers."
)
FIRST_DEVICE_ACTION = (
    "Enumerate this device's exposed ports, services and protocols first (send next_calls), inspect "
    "service banners and management interfaces (service.nse_check, http.request, ssh.exec when "
    "granted), record evidence-backed candidates, and prove them."
)
_FIRST_WEB_CALLS: tuple[tuple[str, dict[str, Any], str], ...] = (
    ("http.request", {"method": "GET", "path": "/", "follow_redirects": True},
     "the landing page: its links, forms and sign-in"),
    ("web.crawl", {}, "same-host pages and the JavaScript's endpoints"),
    ("web.content_discover", {"wordlist": "common"}, "unlinked paths"),
    ("web.content_discover", {"wordlist": "api"}, "unlinked API routes"),
)
_FIRST_NETWORK_CALLS: tuple[tuple[str, dict[str, Any], str], ...] = (
    ("ports.discover", {}, "open TCP ports and listening services on this host (then pass discovered ports to service.nse_check)"),
)
_FIRST_DEVICE_CALLS: tuple[tuple[str, dict[str, Any], str], ...] = (
    ("device.scan", {"coverage_profile": "inventory", "reason": "Initial service and exposure discovery"},
     "discover services and exposure on the connected device"),
    ("ports.discover", {}, "open ports and listening services on this device"),
)


def first_calls_for(target_kind: Any, policy: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The ready-to-send first capability calls of a Hunt for its target kind."""
    kind = str(target_kind or "")
    allowed = {str(name) for name in policy.get("allowed_capabilities") or ()}
    if kind in COVERAGE_TARGET_KINDS:
        if not policy.get("active_testing"):
            # A passive objective can name just one page. The manifest cannot tell
            # us that the operator also wants the root or a crawl.
            return []
        # The engine runs the crawl and content discovery itself: the planner starts on the landing page.
        calls = _FIRST_WEB_CALLS[:1] if engine_maps(kind, policy) else _FIRST_WEB_CALLS
    elif kind == "network":
        calls = _FIRST_NETWORK_CALLS
    elif kind == "device":
        calls = _FIRST_DEVICE_CALLS
    else:
        return []
    return [{"capability": name, "input": dict(value), "why": why}
            for name, value, why in calls if name in allowed]


def engine_maps(target_kind: Any, policy: Mapping[str, Any]) -> bool:
    """Whether the engine's own discovery and sweep run for this Hunt (a web/API Hunt with active
    testing and an approval, discovery not switched off)."""
    from .auto_discovery import enabled
    return str(target_kind or "") in COVERAGE_TARGET_KINDS and enabled() and testing_authority({"policy": dict(policy)})


def _next_action_for(target_kind: Any, hunt_id: Any, policy: Mapping[str, Any]) -> str:
    kind = str(target_kind or "")
    if kind in COVERAGE_TARGET_KINDS and not policy.get("active_testing"):
        return "Use the operator's objective to select permitted passive reads. Open checks are advisory."
    if kind in COVERAGE_TARGET_KINDS and first_calls_for(kind, policy):
        return (ENGINE_WEB_ACTION.replace("{id}", str(hunt_id))
                if engine_maps(kind, policy) else FIRST_WEB_ACTION)
    if kind == "network" and first_calls_for(kind, policy):
        return FIRST_NETWORK_ACTION
    if kind == "device" and first_calls_for(kind, policy):
        return FIRST_DEVICE_ACTION
    return f"POST /hunts/{hunt_id}/query"


def public_hunt_run(
    row: Any,
    *,
    include_context: bool = True,
    include_capabilities: bool = True,
) -> dict[str, Any]:
    """Return the content-safe Hunt projection shared by every client."""

    item = _row_dict(row)
    policy = _decode_json(item.get("policy_json"), {})
    allowed = policy.get("allowed_capabilities")
    capabilities: list[dict[str, Any]] = []
    if isinstance(allowed, list):
        for raw_name in allowed:
            try:
                capabilities.append(
                    agent_tools.CAPABILITY_REGISTRY.require(
                        str(raw_name)
                    ).planner_contract()
                )
            except KeyError:
                continue
    result = {
        "hunt_id": str(item.get("id")) if item.get("id") else None,
        "target_kind": item.get("target_kind"),
        "target_id": str(
            item.get("target_id") or item.get("device_target_id") or ""
        ) or None,
        "candidate_review": {
            "findings_url": f"/findings?hunt_id={item.get('id')}&include_candidates=true",
            "investigation_candidates_url": (
                f"/investigation/candidates?device_target_id={item.get('device_target_id')}"
                if item.get("device_target_id") else
                f"/investigation/candidates?target_id={item.get('target_id')}"
            ),
            "investigation_scope": "target; consult the Hunt record for action ownership",
        },
        "objective": item.get("objective"),
        "status": item.get("status"),
        "budget_profile": item.get("budget_profile"),
        "policy": policy,
        "budget": _decode_json(item.get("budget_json"), {}),
        "budget_revision": int(item.get("budget_revision") or 0),
        "budget_amendable_dimensions": amendable_dimensions({**item, "policy_json": policy}),
        "budget_amendments_url": f"/hunts/{item.get('id')}/budget-amendments",
        "budget_used": _decode_json(item.get("budget_used_json"), {}),
        "final_debrief": _decode_json(item.get("final_debrief"), {}),
        "created_at": item.get("created_at"),
        "updated_at": item.get("updated_at"),
        # Present in the table but never projected, so a client could not show how long a
        # hunt took or sort by when it finished.
        "completed_at": item.get("completed_at"),
        "stop_reason": item.get("stop_reason"),
        # Resolved by the list query's join. Absent on a single-run read, where the caller
        # already knows the target it asked about.
        "target_url": item.get("target_url"),
        "target_name": item.get("target_name"),
        "root_domain": item.get("root_domain"),
        "next_action": (
            _next_action_for(item.get("target_kind"), item.get("id"), policy)
            if item.get("status") in {"active", "awaiting_planner"}
            else None
        ),
    }
    if item.get("status") in {"active", "awaiting_planner"} and (calls := first_calls_for(item.get("target_kind"), policy)):
        result["next_calls"] = calls
    if include_capabilities:
        for capability in capabilities:
            capability["call"]["url"] = (
                f"/hunts/{item.get('id')}/capabilities/{capability['name']}"
            )
        result["capabilities"] = capabilities
    context = dict(_resolve_skill_url_templates(
        _decode_json(item.get("context_pack"), {}), str(item.get("id") or ""),
    ))
    # Retained memory text requires a live retraction check before being returned.
    context.pop("continuation", None)
    if include_context and isinstance(context.get("target_skill"), Mapping):
        context["target_skill"] = {**context["target_skill"], "advisory": None}
    # Surfaced beside capabilities rather than only inside the pack: a client listing runs
    # needs to see which methodology a hunt was run under without parsing the whole pack.
    bound_skills = (context.get("skills") or {}).get("bound")
    result["skills"] = list(bound_skills) if isinstance(bound_skills, list) else []
    if include_context and context.get("start_manifest"):
        initial = context["start_manifest"].get("catalog_revision")
        current = skill_library().revision
        result["methodology_status"] = {
            "bound_count": len(result["skills"]),
            "catalog_changed_since_start": (initial != current if initial and current else None),
            "binding_proves_usage": False,
        }
    if isinstance(context.get("target_skill"), Mapping):
        # Hunts started before the current trust rule are read under it: agent-written text that no
        # operator confirmed is never returned in the operator-instruction slot.
        context = {**context, "target_skill": reproject_snapshot(context["target_skill"])}
    if isinstance(context.get("target_actions"), Mapping) and isinstance(context["target_actions"].get("actions"), list):
        # Saved actions snapshotted before trust labels existed are labelled under the same rule.
        context = {**context, "target_actions": {**context["target_actions"], "actions": [
            {**entry, "trust": action_trust(entry)} if isinstance(entry, Mapping) and "trust" not in entry else entry
            for entry in context["target_actions"]["actions"]]}}
    result["target_skill"] = context.get("target_skill")
    if not include_context and result["target_skill"] and result["target_skill"].get("skill"):
        result["target_skill"] = {**result["target_skill"], "skill": {
            key: value for key, value in result["target_skill"]["skill"].items() if key != "methodology"
        }}
    if not include_context and result["target_skill"] and result["target_skill"].get("unconfirmed"):
        result["target_skill"] = {**result["target_skill"], "unconfirmed": {
            key: value for key, value in result["target_skill"]["unconfirmed"].items()
            if key not in {"methodology", "title"}
        }}
    if not include_context and result["target_skill"] and result["target_skill"].get("advisory"):
        result["target_skill"] = {**result["target_skill"], "advisory": {
            key: value for key, value in result["target_skill"]["advisory"].items()
            if key not in {"methodology", "title"}
        }}
    # Surface actual normalization beside the effective policy, even without the context pack.
    # Unauthorized privileged work never reaches persistence as a downgraded success.
    started = context.get("hunt_start_contract")
    adjustments = (started or {}).get("policy_adjustments") if isinstance(started, Mapping) else None
    result["policy_adjustments"] = (
        [str(item) for item in adjustments] if isinstance(adjustments, list) else []
    )
    if include_context:
        # Small by construction and never dropped by compact clients, unlike the context pack.
        result["briefing"] = static_briefing(item, policy, context)
        result["context_pack"] = context
    return result


async def hunt_run_or_404(
    connection: Any,
    hunt_id: str,
    *,
    for_update: bool = False,
    include_target: bool = False,
) -> Any:
    query = "SELECT * FROM hunt_runs WHERE id=$1"
    if include_target:
        query = """SELECT h.*, COALESCE(t.url, d.primary_locator) AS target_url,
                          COALESCE(t.name, d.name) AS target_name, t.root_domain
                   FROM hunt_runs h LEFT JOIN targets t ON t.id=h.target_id
                   LEFT JOIN device_targets d ON d.id=h.device_target_id WHERE h.id=$1"""
    if for_update:
        query += " FOR UPDATE"
    row = await connection.fetchrow(query, _uuid_or_400(hunt_id, "hunt id"))
    if not row:
        raise HTTPException(status_code=404, detail="Hunt not found")
    return row


HUNT_CANDIDATES_QUERY = """SELECT c.id, COUNT(*) OVER() AS total_count
   FROM investigation_candidates c
   WHERE c.status <> 'expired'
     AND EXISTS (SELECT 1 FROM investigation_candidate_observations o
                 WHERE o.candidate_id=c.id AND o.hunt_run_id=$1)
   ORDER BY c.id LIMIT 500"""

# ``GET /hunts/{id}`` without its action history (``include_actions=false``), or one page of it.
# The rows sent are bounded; the outcome summary still covers every action, read from only the
# columns it needs (never ``input_summary``).
HUNT_ACTION_COLUMNS = """id, capability_name, status, input_summary,
                          result_summary, receipt_id, started_at, completed_at"""
HUNT_ACTION_SUMMARY_QUERY = "SELECT status, receipt_id, result_summary FROM hunt_actions WHERE hunt_run_id=$1"
# Timeline pages are ordered by ``COALESCE(timeline_at, started_at)``, set when the row is inserted
# (``clock_timestamp()``), not when it commits: with parallel lanes an action stamped earlier can
# commit after a later one was already served. Each paged read therefore first takes a settled
# horizon: the start of the oldest other transaction in this database that holds a transaction
# id (any uncommitted insert is stamped at or after its transaction's start; a transaction that
# has not written yet stamps after this moment), or now when there is none. A row stamped before
# the horizon that this read does not see can never appear later, so ``actions_next_after`` is the
# last such row in the page: resuming from it never skips a late commit, at the cost of re-reading
# the newer, still-unsettled rows. The connection is in autocommit, so the horizon statement runs
# before the page's own snapshot is taken; this backend's own transaction is excluded.
# Trade-off: any long transaction holding an id (an idle-in-transaction session, a long migration,
# a dump) would pin the horizon and stop the resume point for its whole duration, so the horizon
# is never older than five minutes. Action inserts commit in short transactions, so only an
# action whose insert stays uncommitted longer than that could still be passed over.
# ``xact_start`` of another role's session is only visible with pg_read_all_stats; the engine
# connects every process as one database role, so all of its sessions are visible here.
HUNT_ACTION_SETTLED_HORIZON_QUERY = """SELECT GREATEST(clock_timestamp() - interval '5 minutes', COALESCE((
       SELECT min(xact_start) FROM pg_stat_activity
        WHERE datname = current_database() AND backend_xid IS NOT NULL
          AND pid <> pg_backend_pid()), clock_timestamp()))"""
HUNT_ACTION_PAGE_QUERY = f"""SELECT {HUNT_ACTION_COLUMNS},
          COALESCE(timeline_at, started_at) < $4::timestamptz AS timeline_settled
     FROM hunt_actions WHERE hunt_run_id=$1
   ORDER BY COALESCE(timeline_at, started_at) ASC, id ASC LIMIT $2 OFFSET $3"""
HUNT_ACTION_AFTER_QUERY = f"""SELECT {HUNT_ACTION_COLUMNS},
          COALESCE(timeline_at, started_at) < $5::timestamptz AS timeline_settled
     FROM hunt_actions WHERE hunt_run_id=$1
   AND (COALESCE(timeline_at, started_at), id) > ($3::timestamptz, $4::uuid)
   ORDER BY COALESCE(timeline_at, started_at) ASC, id ASC LIMIT $2"""
HUNT_ACTION_LATEST_QUERY = f"""SELECT {HUNT_ACTION_COLUMNS} FROM hunt_actions WHERE hunt_run_id=$1
   ORDER BY started_at DESC, id DESC LIMIT $2"""
# In flight means what ``finish`` waits for and the activity query counts (IN_FLIGHT_STATES).
HUNT_ACTION_IN_FLIGHT_QUERY = f"""SELECT {HUNT_ACTION_COLUMNS} FROM hunt_actions
   WHERE hunt_run_id=$1 AND status = ANY($2::text[])
   ORDER BY started_at DESC, id DESC LIMIT $3"""
HUNT_SLIM_RECENT_ACTIONS = 5
HUNT_SLIM_IN_FLIGHT_ACTIONS = 20
# Credential and discovered-secret uses listed in the record; the *_truncated flags say when more exist.
HUNT_SLIM_USE_LIMIT = 50
HUNT_FULL_USE_LIMIT = 2000


# ---------------------------------------------------------------------------------------------
# Cancellation, shared by ``HuntRunService.cancel`` and the startup authority repair, which ends a
# Hunt it cannot rebuild exactly as a cancellation does (``hunt.grant_repair``).

async def cancel_hunt_rows(
    connection: Any, run_uuid: uuid.UUID, *, stop_reason: str = "cancelled", source: str = "hunt_cancelled",
) -> Any:
    """Mark the Hunt cancelled, drop its withheld private HTTP results and settle its permission
    requests, in the caller's transaction. Returns the updated row, or None if it was not live."""
    row = await connection.fetchrow(
        """UPDATE hunt_runs SET status='cancelled', stop_reason=$2,
                  completed_at=NOW(), updated_at=NOW()
           WHERE id=$1 AND status IN ('created','active','awaiting_planner','budget_exhausted')
             AND completed_at IS NULL
           RETURNING *""",
        run_uuid, stop_reason,
    )
    if row:
        await connection.execute("UPDATE hunt_actions SET private_http_result=NULL WHERE hunt_run_id=$1", run_uuid)
        # Pending permission requests are withdrawn with the cancellation.
        await settle_for_ended_hunt(connection, run_uuid, actor="hunt", source=source)
        # Leads it still holds go back on the board for the next Hunt.
        await release_hunt_claims(connection, run_uuid, reason=stop_reason)
    return row


async def cancel_hunt_scans(connection: Any, run_uuid: uuid.UUID) -> list[str]:
    """Cancel the scans this Hunt queued (device traffic goes to ``cancelling``)."""
    cancelled = await connection.fetch(
        """UPDATE scans
       SET status = CASE
               WHEN run_kind IN ('device_posture','device_probe') AND status='running'
               THEN 'cancelling' ELSE 'cancelled' END,
           error_message = 'Cancelled by owning Hunt',
           completed_at = CASE
               WHEN run_kind IN ('device_posture','device_probe') AND status='running'
               THEN NULL ELSE NOW() END,
           progress = CASE
               WHEN run_kind IN ('device_posture','device_probe') AND status='running'
               THEN progress ELSE 100 END,
           current_phase = CASE
               WHEN run_kind IN ('device_posture','device_probe') AND status='running'
               THEN 'cancelling' ELSE 'cancelled' END
       WHERE options->'hunt_dispatch'->>'hunt_id' = $1::text
         AND status IN ('pending','queued','running')
       RETURNING id""",
        str(run_uuid),
    )
    cancelled_ids = [str(item["id"]) for item in cancelled]
    if cancelled_ids:
        # Shards of a cancelled parent must not be left to finish on their own.
        await connection.execute(
            """UPDATE scans
           SET status='cancelled', error_message='Cancelled by parent scan',
               completed_at=NOW(), progress=100, current_phase='cancelled'
           WHERE parent_scan_id = ANY($1::uuid[])
             AND status IN ('pending','queued','running')""",
            [uuid.UUID(item) for item in cancelled_ids],
        )
    return cancelled_ids


async def request_hunt_job_cancellation(connection: Any, run_uuid: uuid.UUID) -> list[str]:
    """Record a durable cancel request on every worker-placed job of this Hunt."""
    durable_jobs = await connection.fetch(
        """UPDATE hunt_cancellable_jobs
           SET cancel_requested_at=COALESCE(cancel_requested_at, NOW()),
               updated_at=NOW()
           WHERE hunt_id=$1 AND signal_state != 'terminal'
           RETURNING job_id""",
        run_uuid,
    )
    return sorted(str(item["job_id"]) for item in durable_jobs)


async def signal_hunt_jobs(
    pool_provider: Any, redis_provider: Any, run_uuid: uuid.UUID, durable_job_ids: list[str],
) -> list[str]:
    """Set the cancel flag of every job this Hunt queued; record which durable ones were signalled.

    A worker-placed capability polls `agent_tool_cancel:{job_id}` for a job id minted at queue
    time, so cancelling the Hunt and its scans still left that traffic running. Idempotent: an
    already-set flag is harmless and a finished job never reads it.
    """
    signalled: list[str] = []
    if redis_provider is not None:
        try:
            signalled = signal_cancelled_jobs(redis_provider(), run_uuid, job_ids=durable_job_ids)
        except (AttributeError, NameError, TypeError):
            # A programming error must never look like an unreachable Redis. The
            # blanket handler that used to sit here swallowed a missing import, so
            # this call raised NameError on every cancellation, wrote no cancel keys,
            # and still returned an empty list as though there had been nothing to
            # signal.
            raise
        except Exception:  # noqa: BLE001 - Redis is unreachable; the Hunt is cancelled either way
            signalled = []
    durable_signalled = sorted(set(signalled).intersection(durable_job_ids))
    if durable_signalled:
        async with pool_provider().acquire() as connection:
            await connection.execute(
                """UPDATE hunt_cancellable_jobs
                   SET signal_state='signalled', signalled_at=NOW(), updated_at=NOW()
                   WHERE hunt_id=$1 AND job_id = ANY($2::uuid[])""",
                run_uuid,
                [uuid.UUID(item) for item in durable_signalled],
            )
    return signalled


class HuntRunService:
    """Own read/list/finish/cancel/resume persistence for canonical Hunts."""

    def __init__(self, pool_provider, redis_provider=None, *, finish_retainer=None, coverage_reader=None):
        self._pool_provider = pool_provider
        # Optional so existing construction and tests are unchanged; without it a cancellation
        # still stops the Hunt and its scans, it simply cannot reach worker-placed capability jobs.
        self._redis_provider = redis_provider
        # The API composition supplies target persistence; the run service must not import
        # target routers back through their asset/migration dependency on this service.
        self._finish_retainer = finish_retainer
        # Reads a web Hunt's open coverage (``coverage_map.load_coverage``); injectable for tests.
        self._coverage_reader = coverage_reader or load_coverage
        # Recoveries of a recorded finish started by a read (``_recover_deferred_in_background``).
        self._recovering: dict[str, asyncio.Task] = {}

    async def _finish_coverage(self, connection: Any, row: Mapping[str, Any]) -> dict[str, Any] | None:
        """The coverage map at finish; a read that fails never holds the finish (it is logged)."""
        if str(row.get("target_kind") or "") not in COVERAGE_TARGET_KINDS:
            return None
        try:
            # In a savepoint: a failed read must not abort the finish's own transaction.
            async with connection.transaction():
                return await self._coverage_reader(connection, row)
        except Exception as exc:  # noqa: BLE001 - coverage is guidance; a finish is never stuck on it
            logger.warning("hunt finish: coverage unavailable: %s", type(exc).__name__)
            return None

    async def _can_test(self, connection: Any, row: Mapping[str, Any]) -> bool:
        """Whether the Hunt can still run checks: active testing with an approval that is neither
        revoked nor expired. A failed read keeps the policy's answer (it is logged)."""
        if not testing_authority(row):
            return False
        policy = _decode_json(row.get("policy_json"), {})
        try:
            async with connection.transaction():  # a savepoint: a failed read is contained
                approval = await connection.fetchrow(
                    "SELECT status, revoked_at, expires_at FROM approval_receipts WHERE id=$1::uuid",
                    str(policy.get("approval_receipt_id")),
                )
        except Exception as exc:  # noqa: BLE001 - guidance only; the dispatch checks authority itself
            logger.warning("hunt finish: approval unreadable: %s", type(exc).__name__)
            return True
        if approval is None or approval["status"] != "active" or approval["revoked_at"] is not None:
            return False
        expires = approval["expires_at"]
        return expires is None or expires > datetime.now(timezone.utc)

    async def _check_forced_finish(self, run_uuid: Any, hunt_id: str, force_reason: str | None) -> None:
        """Refuse a forced finish its guard refuses (no reason, too early), before the engine's
        sweep is stopped for it: a refused forced finish must not leave the Hunt with no sweep."""
        if len(str(force_reason or "").strip()) < MIN_FORCE_REASON_CHARS:
            raise HTTPException(status_code=409, detail=(
                "force=true needs force_reason: say in a sentence why the open coverage is left "
                "untested; it is recorded in the debrief"))
        async with self._pool().acquire() as connection:
            row = await hunt_run_or_404(connection, hunt_id)
            if str(row.get("target_kind") or "") not in COVERAGE_TARGET_KINDS \
                    or not await self._can_test(connection, dict(row)):
                return
            refusal = finish_guard(dict(row), await self._finish_coverage(connection, dict(row)),
                                   force=True, force_reason=force_reason, can_test=True)
        if refusal:
            raise HTTPException(status_code=409, detail=refusal)

    async def _stop_engine_work(self, run_uuid: Any, *, forced: bool = False) -> None:
        """Before a finish of a Hunt that can no longer test, or a finish the planner forced
        (``forced``, its guard already passed): stop the engine's own discovery and sweep and give
        their cancelled calls a bounded moment to settle, so the finish is not held by them and no
        engine traffic follows it. What is still settling after it is named by the finish's
        in-flight refusal."""
        hunt_id = str(run_uuid)
        if not sweep_running(hunt_id):
            return
        async with self._pool().acquire() as connection:
            row = await hunt_run_or_404(connection, hunt_id)
            if str(row.get("target_kind") or "") not in COVERAGE_TARGET_KINDS:
                return
            if not forced and await self._can_test(connection, dict(row)):
                return  # the engine keeps testing; the finish is deferred to it
        if not stop_engine_work(hunt_id, forced=forced):
            return
        deadline = asyncio.get_running_loop().time() + ENGINE_STOP_SETTLE_SECONDS
        await wait_stopped(hunt_id, timeout=ENGINE_STOP_SETTLE_SECONDS)
        while asyncio.get_running_loop().time() < deadline:
            async with self._pool().acquire() as connection:
                busy = await connection.fetchval(
                    """SELECT EXISTS(SELECT 1 FROM hunt_actions WHERE hunt_run_id=$1
                                         AND status IN ('reserved','running'))
                           OR EXISTS(SELECT 1 FROM budget_reservations
                                     WHERE owner_kind='hunt' AND owner_id=$1::text
                                       AND status IN ('reserved','running'))""",
                    run_uuid,
                )
            if not busy:
                return
            await asyncio.sleep(0.5)

    async def coverage(self, hunt_id: str, *, limit: int = 50, offset: int = 0,
                       class_filter: str | None = None) -> dict[str, Any]:
        """The open coverage of one web Hunt: discovery, endpoints and untested test classes."""
        async with self._pool().acquire() as connection:
            row = await hunt_run_or_404(connection, hunt_id)
            report = await self._coverage_reader(connection, dict(row))
        if report is None:
            raise HTTPException(status_code=409, detail="coverage is reported for web and API Hunts")
        return {"hunt_id": str(row["id"]), "hunt_status": row["status"],
                **coverage_page(report, limit=limit, offset=offset, class_filter=class_filter)}

    def _pool(self):
        pool = self._pool_provider()
        if pool is None:
            raise HTTPException(status_code=503, detail="Database is not ready")
        return pool

    async def get(
        self,
        hunt_id: str,
        *,
        include_actions: bool = True,
        actions_limit: int | None = None,
        actions_offset: int = 0,
        actions_after: uuid.UUID | None = None,
    ) -> dict[str, Any]:
        """The Hunt record. By default with every action; ``include_actions=False`` answers the
        state without the action history (its count, the latest actions and those in flight),
        and ``actions_limit``/``actions_offset`` answer one page of the history. Either way the
        outcome summary covers every action, and bounded reads (omitted or paged actions) also
        bound ``credential_uses`` and ``discovered_secret_uses`` to keep each response small."""
        hunt_uuid = _uuid_or_400(hunt_id, "hunt id")
        paged = actions_limit is not None
        if actions_after is not None and (not actions_limit or actions_offset):
            raise HTTPException(status_code=422, detail="actions_after requires a positive limit without an offset")
        slim = (not include_actions) and not paged
        use_limit = HUNT_SLIM_USE_LIMIT if (slim or paged) else HUNT_FULL_USE_LIMIT
        page_start = max(0, int(actions_offset))
        page_size = max(0, int(actions_limit or 0))
        async with self._pool().acquire() as connection:
            row = await hunt_run_or_404(connection, hunt_id, include_target=True)
            if slim or paged:
                # The summary needs each action's status, receipt and result, never its input;
                # the rows sent are bounded queries in ledger order.
                summary_rows = await connection.fetch(HUNT_ACTION_SUMMARY_QUERY, hunt_uuid)
                horizon = (
                    await connection.fetchval(HUNT_ACTION_SETTLED_HORIZON_QUERY) if paged else None
                )
                if actions_after is not None:
                    anchor = await connection.fetchval(
                        """SELECT COALESCE(timeline_at, started_at) FROM hunt_actions
                           WHERE hunt_run_id=$1 AND id=$2""",
                        hunt_uuid, actions_after,
                    )
                    if anchor is None:
                        raise HTTPException(status_code=404, detail="Timeline position expired. Reload the action history.")
                    actions = await connection.fetch(
                        HUNT_ACTION_AFTER_QUERY, hunt_uuid, page_size + 1, anchor, actions_after, horizon,
                    )
                elif paged:
                    actions = await connection.fetch(
                        HUNT_ACTION_PAGE_QUERY, hunt_uuid, page_size, page_start, horizon,
                    )
                else:
                    recent = list(reversed(await connection.fetch(
                        HUNT_ACTION_LATEST_QUERY, hunt_uuid, HUNT_SLIM_RECENT_ACTIONS,
                    )))
                    in_flight = list(reversed(await connection.fetch(
                        HUNT_ACTION_IN_FLIGHT_QUERY, hunt_uuid, list(IN_FLIGHT_STATES),
                        HUNT_SLIM_IN_FLIGHT_ACTIONS,
                    )))
            else:
                actions = await connection.fetch(
                    f"""SELECT {HUNT_ACTION_COLUMNS}
                       FROM hunt_actions WHERE hunt_run_id=$1
                       ORDER BY started_at ASC, id ASC""",
                    hunt_uuid,
                )
            skill_events = await connection.fetch(
                """SELECT id, skill_id, event_type, skill_version, body_sha256,
                          reason, evidence_refs, action_id, created_at
                   FROM hunt_skill_events WHERE hunt_run_id=$1
                   ORDER BY created_at ASC, id ASC""",
                hunt_uuid,
            )
            # Owned findings and findings this Hunt verified after another Hunt owned them (D21).
            live_findings = await connection.fetch(HUNT_FINDINGS_QUERY, hunt_uuid)
            # Candidates are recorded through /candidates, not as capability results, so the
            # action ledger never named them. The immutable observation ledger does.
            live_candidates = await connection.fetch(HUNT_CANDIDATES_QUERY, hunt_uuid)
            # One row past the limit says whether the list was cut.
            credential_uses = await read_credential_uses(connection, hunt_uuid, limit=use_limit + 1)
            secret_uses = await read_hunt_uses(connection, hunt_uuid, limit=use_limit + 1)
            pending_permissions = await pending_summary(connection, hunt_uuid)
            recent_permission_decisions = await decided_summary(connection, hunt_uuid)
            from .saved_logins import safe_hunt_view as saved_login_view
            saved_logins = await saved_login_view(connection, row)
            result = await with_live_briefing(connection, public_hunt_run(row), row)
        self._recover_deferred_in_background(_row_dict(row))
        if slim or paged:
            total_actions = len(summary_rows)
            result["outcome_summary"] = hunt_action_outcome_summary(
                [public_hunt_action(item) for item in summary_rows]
            )
            del summary_rows
            if paged:
                page = [public_hunt_action(action) for action in actions[:page_size]]
                result["actions"] = page
                result["actions_total"] = total_actions
                result["actions_offset"] = page_start
                result["actions_limit"] = page_size
                result["actions_has_more"] = (
                    len(actions) > page_size if actions_after is not None
                    else page_start + len(page) < total_actions
                )
                # The resume point: the last row of this page before the settled horizon (rows are
                # in order, so the settled rows are a prefix). Null when the page has no rows or
                # none of them is settled: the client keeps its own resume point, and a client that
                # pages while this is set always ends. ``actions_has_more`` still says whether rows
                # follow this page. Resuming may re-read rows already sent; merge them by action id.
                settled = [
                    str(action["id"]) for action in actions[:page_size] if action["timeline_settled"]
                ]
                result["actions_next_after"] = settled[-1] if settled else None
                if len(page) < total_actions:
                    result["actions_omitted"] = True
            else:
                result["actions"] = []
                result["actions_omitted"] = True
                result["actions_total"] = total_actions
                result["recent_actions"] = [public_hunt_action(action) for action in recent]
                result["in_flight_actions"] = [public_hunt_action(action) for action in in_flight]
        else:
            result["actions"] = [public_hunt_action(action) for action in actions]
            result["outcome_summary"] = hunt_action_outcome_summary(result["actions"])
        result["outcome_summary"]["finding_ids"] = sorted(str(item["id"]) for item in live_findings)
        count = int(live_findings[0]["total_count"]) if live_findings else 0
        result["outcome_summary"].update(finding_count=count, finding_ids_truncated=count > len(live_findings))
        candidate_count = int(live_candidates[0]["total_count"]) if live_candidates else 0
        candidate_ids = sorted(
            set(result["outcome_summary"]["candidate_ids"])
            | {str(item["id"]) for item in live_candidates}
        )
        result["outcome_summary"].update(
            candidate_ids=candidate_ids,
            candidate_count=max(candidate_count, len(candidate_ids)),
            candidate_ids_truncated=candidate_count > len(live_candidates),
        )
        result["skill_activity"] = [
            public_hunt_skill_event(event) for event in skill_events
        ]
        # Read-only: which attached credential each action used, by id and version only.
        # Oldest first and at most ``use_limit``; the *_truncated flag says when more exist.
        result["credential_uses"] = credential_uses[:use_limit]
        result["credential_uses_truncated"] = len(credential_uses) > use_limit
        # Discovered secrets the Hunt sent by ``secret://`` reference: which, where, when.
        result["discovered_secret_uses"] = secret_uses[:use_limit]
        result["discovered_secret_uses_truncated"] = len(secret_uses) > use_limit
        # Requests waiting for a person; the Hunt's own status never changes because of them.
        result["pending_permission_requests"] = pending_permissions
        # Recent allow/deny decisions so planners see UI/CLI approvals immediately and retry instead
        # of repeating a stale approval prompt.
        result["recent_permission_decisions"] = recent_permission_decisions
        # Saved logins attached to this Hunt (reference, label, login URL, logins left; never a value).
        result["saved_logins"] = saved_logins
        result["permission_requests_url"] = f"/hunts/{hunt_id}/permission-requests"
        return result

    async def amend_budget(self, hunt_id: str, request: HuntBudgetAmendmentRequest) -> dict[str, Any]:
        hunt_uuid = _uuid_or_400(hunt_id, "hunt id")
        async with self._pool().acquire() as connection:
            async with connection.transaction():
                return await apply_budget_amendment(connection, hunt_uuid, request)

    async def budget_amendments(self, hunt_id: str, *, after_revision: int = 0, limit: int = 50) -> dict[str, Any]:
        hunt_uuid = _uuid_or_400(hunt_id, "hunt id")
        async with self._pool().acquire() as connection:
            await hunt_run_or_404(connection, hunt_id)
            return await read_amendments(connection, hunt_uuid, after_revision=after_revision, limit=limit)

    async def record_coverage_angle(
        self, hunt_id: str, *, values: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Append one exact, evidence-bound investigation coverage event.

        Coverage stays writable while the Hunt is unfinished, including a resumable
        budget_exhausted run (evidence-bound events only). Finishing or cancelling a Hunt
        sets completed_at under this same row lock, so a concurrent write either lands
        before it or sees the finished row and is refused.
        """
        hunt_uuid = _uuid_or_400(hunt_id, "hunt id")
        async with self._pool().acquire() as connection:
            async with connection.transaction():
                row = dict(await hunt_run_or_404(connection, hunt_id, for_update=True))
                status = str(row.get("status") or "")
                if (
                    row.get("completed_at") is not None
                    or status not in COVERAGE_WRITABLE_RUN_STATUSES
                ):
                    state = (
                        f"{status} and finished" if status == "budget_exhausted" else status
                    )
                    raise HTTPException(
                        status_code=409,
                        detail=(
                            f"Hunt is {state}; coverage can be appended only while a Hunt "
                            "is unfinished (active, awaiting_planner, or budget_exhausted "
                            "before finish). Finished and cancelled Hunts keep their "
                            "coverage history read-only."
                        ),
                    )
                return await _record_coverage_angle(
                    connection, hunt_run_id=str(hunt_uuid), values=values,
                    run_status=status, run=row,
                )

    async def coverage_angles(
        self, hunt_id: str, *, status: str | None = None,
        family: str | None = None, limit: int = 200,
    ) -> dict[str, Any]:
        """Return the current state of each exact angle without replaying event history."""
        hunt_uuid = _uuid_or_400(hunt_id, "hunt id")
        async with self._pool().acquire() as connection:
            await hunt_run_or_404(connection, hunt_id)
            return await _list_coverage_angles(
                connection, hunt_run_id=str(hunt_uuid),
                status=status, family=family, limit=limit,
            )

    async def checkpoint(self, hunt_id: str) -> dict[str, Any]:
        """Build a compact server-derived handoff for resume or context compaction."""
        _uuid_or_400(hunt_id, "hunt id")
        async with self._pool().acquire() as connection:
            async with connection.transaction(isolation="repeatable_read", readonly=True):
                row = await hunt_run_or_404(connection, hunt_id)
                checkpoint = await build_hunt_checkpoint(connection, run=dict(row))
                if str(row.get("target_kind") or "") in COVERAGE_TARGET_KINDS and isinstance(checkpoint, dict):
                    # What is still untested survives a context compaction with the rest of the handoff.
                    try:
                        async with connection.transaction():  # a savepoint: a failed read is contained
                            report = await self._coverage_reader(connection, dict(row))
                    except Exception as exc:  # noqa: BLE001 - the handoff never fails on guidance
                        logger.warning("hunt checkpoint: coverage unavailable: %s", type(exc).__name__)
                        report = None
                    if report is not None:
                        checkpoint["open_coverage"] = compact_open_coverage(report, str(row["id"]))
                return checkpoint

    async def skill_suggestions(
        self, hunt_id: str, *, signals: list[str] | None = None,
    ) -> dict[str, Any]:
        """Return at most three compact suggestions; methodology bodies stay server-side."""
        async with self._pool().acquire() as connection:
            row = await hunt_run_or_404(connection, hunt_id)
        item = _row_dict(row)
        context = _decode_json(item.get("context_pack"), {})
        policy = _decode_json(item.get("policy_json"), {})
        allowed = [str(name) for name in policy.get("allowed_capabilities") or []]
        # The caller's newest evidence must not be silently discarded behind 40 old labels.
        bounded_signals: list[str] = []
        seen_signals: set[str] = set()
        for signal in [*(signals or []), *_skill_signal_values(context)]:
            text = _bounded_text(signal, maximum=160)
            if text and text.casefold() not in seen_signals and len(bounded_signals) < 40:
                bounded_signals.append(text)
                seen_signals.add(text.casefold())
        requested = _requested_skill_ids(context)
        try:
            specs = skill_library().resolve_for_hunt(
                requested, target_kind=str(item.get("target_kind") or "web"),
            )
        except HuntSkillError as exc:  # as bind/unbind answer it, not a 500
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        suggestions = skill_library().suggest(
            goal=str(item.get("objective") or ""),
            signals=bounded_signals,
            priority_signals=tuple(_bounded_text(signal, maximum=160) for signal in (signals or [])[:20]),
            target_kind=str(item.get("target_kind") or "web"),
            allowed_capabilities=allowed,
            exclude=(spec.skill_id for spec in specs),
            limit=MAX_CONTEXT_SKILL_SUGGESTIONS,
        )
        return {
            "hunt_id": str(item.get("id")),
            "catalog_url": "/hunt/skills",
            "suggestions": [
                {
                    **item,
                    "read_url": f"/hunts/{hunt_id}/skills/{item['skill_id']}/read",
                    "methodology_url": (
                        f"/hunts/{hunt_id}/skills/{item['skill_id']}/read"
                    ),
                    "bind_url": f"/hunts/{hunt_id}/skills/{item['skill_id']}/bind",
                }
                for item in suggestions
            ],
            "count": len(suggestions),
            "signals_considered": len(bounded_signals),
            "methodology_bodies_loaded": 0,
            "advisory_only": True,
        }

    async def read_skill(self, hunt_id: str, skill_id: str) -> dict[str, Any]:
        """Fetch one methodology on demand and record that explicit context spend."""
        library = skill_library()
        try:
            spec = library.require(skill_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        try:
            payload = spec.public(include_body=True)
        except (HuntSkillError, OSError, UnicodeError) as exc:
            raise HTTPException(status_code=503, detail="Methodology revision is unavailable") from exc
        hunt_uuid = _uuid_or_400(hunt_id, "hunt id")
        async with self._pool().acquire() as connection:
            async with connection.transaction():
                row = await hunt_run_or_404(connection, hunt_id, for_update=True)
                if str(row["target_kind"]) not in spec.applicable_target_kinds:
                    raise HTTPException(
                        status_code=422,
                        detail="Methodology does not support this Hunt target kind",
                    )
                if row["status"] in ACTIVE_HUNT_STATUSES:
                    await connection.execute(
                        """WITH archived AS (
                               INSERT INTO hunt_skill_archive(hunt_run_id, skill_id, skill_version, body_sha256, body)
                               VALUES ($1,$2,$3,$4,$6) ON CONFLICT DO NOTHING
                           )
                           INSERT INTO hunt_skill_events (
                               hunt_run_id, skill_id, event_type, skill_version,
                               body_sha256, reason, evidence_refs
                           )
                           SELECT $1,$2,'read',$3,$4,$5,'[]'::jsonb
                           WHERE NOT EXISTS (
                               SELECT 1 FROM hunt_skill_events
                               WHERE hunt_run_id=$1 AND skill_id=$2
                                 AND event_type='read' AND body_sha256=$4
                           )""",
                        hunt_uuid, spec.skill_id, spec.version, spec.body_sha256,
                        "Methodology fetched on demand", payload["methodology"],
                    )
        payload["hunt_id"] = hunt_id
        payload["context_policy"] = "on_demand_single_methodology"
        return payload

    async def bind_skill(
        self, hunt_id: str, skill_id: str, *, reason: str = "",
        evidence_refs: list[str] | None = None,
        include_actions: bool = True,
        auto_read: bool = False,
    ) -> dict[str, Any]:
        hunt_uuid = _uuid_or_400(hunt_id, "hunt id")
        async with self._pool().acquire() as connection:
            async with connection.transaction():
                row = await hunt_run_or_404(connection, hunt_id, for_update=True)
                if row["status"] not in ACTIVE_HUNT_STATUSES:
                    raise HTTPException(
                        status_code=409, detail=f"Hunt is {row['status']}",
                    )
                context = _json_object_copy(row["context_pack"])
                requested = _requested_skill_ids(context)
                if skill_id not in requested:
                    requested.append(skill_id)
                if len(requested) > MAX_SKILLS_PER_HUNT:
                    raise HTTPException(
                        status_code=422,
                        detail=f"A Hunt may bind at most {MAX_SKILLS_PER_HUNT} methodologies",
                    )
                policy = _decode_json(row["policy_json"], {})
                allowed = [str(name) for name in policy.get("allowed_capabilities") or []]
                try:
                    context, specs = _refresh_skill_context(
                        context,
                        objective=str(row["objective"] or ""),
                        target_kind=str(row["target_kind"]),
                        allowed_capabilities=allowed,
                        requested=requested,
                        signals=_skill_signal_values(context),
                    )
                except HuntSkillError as exc:
                    raise HTTPException(status_code=422, detail=str(exc)) from exc
                explicit = next(spec for spec in specs if spec.skill_id == skill_id)
                changed = skill_id not in _requested_skill_ids(
                    _decode_json(row["context_pack"], {})
                )
                previous_revisions = {
                    item.get("skill_id"): item.get("body_sha256")
                    for item in (_decode_json(row["context_pack"], {}).get("skills") or {}).get("bound") or []
                    if isinstance(item, Mapping)
                }
                changed = changed or previous_revisions.get(skill_id) != explicit.body_sha256
                if changed or auto_read:
                    was_read = await connection.fetchval(
                        """SELECT EXISTS(
                               SELECT 1 FROM hunt_skill_events
                               WHERE hunt_run_id=$1 AND skill_id=$2
                                 AND event_type='read' AND body_sha256=$3
                           )""",
                        hunt_uuid, explicit.skill_id, explicit.body_sha256,
                    )
                    if not was_read:
                        if auto_read:
                            await connection.execute(
                                """WITH archived AS (
                                       INSERT INTO hunt_skill_archive(hunt_run_id, skill_id, skill_version, body_sha256, body)
                                       VALUES ($1,$2,$3,$4,$6) ON CONFLICT DO NOTHING
                                   )
                                   INSERT INTO hunt_skill_events (
                                       hunt_run_id, skill_id, event_type, skill_version,
                                       body_sha256, reason, evidence_refs
                                   ) VALUES ($1,$2,'read',$3,$4,$5,'[]'::jsonb)""",
                                hunt_uuid, explicit.skill_id, explicit.version,
                                explicit.body_sha256,
                                "Methodology auto-read on bind",
                                read_skill_body(explicit),
                            )
                        else:
                            raise HTTPException(
                                status_code=409,
                                detail=(
                                    "Read this methodology through the Hunt-specific read endpoint "
                                    "before binding it (or pass auto_read=true)"
                                ),
                            )
                if changed:
                    for spec in specs:
                        if previous_revisions.get(spec.skill_id) == spec.body_sha256:
                            continue
                        await connection.execute(
                            """WITH archived AS (
                                   INSERT INTO hunt_skill_archive(hunt_run_id, skill_id, skill_version, body_sha256, body)
                                   VALUES ($1,$2,$3,$4,$7) ON CONFLICT DO NOTHING
                               )
                               INSERT INTO hunt_skill_events (
                                   hunt_run_id, skill_id, event_type, skill_version,
                                   body_sha256, reason, evidence_refs
                               ) VALUES ($1,$2,'bound',$3,$4,$5,$6)""",
                            hunt_uuid, spec.skill_id, spec.version,
                            spec.body_sha256,
                            (
                                _bounded_text(reason, maximum=500)
                                or "Selected after review"
                                if spec.skill_id == explicit.skill_id
                                else f"Required by {explicit.skill_id}"
                            ),
                            json.dumps(
                                list(dict.fromkeys(evidence_refs or []))[:20]
                                if spec.skill_id == explicit.skill_id else []
                            ),
                            read_skill_body(spec),
                        )
                # Rebinding the same revision also refreshes older context packs that lack
                # capability-gap metadata, without inventing a second binding event.
                delivered_methodology: dict[str, Any] | None = None
                if auto_read:
                    delivered_methodology = {
                        "skill_id": explicit.skill_id,
                        "title": explicit.title,
                        "version": explicit.version,
                        "body_sha256": explicit.body_sha256,
                        "body": read_skill_body(explicit),
                    }
                if changed or context != _decode_json(row["context_pack"], {}):
                    await connection.execute(
                        "UPDATE hunt_runs SET context_pack=$2, updated_at=NOW() WHERE id=$1",
                        hunt_uuid, json.dumps(context),
                    )
        result = await self.get(hunt_id, include_actions=include_actions)
        if delivered_methodology is not None:
            result = {**result, "methodology": delivered_methodology}
        return result

    async def unbind_skill(
        self, hunt_id: str, skill_id: str, *, reason: str = "",
        include_actions: bool = True,
    ) -> dict[str, Any]:
        hunt_uuid = _uuid_or_400(hunt_id, "hunt id")
        async with self._pool().acquire() as connection:
            async with connection.transaction():
                row = await hunt_run_or_404(connection, hunt_id, for_update=True)
                if row["status"] not in ACTIVE_HUNT_STATUSES:
                    raise HTTPException(
                        status_code=409, detail=f"Hunt is {row['status']}",
                    )
                context = _json_object_copy(row["context_pack"])
                previous_bound_ids = {
                    str(item.get("skill_id"))
                    for item in (context.get("skills") or {}).get("bound") or []
                    if isinstance(item, Mapping)
                }
                requested = _requested_skill_ids(context)
                if skill_id not in requested:
                    raise HTTPException(
                        status_code=409, detail="Methodology is not explicitly bound",
                    )
                requested = [item for item in requested if item != skill_id]
                policy = _decode_json(row["policy_json"], {})
                allowed = [str(name) for name in policy.get("allowed_capabilities") or []]
                try:
                    context, specs = _refresh_skill_context(
                        context,
                        objective=str(row["objective"] or ""),
                        target_kind=str(row["target_kind"]),
                        allowed_capabilities=allowed,
                        requested=requested,
                        signals=_skill_signal_values(context),
                    )
                    spec = skill_library().require(skill_id)
                except (HuntSkillError, KeyError) as exc:
                    raise HTTPException(status_code=422, detail=str(exc)) from exc
                remaining_ids = {item.skill_id for item in specs}
                removed_ids = previous_bound_ids - remaining_ids
                event_ids = sorted(removed_ids | ({skill_id} if skill_id in remaining_ids else set()))
                for event_skill_id in event_ids:
                    event_spec = skill_library().require(event_skill_id)
                    selection_only = event_skill_id == skill_id and event_skill_id in remaining_ids
                    await connection.execute(
                        """INSERT INTO hunt_skill_events (
                               hunt_run_id, skill_id, event_type, skill_version,
                               body_sha256, reason, evidence_refs
                           ) VALUES ($1,$2,$3,$4,$5,$6,'[]'::jsonb)""",
                        hunt_uuid, event_spec.skill_id,
                        "selection_removed" if selection_only else "unbound",
                        event_spec.version, event_spec.body_sha256,
                        (
                            _bounded_text(reason, maximum=500)
                            or "Methodology selection removed"
                            if event_skill_id == skill_id
                            else f"No longer required after removing {skill_id}"
                        ),
                    )
                await connection.execute(
                    "UPDATE hunt_runs SET context_pack=$2, updated_at=NOW() WHERE id=$1",
                    hunt_uuid, json.dumps(context),
                )
        return await self.get(hunt_id, include_actions=include_actions)

    async def record_skill_usage(
        self, hunt_id: str, skill_id: str, *, state: str,
        action_id: str | None = None, evidence_refs: list[str] | None = None,
        reason: str = "",
        include_actions: bool = True,
    ) -> dict[str, Any]:
        if state not in HUNT_SKILL_USAGE_STATES:
            raise HTTPException(status_code=422, detail="Invalid methodology usage state")
        hunt_uuid = _uuid_or_400(hunt_id, "hunt id")
        action_uuid = _uuid_or_400(action_id, "action id") if action_id else None
        refs = list(dict.fromkeys(evidence_refs or []))[:20]
        if state in {"used", "completed"} and action_uuid is None:
            raise HTTPException(
                status_code=422,
                detail="Used or completed methodology requires a same-Hunt action_id; evidence references alone do not establish usage",
            )
        async with self._pool().acquire() as connection:
            async with connection.transaction():
                row = await hunt_run_or_404(connection, hunt_id, for_update=True)
                if row["status"] not in ACTIVE_HUNT_STATUSES:
                    raise HTTPException(status_code=409, detail=f"Hunt is {row['status']}")
                context = _decode_json(row["context_pack"], {})
                bound_ids = {
                    str(item.get("skill_id"))
                    for item in (context.get("skills") or {}).get("bound") or []
                    if isinstance(item, Mapping)
                }
                if skill_id not in bound_ids:
                    raise HTTPException(status_code=409, detail="Methodology is not bound")
                try:
                    spec = skill_library().require(skill_id)
                except KeyError as exc:
                    raise HTTPException(status_code=404, detail=str(exc)) from exc
                bound = next(item for item in context["skills"]["bound"] if item.get("skill_id") == skill_id)
                if bound.get("body_sha256") != spec.body_sha256:
                    raise HTTPException(status_code=409, detail="Bound methodology revision changed; read and rebind it before use")
                if state in {"used", "completed"}:
                    was_read = await connection.fetchval(
                        """SELECT EXISTS(SELECT 1 FROM hunt_skill_events
                           WHERE hunt_run_id=$1 AND skill_id=$2 AND event_type='read' AND body_sha256=$3)""",
                        hunt_uuid, spec.skill_id, spec.body_sha256,
                    )
                    if not was_read:
                        raise HTTPException(
                            status_code=409,
                            detail=(
                                "Read this methodology before reporting usage: "
                                f"POST /hunts/{hunt_id}/skills/{skill_id}/read"
                            ),
                        )
                if action_uuid is not None:
                    action = await connection.fetchrow(
                        """SELECT capability_name, status FROM hunt_actions
                           WHERE id=$1 AND hunt_run_id=$2""",
                        action_uuid, hunt_uuid,
                    )
                    if not action:
                        raise HTTPException(
                            status_code=422, detail="Action does not belong to this Hunt",
                        )
                    allowed_statuses = {"completed"} if state == "completed" else {"running", "completed", "partial"}
                    if state in {"used", "completed"} and str(action["status"]) not in allowed_statuses:
                        raise HTTPException(status_code=422, detail="Action has not reached the reported methodology usage state")
                    if str(action["capability_name"]) not in {
                        *spec.capabilities, *spec.optional_capabilities,
                    }:
                        raise HTTPException(
                            status_code=422,
                            detail="Action capability is not declared by this methodology",
                        )
                await connection.execute(
                    """INSERT INTO hunt_skill_events (
                           hunt_run_id, skill_id, event_type, skill_version,
                           body_sha256, reason, evidence_refs, action_id
                       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)""",
                    hunt_uuid, spec.skill_id, state, spec.version, spec.body_sha256,
                    _bounded_text(reason, maximum=500) or None,
                    json.dumps(refs), action_uuid,
                )
        return await self.get(hunt_id, include_actions=include_actions)

    async def _withhold_hunt_secrets(self, hunt_id: str, content: bytes) -> bytes:
        """Withhold echoed Hunt saved-login and credential secrets, matching /http-transactions.

        Fails closed with a retryable 503 whenever secret lookup or redaction cannot complete,
        matching the sibling HTTP archive and traffic_body paths.
        """
        try:
            async with self._pool().acquire() as connection:
                secrets = [
                    *await hunt_saved_login_secrets(connection, hunt_id),
                    *await hunt_credential_secrets(connection, hunt_id),
                ]
        except Exception as exc:  # noqa: BLE001 - fail closed: never return unredacted bytes
            logger.warning(
                "Hunt record export secret lookup failed for %s: %s",
                hunt_id,
                type(exc).__name__,
            )
            raise HTTPException(
                status_code=503,
                detail="Hunt record export is temporarily unavailable while redacting secrets; retry.",
            ) from exc
        if not secrets:
            return content
        return await asyncio.to_thread(withhold_in_document, content, secrets)

    async def export_record(
        self, hunt_id: str, *, caller: str | None = None, include_http_archive: bool = True,
    ) -> dict[str, Any]:
        """Return the complete redacted, explicit Hunt record and (optionally) its HTTP archive."""
        if not include_http_archive:
            record, _archive = await self._export_record(hunt_id, include_http_archive=False)
            raw = await self._withhold_hunt_secrets(
                hunt_id, json.dumps(record, default=str).encode("utf-8"),
            )
            return json.loads(raw.decode("utf-8"))
        async with export_admission(caller):
            record, archive = await self._export_record(hunt_id, include_http_archive=True)
            raw = await self._withhold_hunt_secrets(hunt_id, archive.render(record))
            return json.loads(raw.decode("utf-8"))

    async def export_record_json(
        self, hunt_id: str, *, caller: str | None = None, include_http_archive: bool = True,
    ) -> bytes:
        """The record as response bytes; its archive bodies are encoded in the masking workers.

        When ``include_http_archive`` is True, taken under an export slot before any row is read
        (raises ``ExportBusy``), so a full record export is bounded like every other archive
        export. Live Timeline polling passes ``include_http_archive=False`` to read only the
        lightweight masked decision trace without touching heavy export slots.
        """
        if not include_http_archive:
            record, _archive = await self._export_record(hunt_id, include_http_archive=False)
            return await self._withhold_hunt_secrets(
                hunt_id, json.dumps(record, default=str).encode("utf-8"),
            )
        async with export_admission(caller):
            record, archive = await self._export_record(hunt_id, include_http_archive=True)
            return await self._withhold_hunt_secrets(hunt_id, archive.render(record))

    async def _export_record(self, hunt_id: str, *, include_http_archive: bool = True) -> tuple[dict[str, Any], Any]:
        hunt_uuid = _uuid_or_400(hunt_id, "hunt id")
        async with self._pool().acquire() as connection:
            row = await hunt_run_or_404(connection, hunt_id)
            budget_history = (
                await read_amendments(connection, hunt_uuid, limit=MAX_EXPORT_ROWS)
                if int(dict(row).get("budget_revision") or 0) else
                {"amendments": [], "has_more": False, "next_revision": None}
            )
            actions = await connection.fetch(
                """SELECT a.*, v.verified_finding_ids
                   FROM (SELECT id, capability_name, status, input_summary,
                                result_summary, receipt_id, started_at, completed_at
                         FROM hunt_actions WHERE hunt_run_id=$1) a
                   LEFT JOIN (
                       SELECT action_id, array_agg(finding_id ORDER BY finding_id) AS verified_finding_ids
                       FROM finding_hunt_verifications WHERE hunt_run_id=$1 GROUP BY action_id
                   ) v ON v.action_id=a.id
                   ORDER BY a.started_at ASC, a.id ASC""",
                hunt_uuid,
            )
            skill_events = await connection.fetch(
                """SELECT id, skill_id, event_type, skill_version, body_sha256,
                          reason, evidence_refs, action_id, created_at
                   FROM hunt_skill_events WHERE hunt_run_id=$1
                   ORDER BY created_at ASC, id ASC""",
                hunt_uuid,
            )
            if include_http_archive:
                total = await count_transactions(
                    connection, scan_id=None, hunt_run_id=hunt_id,
                )
                stats = await read_archive_stats(
                    connection, scan_id=None, hunt_run_id=hunt_id,
                )
                transactions = await read_transactions(
                    connection, scan_id=None, hunt_run_id=hunt_id,
                    limit=MAX_EXPORT_ROWS, offset=0,
                    external_payload_budget=export_read_budget("redacted"), payloads=False,
                )
            else:
                total, stats, transactions = 0, {}, []
            # The full event history, superseded events included, with an explicit
            # bound; the per-Hunt event cap keeps it below MAX_EXPORT_ROWS.
            coverage_ledger = await _coverage_history(
                connection, hunt_run_id=str(hunt_uuid), limit=MAX_EXPORT_ROWS,
            )
            credential_uses = await read_credential_uses(
                connection, hunt_uuid, limit=MAX_EXPORT_ROWS,
            )
            secret_uses = await read_hunt_uses(connection, hunt_uuid, limit=MAX_EXPORT_ROWS)
        run = redact_sensitive(
            public_hunt_run(row, include_context=False),
            redact_strings=True,
            scrub_text=True,
        )
        notes = _decode_json(_row_dict(row).get("notes"), [])
        archive = None
        if include_http_archive:
            async def read_payloads(ids, budget: int):
                async with self._pool().acquire() as connection:
                    return await read_transaction_payloads(
                        connection, ids, external_payload_budget=budget, hunt_run_id=hunt_id,
                    )

            archive = await build_export(
                transactions, export_format="transactions", redaction="redacted",
                owner={"hunt_id": hunt_id}, total=total, archive_total=total, stats=stats,
                read_payloads=read_payloads,
            )
        record = {
            "schema_version": "hunt-record/v1",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "trace_policy": {
                "kind": "explicit_decision_trace",
                "includes": [
                    "objective", "bound_skills", "policy", "budgets",
                    "planner_capability_inputs", "action_outcomes", "receipt_references",
                    "action_origins", "verified_finding_ids",
                    "coverage_events", "persisted_notes", "final_debrief",
                    "http_transactions", "budget_amendments", "credential_uses",
                    "discovered_secret_uses",
                ],
                "excludes": ["hidden_model_chain_of_thought", "context_pack"],
                "detail": (
                    "This export preserves explicit choices and durable outcomes; it does "
                    "not expose private model chain-of-thought or the worker context pack. "
                    "Known secret shapes are masked, but planner and target-controlled free "
                    "text must still be handled as potentially sensitive."
                ),
                "residual_secret_risk": True,
            },
            "hunt": run,
            "decision_trace_count": len(actions),
            "budget_amendments": budget_history,
            "credential_uses": credential_uses,
            "discovered_secret_uses": secret_uses,
            "decision_trace": [public_hunt_action_trace(action) for action in actions],
            "methodology_trace": [
                public_hunt_skill_event(event) for event in skill_events
            ],
            "coverage_ledger": redact_sensitive(
                coverage_ledger, redact_strings=True, scrub_text=True,
            ),
            "notes": redact_sensitive(notes, redact_strings=True, scrub_text=True),
            "http_archive": archive.document if archive is not None else None,
        }
        return record, archive

    async def list(
        self,
        *,
        target_id: str | list[str] | None = None,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
        search: str | None = None,
        target_kind: str | None = None,
        budget_profile: str | None = None,
        root_domain: str | None = None,
        sort_by: str = "created_at",
        sort_order: str = "desc",
        handoff_id: str | None = None,
        updated_after: Any = None,
    ) -> dict[str, Any]:
        """List hunts across targets, with the target's identity resolved.

        The projection carried only a target UUID, so any cross-target view rendered
        unreadable identifiers or had to fetch every target and join in the browser. The
        join happens here, and `total` is the count before paging so a client can say
        "51-100 of 240" rather than "50 shown".
        """
        clauses: list[str] = []
        params: list[Any] = []
        if target_id and not isinstance(target_id, (str, list, tuple)):
            target_id = None  # a direct call's ``Query(...)`` default
        if target_id:
            # One id, or several (a repeated or comma-separated target_id): a web target or a
            # connected device.
            items = [target_id] if isinstance(target_id, str) else list(target_id)
            ids = list(dict.fromkeys(
                _uuid_or_400(part.strip(), "target id")
                for item in items for part in str(item).split(",") if part.strip()
            ))
            if len(ids) > 500:
                raise HTTPException(400, detail="target_id: at most 500 values")
            if len(ids) == 1:
                params.append(ids[0])
                clauses.append(f"(h.target_id=${len(params)} OR h.device_target_id=${len(params)})")
            elif ids:
                params.append(ids)
                clauses.append(
                    f"(h.target_id=ANY(${len(params)}::uuid[]) OR h.device_target_id=ANY(${len(params)}::uuid[]))"
                )
        if status:
            if status not in HUNT_RUN_STATUSES:
                raise HTTPException(status_code=400, detail="invalid Hunt status")
            params.append(status)
            clauses.append(f"h.status=${len(params)}")
        if target_kind:
            if target_kind not in HUNT_TARGET_KINDS:
                raise HTTPException(status_code=400, detail="invalid Hunt target kind")
            params.append(target_kind)
            clauses.append(f"h.target_kind=${len(params)}")
        if budget_profile:
            if budget_profile not in HUNT_BUDGET_PROFILE_NAMES:
                raise HTTPException(status_code=400, detail="invalid Hunt budget profile")
            params.append(budget_profile)
            clauses.append(f"h.budget_profile=${len(params)}")
        if root_domain:
            params.append(str(root_domain).strip().lower())
            clauses.append(f"t.root_domain=${len(params)}")
        if handoff_id:
            # The Hunt a start with this handoff id created (the start contract keeps it).
            text = str(handoff_id).strip().lower()
            if not HANDOFF_ID_RE.fullmatch(text):
                raise HTTPException(status_code=400, detail="invalid handoff id")
            params.append(text)
            clauses.append(f"h.context_pack->'hunt_start_contract'->>'handoff_id'=${len(params)}")
        if updated_after is not None:
            if isinstance(updated_after, datetime) and updated_after.tzinfo is None:
                updated_after = updated_after.replace(tzinfo=timezone.utc)
            params.append(updated_after)
            clauses.append(f"COALESCE(h.updated_at, h.created_at) >= ${len(params)}")
        if search:
            # Objective and target identity together: an operator looking for a past hunt
            # remembers one or the other, rarely both.
            params.append(f"%{str(search).strip()}%")
            clauses.append(
                f"(h.objective ILIKE ${len(params)} OR t.url ILIKE ${len(params)}"
                f" OR t.name ILIKE ${len(params)} OR d.name ILIKE ${len(params)}"
                f" OR d.primary_locator ILIKE ${len(params)})"
            )
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        order_column = HUNT_SORT_COLUMNS.get(str(sort_by))
        if order_column is None:
            raise HTTPException(status_code=400, detail="invalid Hunt sort field")
        direction = "ASC" if str(sort_order).lower() == "asc" else "DESC"
        joins = (
            " FROM hunt_runs h"
            " LEFT JOIN targets t ON t.id = h.target_id"
            " LEFT JOIN device_targets d ON d.id = h.device_target_id"
        )
        needs_target_join = bool(root_domain or search)
        count_from = joins if needs_target_join else " FROM hunt_runs h"
        async with self._pool().acquire() as connection:
            total = await connection.fetchval(
                f"SELECT COUNT(*){count_from}{where}", *params,
            )
            params.extend([int(limit), max(0, int(offset))])
            rows = await connection.fetch(
                "SELECT h.id, h.target_kind, h.target_id, h.device_target_id, h.objective, h.status,"
                " h.budget_profile, h.policy_json, h.budget_json, h.budget_revision, h.budget_used_json,"
                " h.final_debrief, h.created_at, h.updated_at, h.completed_at, h.stop_reason,"
                " ("
                "   CASE WHEN h.context_pack ? 'skills'"
                "     THEN jsonb_build_object('skills', jsonb_build_object('bound', h.context_pack->'skills'->'bound'))"
                "     ELSE '{}'::jsonb END"
                "   || CASE WHEN h.context_pack ? 'target_skill'"
                "     THEN jsonb_build_object('target_skill', h.context_pack->'target_skill')"
                "     ELSE '{}'::jsonb END"
                "   || CASE WHEN h.context_pack ? 'credential_refs'"
                "     THEN jsonb_build_object('credential_refs', h.context_pack->'credential_refs')"
                "     ELSE '{}'::jsonb END"
                "   || CASE WHEN h.context_pack ? 'hunt_start_contract'"
                "     THEN jsonb_build_object('hunt_start_contract',"
                "       (CASE WHEN (h.context_pack->'hunt_start_contract') ? 'policy_adjustments'"
                "          THEN jsonb_build_object('policy_adjustments', h.context_pack->'hunt_start_contract'->'policy_adjustments')"
                "          ELSE '{}'::jsonb END)"
                "       || (CASE WHEN (h.context_pack->'hunt_start_contract') ? 'credential_refs'"
                "          THEN jsonb_build_object('credential_refs', h.context_pack->'hunt_start_contract'->'credential_refs')"
                "          ELSE '{}'::jsonb END)"
                "     )"
                "     ELSE '{}'::jsonb END"
                " ) AS context_pack,"
                " COALESCE(t.url, d.primary_locator) AS target_url,"
                " COALESCE(t.name, d.name) AS target_name, t.root_domain"
                f"{joins}{where}"
                f" ORDER BY {order_column} {direction} NULLS LAST, h.id"
                f" LIMIT ${len(params) - 1} OFFSET ${len(params)}",
                *params,
            )
        return {
            "hunts": [
                public_hunt_run(
                    row, include_context=False, include_capabilities=False
                )
                for row in rows
            ],
            "count": len(rows),
            "total": int(total or 0),
            "limit": int(limit),
            "offset": max(0, int(offset)),
        }

    async def recover_deferred_finish(self, hunt_id: str) -> dict[str, Any] | None:
        """Complete a finish the planner recorded while the engine was working, when no engine
        work is left to complete it: the API restarted after "Recorded ... nothing else is needed"
        (the sweep and the recorded finish were process memory), so the Hunt would stay active
        with no planner and no sweep. The recorded finish is kept on the Hunt's row
        (``hunt_runs.notes``); this finishes the Hunt with it, as the engine's own finish.

        Nothing happens while this process still runs the Hunt's engine work, while any action is
        in flight, or within ``DEFERRED_RECOVERY_QUIET_SECONDS`` of the Hunt's last action or of
        the record itself (another API process may be running the sweep). Returns the finished
        Hunt, or None when there was nothing to recover (yet)."""
        run_uuid = _uuid_or_400(hunt_id, "hunt id")
        if engine_busy(str(run_uuid)):
            return None
        async with self._pool().acquire() as connection:
            row = await hunt_run_or_404(connection, hunt_id)
            if row.get("completed_at") is not None or row["status"] not in {
                    "active", "awaiting_planner", "budget_exhausted"}:
                return None
            deferred = deferred_from_notes(_decode_json(_row_dict(row).get("notes"), []))
            if deferred is None:
                return None
            quiet = await connection.fetchval(
                """SELECT NOT EXISTS(
                       SELECT 1 FROM hunt_actions WHERE hunt_run_id=$1 AND (
                           status IN ('reserved','running')
                           OR GREATEST(started_at, COALESCE(completed_at, started_at))
                              > NOW() - make_interval(secs => $2)))""",
                run_uuid, float(DEFERRED_RECOVERY_QUIET_SECONDS))
        try:
            recorded = datetime.fromisoformat(deferred["at"])
        except ValueError:
            recorded = None
        if recorded is not None and recorded.tzinfo is None:
            recorded = recorded.replace(tzinfo=timezone.utc)
        if not quiet or recorded is None or (
                datetime.now(timezone.utc) - recorded).total_seconds() < DEFERRED_RECOVERY_QUIET_SECONDS:
            return None
        return await self.finish(hunt_id, **deferred_finish_values(deferred))

    async def recover_deferred_finishes(self, *, limit: int = 200) -> list[str]:
        """``recover_deferred_finish`` for every open Hunt that holds a recorded finish (for the
        API's start-up and housekeeping); returns the Hunts it finished. One Hunt's failure is
        reported and the rest still run."""
        async with self._pool().acquire() as connection:
            rows = await connection.fetch(
                """SELECT id FROM hunt_runs
                   WHERE completed_at IS NULL AND status IN ('active','awaiting_planner','budget_exhausted')
                     AND COALESCE(notes,'[]'::jsonb) @> $1::jsonb
                   ORDER BY updated_at LIMIT $2""",
                json.dumps([{"kind": DEFERRED_FINISH_NOTE}]), int(limit))
        finished: list[str] = []
        for item in rows:
            try:
                if await self.recover_deferred_finish(str(item["id"])) is not None:
                    finished.append(str(item["id"]))
            except Exception as exc:  # noqa: BLE001 - one Hunt never stops the others
                logger.warning("deferred finish of %s not recovered: %s", item["id"], type(exc).__name__)
        return finished

    def _recover_deferred_in_background(self, row: Mapping[str, Any]) -> None:
        """A read of an open Hunt that holds a recorded finish and no engine work in this process
        starts its recovery (the read itself is answered as it is)."""
        hunt_id = str(row.get("id") or "")
        if (row.get("completed_at") is not None or row.get("status") not in {
                "active", "awaiting_planner", "budget_exhausted"}
                or hunt_id in self._recovering or engine_busy(hunt_id)
                or deferred_from_notes(_decode_json(row.get("notes"), [])) is None):
            return

        async def recover() -> None:
            try:
                await self.recover_deferred_finish(hunt_id)
            except Exception as exc:  # noqa: BLE001 - retried at the next read
                logger.warning("deferred finish of %s not recovered: %s", hunt_id, type(exc).__name__)
            finally:
                self._recovering.pop(hunt_id, None)

        self._recovering[hunt_id] = asyncio.get_running_loop().create_task(recover())

    async def finish(
        self, hunt_id: str, *, summary: str, next_actions: list[str],
        force: bool = False, force_reason: str | None = None, engine_deferred: bool = False,
    ) -> dict[str, Any]:
        """Finish an active Hunt with its debrief.

        ``engine_deferred`` is the engine completing a finish the planner recorded while the
        engine's sweep ran (``auto_discovery``): it is the engine's own finish, not subject to the
        planner's too-early or open-coverage guards and never deferred again, and the debrief says
        so instead of calling it forced. It is set by server code only; the finish route never
        passes it (``HuntFinishRequest`` has no such field and forbids extras).

        A web Hunt with open coverage (``coverage_map``: discovery not finished, or known
        endpoints with test classes nothing ran) and wall and HTTP budget left is refused (409)
        with what is open, unless ``force`` and a ``force_reason`` are given; the debrief records
        the coverage at finish either way, and the reason when forced. Recording candidates and
        findings is never affected. A Hunt that can no longer test (passive, or its approval
        revoked or expired) is never refused for open coverage, and the engine's own work, if it
        still runs, is stopped rather than waited for.

        A forced finish (``force`` with a ``force_reason``) while the engine's sweep runs stops the
        sweep and finishes now: the planner has decided the Hunt is over, so no engine traffic
        follows it. Its guard is checked first, so a refused forced finish leaves the sweep running.
        An unforced finish while the sweep runs is deferred to the sweep's end as before."""
        run_uuid = _uuid_or_400(hunt_id, "hunt id")
        if force and not engine_deferred and sweep_running(str(run_uuid)):
            await self._check_forced_finish(run_uuid, hunt_id, force_reason)
            await self._stop_engine_work(run_uuid, forced=True)
        else:
            await self._stop_engine_work(run_uuid)
        async with self._pool().acquire() as connection:
            async with connection.transaction():
                run_uuid = _uuid_or_400(hunt_id, "hunt id")
                if self._finish_retainer is not None:
                    # Lock order: the target row, then the Hunt row, as operator retractions and
                    # decisions take them. KEY SHARE is all the retained proposal's insert needs
                    # and never waits on a finding write's count refresh.
                    await connection.execute(
                        """SELECT 1 FROM targets
                           WHERE id = target_asset_access_owner(
                               (SELECT COALESCE(device_target_id, target_id) FROM hunt_runs WHERE id=$1))
                           FOR KEY SHARE OF targets""",
                        run_uuid,
                    )
                row = await hunt_run_or_404(connection, hunt_id, for_update=True)
                debrief = {"summary": summary, "next_actions": next_actions}
                if row.get("completed_at") is not None or row["status"] not in {
                    "active", "awaiting_planner", "budget_exhausted",
                }:
                    # Already finished. A retry of the same finish (a lost response) is answered
                    # with the record and says nothing changed; anything else is refused, so a
                    # new debrief is never silently dropped.
                    if row["status"] in {"completed", "budget_exhausted"} and (
                        {key: _decode_json(row.get("final_debrief"), {}).get(key)
                         for key in debrief} == debrief
                    ):
                        return {**public_hunt_run(row), "already_terminal": True}
                    raise HTTPException(
                        status_code=409,
                        detail=f"Hunt is already {row['status']}; it was not finished again",
                    )
                can_test = (str(row.get("target_kind") or "") in COVERAGE_TARGET_KINDS
                            and await self._can_test(connection, dict(row)))
                if can_test and sweep_running(str(run_uuid)) and not engine_deferred and not force:
                    # The engine is still mapping and testing this target itself. The planner's
                    # finish ends the planner's part: its debrief is kept and the Hunt finishes
                    # with it when the engine's sweep ends, never earlier. (A forced finish stopped
                    # the sweep above and finishes now.)
                    if sweep_following(str(run_uuid)):
                        # The engine has tested what was mapped and only follows the planner now:
                        # what is still open is the planner's, so the finish guard applies as it
                        # does once a sweep has ended.
                        refusal = finish_guard(dict(row), await self._finish_coverage(connection, dict(row)),
                                               force=False, force_reason=None, can_test=can_test)
                        if refusal:
                            raise HTTPException(status_code=409, detail=refusal)
                    deferred = defer_finish(str(run_uuid), summary=summary, next_actions=next_actions,
                                            reason=force_reason, forced=bool(force))
                    # Kept on the row as well: the sweep and its recorded finish are process
                    # memory, and an API restart must not leave the Hunt open with nobody to
                    # finish it (``recover_deferred_finish``). The latest record replaces an earlier one.
                    await connection.execute(
                        """UPDATE hunt_runs SET notes = COALESCE((
                               SELECT jsonb_agg(item) FROM jsonb_array_elements(COALESCE(notes,'[]'::jsonb)) item
                               WHERE item->>'kind' IS DISTINCT FROM $3), '[]'::jsonb) || $2::jsonb,
                               updated_at=NOW()
                           WHERE id=$1""",
                        run_uuid, json.dumps([deferred_note(deferred, at=datetime.now(timezone.utc).isoformat())]),
                        DEFERRED_FINISH_NOTE)
                    return {**public_hunt_run(row), "already_terminal": False, "finish_deferred": True,
                            "deferred_finish": {"reason": deferred.get("reason"), "message": (
                                "Recorded. The engine is still running its own discovery and checks on "
                                "this target (GET /hunts/{id}/coverage shows them); the Hunt finishes "
                                "with this debrief when they end. Nothing else is needed from you."
                            ).replace("{id}", str(run_uuid))}}
                in_flight = await connection.fetchrow(
                    """SELECT
                           EXISTS(SELECT 1 FROM hunt_actions
                                  WHERE hunt_run_id=$1
                                    AND status IN ('reserved','running')) AS actions,
                           EXISTS(SELECT 1 FROM budget_reservations
                                     WHERE owner_kind='hunt' AND owner_id=$1::text
                                       AND status IN ('reserved','running')) AS reservations""",
                    run_uuid,
                )
                if in_flight["actions"] or in_flight["reservations"]:
                    # Name what is still running and how to wait for it: told only the first
                    # sentence, an agent slept in a shell and retried the finish blind.
                    running = await connection.fetch(
                        """SELECT id, capability_name, status FROM hunt_actions
                           WHERE hunt_run_id=$1 AND status IN ('reserved','running')
                           ORDER BY started_at LIMIT 5""",
                        run_uuid,
                    )
                    named = ", ".join(f"{item['capability_name']} {item['id']} ({item['status']})"
                                      for item in running)
                    raise HTTPException(
                        status_code=409,
                        detail=("Hunt has reserved or running actions"
                                + (f": {named}" if named else ": a budget reservation is still held")
                                + ". Wait for them with query kind=activity and filter.wait_seconds "
                                  "until in_flight_actions is 0, then finish again"),
                    )
                coverage = await self._finish_coverage(connection, dict(row))
                refusal = finish_guard(dict(row), coverage, force=force, force_reason=force_reason,
                                       can_test=can_test, engine_deferred=engine_deferred)
                if refusal:
                    raise HTTPException(status_code=409, detail=refusal)
                if coverage is not None:
                    debrief["coverage"] = debrief_coverage(
                        coverage, forced=bool(force), reason=force_reason, engine_deferred=engine_deferred)
                if self._finish_retainer is not None:
                    debrief["saved_action"] = await self._finish_retainer(connection, dict(row))
                row = await connection.fetchrow(
                    """UPDATE hunt_runs
                       SET status = CASE
                               WHEN status='budget_exhausted' THEN status ELSE 'completed' END,
                           stop_reason = CASE
                               WHEN status='budget_exhausted'
                               THEN COALESCE(stop_reason, 'budget_exhausted') ELSE 'completed' END,
                           final_debrief=$2, completed_at=COALESCE(completed_at, NOW()),
                           updated_at=NOW()
                       WHERE id=$1
                         AND status IN ('active','awaiting_planner','budget_exhausted')
                       RETURNING *""",
                    run_uuid,
                    json.dumps(debrief),
                )
                await connection.execute("UPDATE hunt_actions SET private_http_result=NULL WHERE hunt_run_id=$1", run_uuid)
                # A pending permission request ends with the Hunt, in this transaction.
                await settle_for_ended_hunt(connection, run_uuid, actor="hunt", source="hunt_finished")
                await release_hunt_claims(connection, run_uuid, reason="hunt_finished")
        return {**public_hunt_run(row), "already_terminal": False}

    async def cancel(self, hunt_id: str) -> dict[str, Any]:
        """Cancel a Hunt and the downstream work it queued.

        Flipping ``hunt_runs.status`` alone stopped the Hunt from admitting new actions but left
        every scan it had already queued running against the target. Actions still in flight learn
        of the cancellation through ``HuntCancellationWatch``; scans are already queued jobs and
        have to be cancelled where they live.

        The status rules mirror ``cancel_scan``: device traffic goes to ``cancelling`` and stays
        there until its worker acknowledges a terminal state after reaping the process group, so a
        cancel never invents a terminal row while a device is still being probed. Reservations are
        deliberately left to settle through their own path -- releasing a hold whose action is still
        running would let the next action spend budget that is already committed.
        """
        run_uuid = _uuid_or_400(hunt_id, "hunt id")
        stop_engine_work(str(run_uuid), forced=True)
        cancelled_ids: list[str] = []
        durable_job_ids: list[str] = []
        async with self._pool().acquire() as connection:
            async with connection.transaction():
                row = await cancel_hunt_rows(connection, run_uuid)
                already_cancelled = not row
                if not row:
                    row = await hunt_run_or_404(connection, run_uuid)
                    if row["status"] != "cancelled":
                        # A finished Hunt cannot be cancelled; answering 200 with its record looked
                        # like a successful cancellation. A repeated cancel still answers (and
                        # re-signals the jobs below) and says it was already cancelled.
                        raise HTTPException(
                            status_code=409,
                            detail=f"Hunt is already {row['status']} and cannot be cancelled",
                        )
                else:
                    cancelled_ids = await cancel_hunt_scans(connection, run_uuid)
                durable_job_ids = await request_hunt_job_cancellation(connection, run_uuid)
        signalled = await signal_hunt_jobs(self._pool, self._redis_provider, run_uuid, durable_job_ids)
        pending_job_ids = sorted(set(durable_job_ids).difference(signalled))
        payload = public_hunt_run(row)
        payload["cancelled_scan_ids"] = cancelled_ids
        payload["cancelled_job_ids"] = signalled
        payload["pending_cancel_job_ids"] = pending_job_ids
        payload["cancellation_degraded"] = bool(pending_job_ids)
        payload["already_terminal"] = already_cancelled
        return payload

    async def resume(self, hunt_id: str) -> dict[str, Any]:
        async with self._pool().acquire() as connection:
            async with connection.transaction():
                row = await hunt_run_or_404(connection, hunt_id, for_update=True)
                if row.get("completed_at") is not None or row["status"] not in {
                    "active", "awaiting_planner", "budget_exhausted",
                }:
                    raise HTTPException(409, detail=f"Hunt is {row['status']} and cannot resume")
                if row["status"] == "budget_exhausted":
                    require_resume_headroom(dict(row))
                if row["status"] != "active":
                    row = await connection.fetchrow(
                        "UPDATE hunt_runs SET status='active',stop_reason=NULL,updated_at=NOW() "
                        "WHERE id=$1 RETURNING *", _uuid_or_400(hunt_id, "hunt id"),
                    )
        return public_hunt_run(row)



__all__ = [
    "HUNT_RUN_STATUSES",
    "HuntRunService",
    "cancel_hunt_rows",
    "cancel_hunt_scans",
    "hunt_run_or_404",
    "public_hunt_action",
    "public_hunt_run",
    "request_hunt_job_cancellation",
    "signal_hunt_jobs",
]
