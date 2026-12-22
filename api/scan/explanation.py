"""Content-safe public projections of durable canonical Scan execution state."""

from __future__ import annotations

from collections import Counter
from datetime import date, datetime
import json
from typing import Any, Mapping, Sequence

from .activity import action_diagnostic_error_class
from .assessment_summary import assessment_summary
from .plan_accounting import Continuations, action_owner, plan_accounting
from .finalizer import active_verifier_attempted_nothing
from .parallel_compiler import (
    parallel_action_occurrence_id,
    summarize_parallel_action_coverage,
)


EXPLANATION_SCHEMA = "scan-execution-explanation/v1"
ACTION_LIST_SCHEMA = "scan-action-list/v1"
CAPABILITY_LIST_SCHEMA = "scan-capability-coverage/v1"
COVERAGE_SCHEMA = "scan-coverage-explanation/v1"

_TERMINAL = frozenset({
    "success", "partial", "skipped", "blocked", "failed", "cancelled",
    "timed_out",
})
_SUCCESS = frozenset({"success"})
_SCAN_BUDGET_FIELDS = {
    "max_http_requests": "http_requests",
    "max_state_changing_requests": "state_changing_requests",
    "max_browser_actions": "browser_actions",
    "max_tcp_ports": "tcp_ports_attempted",
    "max_hosts": "hosts_attempted",
    "max_tool_wall_seconds": "tool_wall_seconds",
}

_REASON_LABELS = {
    "session_cross_origin_refused": (
        "The authenticated browser reaches only the target's origin, so connections to other "
        "origins (third-party scripts, CDNs, redirects elsewhere) were refused and not loaded"
    ),
    "session_navigation_redirect_refused": (
        "The target redirected an authenticated page to another origin; the browser does not "
        "follow it with the session, so that page was not loaded"
    ),
    "session_header_withheld_from_headless": (
        "Dalfox ran without its headless browser, which sends session headers to every origin a "
        "page loads, so DOM-based XSS was not verified in a browser for this session"
    ),
    "private_network_subresource_blocked": (
        "The browser refused a target page's request to another origin on a private or loopback "
        "address while the session header was in use, so that resource was not loaded"
    ),
    "capability_unknown": "The action capability is not registered",
    "policy_disabled": "Disabled by scan policy",
    "insufficient_plan_budget": "Not enough admitted scan budget",
    "dependency_failed": "A required earlier action did not complete",
    "dependency_incomplete": "The action producing this work did not complete, so nothing was published for this batch",
    "dependency_private_state_unavailable": "Private state from an earlier action was not available to this worker",
    "placement_unavailable": "No eligible worker placement was available",
    "authorization_expired": "Testing approval expired before execution",
    "authorization_revoked": "Testing approval was revoked",
    "authorization_unverified": "Testing approval could not be confirmed because the database was unreachable; the action stopped without treating the approval as revoked",
    "authentication_uncertain": "Credential authority could not be confirmed; review the identity and approval before starting new work",
    "authentication_required": (
        "The target refused the unauthenticated requests (401/403 or a redirect to sign-in), "
        "so those candidates were not tested; to verify them, the scan needs a credential "
        "profile whose allowed capabilities include these checks: attach one, or add the "
        "checks to the attached profile (active verifiers need approved elevation)"
    ),
    "target_refused": (
        "The target refused the verifier's requests (403) without asking for credentials, for "
        "example a firewall or an access rule, so those candidates could not be verified"
    ),
    "target_unavailable": (
        "The target did not serve the page a proof tests: it answered unavailable, rate-limited "
        "or timed out (HTTP 408, 429, 502-504), did not answer, or answered every request with "
        "no such page or a server error, so those candidates were neither proven nor ruled out"
    ),
    "insufficient_budget_for_stage": (
        "A continuation could not fund a single verification stage, so its candidates were "
        "left unverified"
    ),
    "scope_invalid": "Target scope no longer matched the approved scope",
    "cancelled": "The scan was cancelled",
    "timed_out": "The action, or one of its attempts, reached its wall-clock time limit",
    "scan_time_limit": (
        "The scan reached its time limit (max_duration_seconds); the action was stopped or "
        "never started, and findings confirmed before the stop are kept"
    ),
    "http_request_budget_exhausted": (
        "The action used up its HTTP request allowance before it finished"
    ),
    "state_changing_budget_exhausted": (
        "The action used up its state-changing request allowance before it finished"
    ),
    "process_killed": (
        "A tool process was killed by the system (for example, out of memory) before it "
        "finished; output it wrote before that is kept"
    ),
    "adapter_failed": "The capability adapter failed",
    "parser_failed": "The capability output could not be parsed safely",
    "output_truncated": "The bounded output limit was reached",
    "crawler_memory_bound_exceeded": (
        "The crawler reached its memory ceiling (SHAKERSCAN_CRAWLER_MEMORY_LIMIT_MB) and was "
        "stopped; what it found before that is kept"
    ),
    "manifest_unavailable": "Required immutable work was unavailable",
    "unsupported_output_schema": "The worker returned an unsupported result format",
    "not_applicable": "The capability did not apply to this target",
    "nuclei_selection_empty": "The scan's template policy left no template to run",
    "prerequisite_unavailable": (
        "A step was skipped because something it needs was missing, such as a reachable "
        "origin or an authenticated session"
    ),
    "source_not_published": "An optional discovery source was not published by the target",
    "declared_out_of_scope": "The target's API description declares its routes on another origin (a different host, port or scheme), outside this scan's scope",
    "declared_partly_out_of_scope": "Some routes in the target's API description are declared only on another origin (a different host, port or scheme); the rest were ingested",
    "slow_endpoints": (
        "Some endpoints answered too slowly to finish their checks (the passive templates, "
        "or an exposure probe) inside the batch's time allowance, even on a retry sized for a "
        "slow endpoint; each is named in the family coverage"
    ),
    "no_families_selected": (
        "The scan policy selected no check family, so only the baseline probes ran"
    ),
    "application_surface_not_examined": (
        "No selected check family examines the application itself; the selected families "
        "only probe fixed, well-known locations"
    ),
    "single_page_read_only": (
        "This scan was restricted by policy.page_path to a single anonymous GET without "
        "discovery, redirects, TLS/DNS baseline checks, or check families"
    ),
    "active_verifier_zero_attempts": "An active verifier had candidates but made no bounded attempt",
    "unproven_critical_high": "High or critical candidates still require deterministic proof",
    "report_grade_unreliable": "The final report marked the grade as provisional",
    "scan_in_progress": "Required actions are still running",
    "missing_terminal_result": "A required capability has no terminal result",
    "parallel_child_incomplete": "At least one parallel shard completed with partial coverage",
    "no_injection_candidates": "Selected injection families had no candidate to test",
    "selected_family_no_candidates": (
        "A selected check family had no candidate to test on the discovered surface; its "
        "family coverage says which"
    ),
    "discovery_failed": (
        "A surface discovery step failed, so what the application exposes was never fully "
        "examined"
    ),
    "discovery_truncated": (
        "Surface discovery was cut short by its budget, so part of the application was "
        "never examined"
    ),
}


def _json(value: Any) -> Any:
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (json.JSONDecodeError, TypeError):
            return value
    return value


def _object(value: Any) -> dict[str, Any]:
    decoded = _json(value)
    return dict(decoded) if isinstance(decoded, Mapping) else {}


def _array(value: Any) -> list[Any]:
    decoded = _json(value)
    return list(decoded) if isinstance(decoded, (list, tuple)) else []


def _text(value: Any, *, maximum: int = 200) -> str | None:
    normalized = str(value or "").strip()
    return normalized[:maximum] if normalized else None


def _timestamp(value: Any) -> str | None:
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return _text(value, maximum=80)


def _integer(value: Any, default: int = 0) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return default


def _budget(value: Any) -> dict[str, int]:
    result: dict[str, int] = {}
    for raw_name, raw_amount in _object(value).items():
        name = str(raw_name or "").strip()
        if not name:
            continue
        try:
            amount = int(raw_amount)
        except (TypeError, ValueError):
            continue
        if amount >= 0:
            result[name] = amount
    return {name: result[name] for name in sorted(result)}


def _scan_budget_limits(value: Any) -> dict[str, int]:
    raw = _object(value)
    limits = _budget(raw)
    for source, target in _SCAN_BUDGET_FIELDS.items():
        if source in raw:
            limits[target] = _integer(raw[source])
    return {
        name: limits[name]
        for name in sorted(set(limits) & set(_SCAN_BUDGET_FIELDS.values()))
    }


def _budget_difference(
    left: Mapping[str, int], right: Mapping[str, int],
) -> dict[str, int]:
    names = set(left) | set(right)
    return {
        name: max(0, int(left.get(name, 0)) - int(right.get(name, 0)))
        for name in sorted(names)
        if int(left.get(name, 0)) - int(right.get(name, 0)) > 0
    }


def _label(value: Any) -> str:
    raw = str(value or "Action").replace(".", " ").replace("_", " ")
    aliases = {"tls": "TLS", "dns": "DNS", "http": "HTTP", "xss": "XSS", "sqli": "SQLi"}
    return " ".join(
        aliases.get(part.lower(), part.capitalize()) for part in raw.split() if part
    )


def _reason_label(value: Any) -> str | None:
    reason = _text(value, maximum=100)
    if reason is None:
        return None
    return _REASON_LABELS.get(reason, _label(reason))


def _observation_projection(
    value: Any, *, scan_id: str, occurrence_id: str,
) -> dict[str, Any] | None:
    manifest = _object(value)
    manifest_id = _text(
        manifest.get("manifest_id") or manifest.get("id"), maximum=80,
    )
    if not manifest and not manifest_id:
        return None
    return {
        "manifest_id": manifest_id,
        "count": _integer(manifest.get("count") or manifest.get("observation_count")),
        "size_bytes": _integer(manifest.get("size_bytes")),
        "sha256": _text(
            manifest.get("sha256") or manifest.get("content_sha256"), maximum=64,
        ),
        "manifest_digest": _text(manifest.get("manifest_digest"), maximum=64),
        "href": f"/scans/{scan_id}/actions#{occurrence_id}",
    }


def _occurrence_id(
    row: Mapping[str, Any], *, default_scan_id: str, action_id: str,
) -> str:
    supplied = str(row.get("occurrence_id") or "").strip().lower()
    if len(supplied) == 64 and all(char in "0123456789abcdef" for char in supplied):
        return supplied
    return parallel_action_occurrence_id(action_owner(row) or default_scan_id, action_id)


def _extends(row: Mapping[str, Any]) -> str | None:
    return _text(row.get("extends") or _object(row.get("capability_args")).get("extends"), maximum=128)


def _receipt_projection(value: Any, row: Mapping[str, Any]) -> dict[str, Any] | None:
    receipt = _object(value)
    receipt_id = _text(receipt.get("receipt_id") or row.get("receipt_id"), maximum=80)
    receipt_hash = _text(receipt.get("receipt_hash") or row.get("receipt_hash"), maximum=64)
    if receipt_id is None and receipt_hash is None:
        return None
    execution = _object(receipt.get("redacted_execution"))
    raw_provenance = _object(execution.get("provenance"))
    provenance_keys = (
        "source_revision", "build_fingerprint", "image_digest", "binary_path",
        "binary_version", "binary_sha256", "adapter_version", "parser_version",
        "template_manifest_digest", "wordlist_manifest_digest", "accounting_mode",
    )
    provenance = {
        key: _text(raw_provenance.get(key), maximum=300)
        for key in provenance_keys if _text(raw_provenance.get(key), maximum=300)
    }
    projection = {
        "receipt_id": receipt_id,
        "receipt_hash": receipt_hash,
        "started_at": _timestamp(receipt.get("started_at") or row.get("started_at")),
        "finished_at": _timestamp(receipt.get("finished_at") or row.get("finished_at")),
        "parser_version": _text(receipt.get("parser_version"), maximum=200),
        "provenance": provenance,
    }
    # Name the failure class. Without this an operator saw "The capability adapter failed"
    # and nothing else, while the cause sat in receipt_json->errors in the database. Only the
    # normalised class travels -- never the tool's own sentence, which can carry the target
    # URL, a token or response text.
    errors = receipt.get("errors")
    errors = errors if isinstance(errors, (list, tuple)) else ()
    started = execution.get("execution_started")
    error_class = action_diagnostic_error_class(
        status=row.get("status"), reason=row.get("reason_code"),
        execution_started=started, errors=errors,
    )
    if error_class != "none":
        counts = {
            key: value for key in (
                "attempted_count", "unattempted_count", "unexamined_count", "recovered_count",
            )
            if isinstance(value := execution.get(key), int) and not isinstance(value, bool)
        }
        projection["diagnostic"] = {
            "error_class": error_class,
            "error_count": len(errors),
            **({"execution_started": started} if isinstance(started, bool) else {}),
            **counts,
        }
    return projection


def _work_manifests(execution: Mapping[str, Any]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for raw in _array(execution.get("work_manifests")):
        item = _object(raw)
        kind = _text(item.get("kind"), maximum=40)
        manifest_id = _text(item.get("manifest_id"), maximum=80)
        digest = _text(item.get("manifest_digest"), maximum=64)
        if not kind or not manifest_id or not digest:
            continue
        result.append({
            "kind": kind,
            "manifest_id": manifest_id,
            "manifest_digest": digest,
            "entry_count": _integer(item.get("entry_count")),
            "status": _text(item.get("status"), maximum=40) or "unknown",
        })
    result.sort(key=lambda item: (item["kind"], item["manifest_id"]))
    return result


_INJECTION_FAMILIES = ("xss", "sqli")
_INJECTION_GAP_MESSAGES = {
    "state_changing_http_not_authorized": (
        "No injection candidates were built: {withheld} endpoint(s) accept a request body, and "
        "testing a body needs a state-changing request. Enable allow_state_changing_http with a "
        "target-bound approval receipt to test JSON-body APIs."
    ),
    "path_operation_not_supported": (
        "No injection candidates were built: the parameterized routes found are non-GET "
        "operations with templated path segments, which the path verifier cannot test."
    ),
    "endpoint_manifest_partial": (
        "No injection candidates were built from a discovery that did not complete, so "
        "parameterized routes may have been missed."
    ),
    "candidate_limit_reached": "No injection candidates were kept within the candidate limit.",
    "no_query_or_path_surface": (
        "No injection candidates were built: no discovered route carried a query parameter or "
        "a numeric or UUID path segment. Request bodies are tested only with "
        "allow_state_changing_http and a target-bound approval receipt."
    ),
    "no_injectable_surface": (
        "No injection candidates were built: no discovered route carried a query parameter, a "
        "numeric or UUID path segment, or a request body."
    ),
}


def injection_candidate_gap(
    *,
    scan_policy: Mapping[str, Any] | None,
    candidate_manifests: Sequence[Mapping[str, Any]],
    withheld_body_endpoints: int | None,
) -> dict[str, Any] | None:
    """Why selected XSS/SQLi families had nothing to test, or None when they did.

    A scan whose candidate manifest is empty never plans an injection verifier, so the
    explanation used to omit the stage silently. ``candidate_manifests`` are the executed
    candidate manifests (entry_count, status, reason_code); ``withheld_body_endpoints`` is
    the count of body-bearing endpoints the policy withheld, or None when unknown.
    """
    policy = _object(scan_policy)
    selected = {str(item) for item in _array(policy.get("include_families"))}
    families = [family for family in _INJECTION_FAMILIES if family in selected]
    manifests = [
        _object(item) for item in candidate_manifests
        if str(_object(item).get("status")) != "cancelled"
    ]
    if not families or not manifests:
        return None
    if sum(_integer(item.get("entry_count")) for item in manifests) > 0:
        return None
    allowed = bool(policy.get("allow_state_changing_http"))
    withheld = (
        0 if allowed
        else None if withheld_body_endpoints is None
        else max(0, _integer(withheld_body_endpoints))
    )
    manifest_reasons = sorted({
        str(item.get("reason_code")) for item in manifests
        if item.get("reason_code") and str(item.get("reason_code")) in _INJECTION_GAP_MESSAGES
    })
    cause = (
        "state_changing_http_not_authorized" if withheld
        else manifest_reasons[0] if manifest_reasons
        else "no_injectable_surface" if allowed
        # Unknown or zero withheld bodies: claim only what holds either way.
        else "no_query_or_path_surface"
    )
    return {
        "reason_code": "no_injection_candidates",
        "families": families,
        "cause": cause,
        "withheld_body_endpoints": withheld,
        "allow_state_changing_http": allowed,
        "message": _INJECTION_GAP_MESSAGES[cause].format(withheld=withheld),
    }


def build_scan_execution_explanation(
    *,
    scan_id: str,
    scan_status: str,
    plan_payload: Mapping[str, Any] | None,
    action_rows: Sequence[Mapping[str, Any]],
    report: Mapping[str, Any] | None = None,
    plan_revision: Mapping[str, Any] | None = None,
    plan_budget_limits: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Merge immutable plan, durable action index, and final report metadata.

    Capability arguments, observation bodies, private object keys, credentials,
    lease tokens, and raw receipts are intentionally absent from this projection.
    """
    plan = _object(plan_payload)
    report_payload = _object(report)
    report_execution = _object(report_payload.get("canonical_action_execution"))
    parallel_execution = _object(
        _object(report_payload.get("parallel")).get("canonical_action_execution")
    )
    parallel_actions = _array(parallel_execution.get("actions"))
    execution = parallel_execution if parallel_actions else report_execution
    raw_revision = _object(
        plan_revision or report_execution.get("plan_revision")
        or execution.get("plan_revision")
    )
    public_revision = {
        "schema_version": _text(raw_revision.get("schema_version"), maximum=80),
        "revision": _integer(raw_revision.get("revision")),
        "plan_digest": _text(raw_revision.get("plan_digest"), maximum=64),
        "parent_plan_digest": _text(
            raw_revision.get("parent_plan_digest"), maximum=64,
        ) or None,
        "continuation_allocation_digest": _text(
            raw_revision.get("continuation_allocation_digest"), maximum=64,
        ) or None,
        "discovery_result_digest": _text(
            raw_revision.get("discovery_result_digest"), maximum=64,
        ) or None,
        "work_manifest_references": _work_manifests({
            "work_manifests": raw_revision.get("work_manifest_references") or [],
        }),
        "continuation_plan_digest": _text(
            raw_revision.get("continuation_plan_digest"), maximum=64,
        ) or None,
        "revision_digest": _text(
            raw_revision.get("revision_digest"), maximum=64,
        ) or None,
    } if raw_revision else {}
    report_actions: dict[str, dict[str, Any]] = {}
    for item in (_object(raw) for raw in _array(execution.get("actions"))):
        action_id = str(item.get("action_id") or "")
        if action_id:
            report_actions[_occurrence_id(
                item, default_scan_id=scan_id, action_id=action_id,
            )] = item
    finalization = _object(
        execution.get("finalization_action")
        or report_execution.get("finalization_action")
    )
    if finalization.get("action_id"):
        final_action_id = str(finalization["action_id"])
        report_actions.setdefault(
            _occurrence_id(
                finalization,
                default_scan_id=scan_id,
                action_id=final_action_id,
            ),
            finalization,
        )
    indexed = {
        str(row.get("action_id")): dict(row)
        for row in action_rows if row.get("action_id")
    }
    indexed_occurrences = {
        _occurrence_id(
            row,
            default_scan_id=scan_id,
            action_id=str(row.get("action_id") or ""),
        ): dict(row)
        for row in action_rows if row.get("action_id")
    }
    planned = [
        _object(raw) for raw in _array(plan.get("actions"))
        if _object(raw).get("action_id")
    ]
    if parallel_actions:
        parent_actions = {
            str(item.get("action_id")): item for item in planned
            if item.get("action_id")
        }
        planned = []
        for ordinal, raw in enumerate(parallel_actions):
            terminal = _object(raw)
            action_id = str(terminal.get("action_id") or "")
            if not action_id:
                continue
            parent_action = parent_actions.get(action_id, {})
            planned.append({
                **parent_action,
                "action_id": action_id,
                "occurrence_id": _occurrence_id(
                    terminal,
                    default_scan_id=scan_id,
                    action_id=action_id,
                ),
                "ordinal": ordinal,
                "stage": terminal.get("stage") or parent_action.get("stage"),
                "capability_name": (
                    terminal.get("capability_name")
                    or parent_action.get("capability_name")
                ),
                "required": bool(
                    terminal.get("required", parent_action.get("required", False))
                ),
                "supporting": bool(
                    terminal.get("supporting", parent_action.get("supporting", False))
                ),
                "requested_budget": (
                    parent_action.get("requested_budget")
                    or terminal.get("budget_reserved")
                ),
                "admission_status": terminal.get("status") or "planned",
            })
        if finalization.get("action_id"):
            final_action_id = str(finalization["action_id"])
            parent_finalizer = parent_actions.get(final_action_id, {})
            planned.append({
                **parent_finalizer,
                "action_id": final_action_id,
                "occurrence_id": _occurrence_id(
                    finalization,
                    default_scan_id=scan_id,
                    action_id=final_action_id,
                ),
                "ordinal": len(planned),
                "stage": parent_finalizer.get("stage") or "finalize_evidence",
                "capability_name": (
                    parent_finalizer.get("capability_name") or "scan.finalize"
                ),
                "required": True,
                "supporting": False,
                "admission_status": finalization.get("status") or "planned",
            })
    elif planned:
        # Some runtime rounds are present only in the ledger or the terminal
        # report. Include connected extensions without admitting unrelated rows.
        known = {item["action_id"] for item in planned}
        extra = {}
        for item in (*report_actions.values(), *indexed.values()):
            name = item["action_id"]
            if name not in known and _extends(item):
                extra[name] = item
        while extra:
            linked = [name for name, item in extra.items() if _extends(item) in known]
            if not linked:
                break
            for name in linked:
                planned.append(extra.pop(name))
                known.add(name)
    if not planned:
        planned = [
            {**row, "ordinal": row.get("ordinal", index)}
            for index, row in enumerate(sorted(
                indexed.values(), key=lambda item: _integer(item.get("ordinal")),
            ))
        ]

    actions: list[dict[str, Any]] = []
    owners = {}
    parity_ok = True
    for fallback_ordinal, raw_plan in enumerate(planned):
        action_id = str(raw_plan.get("action_id") or "")
        occurrence_id = _occurrence_id(
            raw_plan,
            default_scan_id=scan_id,
            action_id=action_id,
        )
        row = (
            indexed_occurrences.get(occurrence_id, {})
            if parallel_actions else indexed.get(action_id, {})
        )
        terminal = report_actions.get(occurrence_id, {})
        owners[occurrence_id] = action_owner(terminal) if parallel_actions else scan_id
        plan_status = _text(raw_plan.get("admission_status"), maximum=40) or "planned"
        row_status = _text(row.get("status"), maximum=40)
        report_status = _text(terminal.get("status"), maximum=40)
        status = (
            report_status
            if report_status in _TERMINAL and row_status not in _TERMINAL
            else row_status or report_status or plan_status
        )
        if row and terminal:
            if row_status in _TERMINAL and report_status in _TERMINAL and row_status != report_status:
                parity_ok = False
        if report_status in _TERMINAL:
            # The terminal receipt supersedes placeholder/admission reasons.  A
            # successful child action must not inherit a stale parent-plan gap.
            reason = _text(terminal.get("reason_code"), maximum=100)
        else:
            reason = (
                _text(row.get("reason_code"), maximum=100)
                or _text(raw_plan.get("reason_code"), maximum=100)
            )
        placement = _object(raw_plan.get("placement") or row.get("placement_json"))
        result_payload = _object(row.get("result_json"))
        observation = (
            _observation_projection(
                terminal.get("observation_manifest")
                or result_payload.get("observation_manifest_ref"),
                scan_id=scan_id,
                occurrence_id=occurrence_id,
            )
            or (
                {
                    "manifest_id": _text(row.get("observation_manifest_id"), maximum=80),
                    "count": 0,
                    "size_bytes": 0,
                    "sha256": None,
                    "manifest_digest": None,
                    "href": f"/scans/{scan_id}/actions#{occurrence_id}",
                }
                if row.get("observation_manifest_id") else None
            )
        )
        allocated = _budget(
            raw_plan.get("requested_budget") or row.get("requested_budget")
        )
        reservation_status = _text(row.get("reservation_status"), maximum=40)
        reservation_reserved = (
            _budget(row.get("reservation_requested"))
            if bool(row.get("reservation_hold_applied")) else {}
        )
        reserved = _budget(
            terminal.get("budget_reserved")
            or result_payload.get("budget_reserved")
            or reservation_reserved
        )
        consumed = _budget(
            terminal.get("budget_consumed")
            or result_payload.get("budget_consumed")
            or row.get("reservation_actual")
        )
        uncertain = reserved if bool(row.get("execution_uncertain")) else {}
        terminal_status = (status or "") in _TERMINAL
        released = (
            _budget_difference(reserved, consumed)
            if terminal_status and not uncertain else {}
        )
        capability = str(
            raw_plan.get("capability_name") or row.get("capability_name") or "unknown"
        )
        extends = _extends(raw_plan) or _extends(terminal) or _extends(row)
        action = {
            "action_id": action_id,
            "occurrence_id": occurrence_id,
            "label": _label(action_id),
            "ordinal": _integer(raw_plan.get("ordinal"), fallback_ordinal),
            "stage": _text(raw_plan.get("stage") or row.get("stage"), maximum=128) or "unknown",
            "capability_name": capability,
            "capability_label": _label(capability),
            "output_schema": _text(
                raw_plan.get("output_schema") or row.get("output_schema"),
                maximum=200,
            ),
            "required": bool(raw_plan.get("required", row.get("required", False))),
            "supporting": bool(raw_plan.get("supporting", row.get("supporting", False))),
            "status": status or "missing",
            "reason_code": reason,
            "reason": _reason_label(reason),
            "dependencies": [
                str(item) for item in _array(
                    raw_plan.get("dependencies") or row.get("dependencies_json")
                )[:64]
            ],
            "placement": {
                "eligible_backends": [
                    str(item) for item in _array(placement.get("eligible_backends"))[:8]
                ],
                "backend": _text(row.get("backend_name"), maximum=80),
                "worker_id": _text(row.get("worker_id"), maximum=200),
                "attempt": _integer(row.get("attempt")),
            },
            "budget": {
                "allocated": allocated,
                "reserved": reserved,
                "consumed": consumed,
                "released": released,
                "uncertain": uncertain,
                "reservation_status": reservation_status,
            },
            "observation": observation,
            "receipt": _receipt_projection(
                terminal.get("receipt") or row.get("receipt_json"), row,
            ),
            "result_digest": _text(row.get("result_digest"), maximum=64),
            "action_digest": _text(
                raw_plan.get("action_digest") or row.get("action_digest"), maximum=64,
            ),
            # A verifier slice carried into a later round names the slice it extends.
            **({"extends": extends} if extends else {}),
        }
        actions.append(action)
    actions.sort(key=lambda item: (item["ordinal"], item["occurrence_id"]))

    stage_order: list[str] = []
    for action in actions:
        if action["stage"] not in stage_order:
            stage_order.append(action["stage"])
    stages: list[dict[str, Any]] = []
    scan_is_terminal = str(scan_status or "").strip().lower() in {
        "completed", "failed", "cancelled",
    }
    for index, stage in enumerate(stage_order):
        rows = [item for item in actions if item["stage"] == stage]
        counts = Counter(str(item["status"]) for item in rows)
        if any(status in counts for status in ("failed", "blocked")):
            status = "failed"
        elif "cancelled" in counts:
            status = "cancelled"
        elif any(status in counts for status in ("running", "leased")):
            status = "running"
        elif "planned" in counts or "missing" in counts:
            observed = sum(
                amount for action_status, amount in counts.items()
                if action_status not in {"planned", "missing"}
            )
            status = (
                "partial" if scan_is_terminal and observed > 0
                else "not_run" if scan_is_terminal
                else "pending"
            )
        elif any(status in counts for status in ("partial", "timed_out")):
            status = "partial"
        elif "skipped" in counts:
            status = "complete_with_gaps"
        elif rows and all(item["status"] in _TERMINAL for item in rows):
            status = "complete"
        else:
            status = "not_run" if scan_is_terminal else "pending"
        stages.append({
            "index": index,
            "stage": stage,
            "label": _label(stage),
            "status": status,
            "action_count": len(rows),
            "status_counts": dict(sorted(counts.items())),
        })

    # Keep child identity private. Only the aggregation pass needs it.
    capability_rows = [
        {**item, "scan_id": owners[item["occurrence_id"]]}
        for item in actions if item["action_id"] != "finalize.report"
    ]
    grouped: list[dict[str, Any]] = []
    for name in sorted({str(item["capability_name"]) for item in capability_rows}):
        rows = [item for item in capability_rows if item["capability_name"] == name]
        counts = Counter(str(item["status"]) for item in rows)
        grouped.append({
            "capability_name": name,
            "label": _label(name),
            "action_count": len(rows),
            "required_action_count": sum(1 for item in rows if item["required"]),
            "status_counts": dict(sorted(counts.items())),
            "reserved_budget": _sum_budgets(
                item["budget"]["reserved"] for item in rows
            ),
            "consumed_budget": _sum_budgets(
                item["budget"]["consumed"] for item in rows
            ),
            "observation_count": sum(
                _integer((item.get("observation") or {}).get("count")) for item in rows
            ),
        })

    counts = Counter(str(item["status"]) for item in capability_rows)
    required_rows = [item for item in capability_rows if item["required"]]
    # A slice carried into a later round is decided by its extension's outcome -- the newest
    # one when a SQLi extension was itself extended.
    effective_row = Continuations(capability_rows).effective

    # Skipped as not applicable is a settled "nothing to do", as the report and the parallel
    # merge count it: a required verifier with no candidate on this surface left no work undone.
    required_incomplete = [
        effective for effective in (effective_row(item) for item in required_rows)
        if effective["status"] not in _SUCCESS
        and not (effective["status"] == "skipped" and effective.get("reason_code") == "not_applicable")
    ]
    work_manifests = _work_manifests(
        report_execution if parallel_actions else execution
    )
    candidate_count = sum(
        item["entry_count"] for item in work_manifests
        if item["kind"] == "candidate" and item["status"] != "cancelled"
    )
    # The report's own predicate: a separate copy here named a shorter verifier set, so the page
    # and the stored report listed different zero-attempt actions.
    zero_attempt_verifiers = [
        item for item in capability_rows
        if active_verifier_attempted_nothing(
            item["capability_name"], item["status"], item["budget"]["consumed"], candidate_count,
        )
    ]
    report_coverage = (
        summarize_parallel_action_coverage(
            parallel_execution,
            additional_reliability_reasons=_array(
                _object(_object(report_payload.get("coverage")).get("grade_reliability"))
                .get("reasons")
            ),
        )
        if parallel_actions
        else _object(report_payload.get("coverage"))
    )
    report_reliability = _object(report_coverage.get("grade_reliability"))
    scan_terminal = str(scan_status) in {"completed", "failed", "cancelled"}
    required_nonterminal = [
        item for item in required_incomplete if item["status"] not in _TERMINAL
    ]
    reliability_reasons = sorted({
        (
            "scan_in_progress"
            if item["status"] not in _TERMINAL and not scan_terminal
            else str(item.get("reason_code") or "missing_terminal_result")
        )
        for item in required_incomplete
    } | ({"active_verifier_zero_attempts"} if zero_attempt_verifiers else set()) | {
        str(item)[:100]
        for item in _array(report_reliability.get("reasons"))
        if str(item).strip()
    })
    coverage_status = _text(report_coverage.get("status"), maximum=40)
    if not coverage_status:
        if str(scan_status) == "cancelled" or counts.get("cancelled"):
            coverage_status = "cancelled"
        elif counts.get("failed") or counts.get("blocked"):
            coverage_status = "failed"
        elif required_nonterminal and not scan_terminal:
            coverage_status = "in_progress"
        elif required_incomplete or zero_attempt_verifiers:
            coverage_status = "partial"
        elif any(item["status"] not in _TERMINAL for item in capability_rows):
            coverage_status = "in_progress"
        else:
            coverage_status = "complete"
    report_declares_unreliable = report_reliability.get("reliable") is False
    if report_declares_unreliable and not reliability_reasons:
        # The finalizer is authoritative. Historical reports did not always
        # persist a specific reason, so keep those fail-closed too.
        reliability_reasons = ["report_grade_unreliable"]
    grade_reliable = (
        not report_declares_unreliable
        and not reliability_reasons
        and coverage_status == "complete"
    )
    optional_gaps = [
        {
            "action_id": item["action_id"],
            "occurrence_id": item["occurrence_id"],
            "capability_name": item["capability_name"],
            "status": item["status"],
            "reason_code": item["reason_code"],
            "reason": item["reason"],
        }
        for item in capability_rows
        if not item["required"] and item["status"] != "success"
        # A slice its continuation finished left no gap; its own outcome stays on its action row.
        and effective_row(item)["status"] != "success"
    ]
    capability_coverage = {
        "total": len(capability_rows),
        "required": len(required_rows),
        "completed": counts.get("success", 0),
        "partial": counts.get("partial", 0) + counts.get("timed_out", 0),
        "blocked": counts.get("blocked", 0),
        "failed": counts.get("failed", 0),
        "skipped": counts.get("skipped", 0),
        "cancelled": counts.get("cancelled", 0),
        "pending": sum(
            counts.get(status, 0) for status in ("planned", "leased", "running", "missing")
        ),
        "actions": [{
            "action_id": item["action_id"],
            "capability_name": item["capability_name"],
            "required": item["required"],
            "status": item["status"],
            "reason_code": item["reason_code"],
            # The newest action that continued this one, and how that one ended.
            **({
                "continued_by": effective_row(item)["action_id"],
                "continued_status": effective_row(item)["status"],
            } if effective_row(item)["action_id"] != item["action_id"] else {}),
        } for item in capability_rows],
    }
    selected_backends = sorted({
        str(item["placement"]["backend"])
        for item in actions if item["placement"]["backend"]
    })
    plan_digest = _text(
        plan.get("plan_digest") or execution.get("plan_digest"), maximum=64,
    )
    transport_parity = {
        "contract": "identical_canonical_action_graph/v1",
        "consistent": parity_ok,
        "selected_backends": selected_backends,
        "local_eligible": all(
            not item["placement"]["eligible_backends"]
            or "local" in item["placement"]["eligible_backends"]
            for item in actions
        ),
        "broker_eligible": all(
            not item["placement"]["eligible_backends"]
            or "broker" in item["placement"]["eligible_backends"]
            for item in actions
        ),
    }
    allocated_budget = _sum_budgets(
        item["budget"]["allocated"] for item in actions
    )
    reserved_budget = _sum_budgets(
        item["budget"]["reserved"] for item in actions
    )
    consumed_budget = _sum_budgets(
        item["budget"]["consumed"] for item in actions
    )
    released_budget = _sum_budgets(
        item["budget"]["released"] for item in actions
    )
    uncertain_budget = _sum_budgets(
        item["budget"]["uncertain"] for item in actions
    )
    limit_budget = _scan_budget_limits(plan_budget_limits)
    if not limit_budget:
        limit_budget = dict(allocated_budget)
    budget_summary = {
        "limit": limit_budget,
        "allocated": allocated_budget,
        "reserved": reserved_budget,
        "consumed": consumed_budget,
        "released": released_budget,
        "uncertain": uncertain_budget,
        "unallocated": _budget_difference(limit_budget, allocated_budget),
    }
    return {
        "schema_version": EXPLANATION_SCHEMA,
        "scan_id": str(scan_id),
        "scan_status": str(scan_status or "unknown"),
        "plan_digest": plan_digest,
        "plan_revision": public_revision,
        "execution_plan_digest": _text(
            plan.get("execution_plan_digest") or execution.get("execution_plan_digest"),
            maximum=64,
        ),
        "target_binding_digest": _text(
            plan.get("target_binding_digest") or execution.get("target_binding_digest"),
            maximum=64,
        ),
        "stage_timeline": stages,
        "actions": actions,
        "capabilities": grouped,
        "budget": budget_summary,
        "coverage": {
            "status": coverage_status,
            "capability_coverage": capability_coverage,
            "plan_accounting": plan_accounting(scan_id, plan, capability_rows),
            "assessment_summary": assessment_summary(
                _object(report_payload.get("result")),
                (effective_row(item) for item in required_rows),
                terminal=scan_terminal,
            ),
            "grade_reliability": {
                "reliable": grade_reliable,
                "reasons": reliability_reasons,
                "reason_labels": [_reason_label(item) for item in reliability_reasons],
                "warning": (
                    None
                    if grade_reliable
                    else (
                        "The grade will be finalized after required actions finish."
                        if coverage_status == "in_progress"
                        else (
                            "The grade is provisional because required coverage did not complete cleanly."
                            if coverage_status != "complete"
                            else "The grade is provisional until the listed verification conditions are resolved."
                        )
                    )
                ),
            },
            "optional_gaps": optional_gaps,
            "active_zero_attempt_actions": [
                item["action_id"] for item in zero_attempt_verifiers
            ],
            "family_coverage": [
                dict(item) for item in _array(report_coverage.get("family_coverage"))
                if isinstance(item, Mapping)
            ],
            "selected_family_gaps": [
                str(item) for item in _array(report_coverage.get("selected_family_gaps"))
            ],
            "work_manifests": work_manifests,
            # Filled by the read path, which can load the executed manifests; None when unknown.
            "injection_candidates": None,
        },
        "transport_parity": transport_parity,
    }


def _sum_budgets(values: Sequence[Mapping[str, int]] | Any) -> dict[str, int]:
    totals: Counter[str] = Counter()
    for value in values:
        for name, amount in dict(value).items():
            totals[str(name)] += max(0, int(amount))
    return {name: totals[name] for name in sorted(totals)}


def action_list_response(explanation: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": ACTION_LIST_SCHEMA,
        "scan_id": explanation.get("scan_id"),
        "plan_digest": explanation.get("plan_digest"),
        "plan_revision": dict(explanation.get("plan_revision") or {}),
        "stage_timeline": list(explanation.get("stage_timeline") or []),
        "actions": list(explanation.get("actions") or []),
        "budget": dict(explanation.get("budget") or {}),
        "transport_parity": dict(explanation.get("transport_parity") or {}),
    }


def capability_list_response(explanation: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": CAPABILITY_LIST_SCHEMA,
        "scan_id": explanation.get("scan_id"),
        "plan_digest": explanation.get("plan_digest"),
        "plan_revision": dict(explanation.get("plan_revision") or {}),
        "capabilities": list(explanation.get("capabilities") or []),
        "budget": dict(explanation.get("budget") or {}),
        "capability_coverage": dict(
            _object(explanation.get("coverage")).get("capability_coverage") or {}
        ),
    }


def coverage_response(explanation: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": COVERAGE_SCHEMA,
        "scan_id": explanation.get("scan_id"),
        "plan_digest": explanation.get("plan_digest"),
        "plan_revision": dict(explanation.get("plan_revision") or {}),
        "budget": dict(explanation.get("budget") or {}),
        **dict(explanation.get("coverage") or {}),
        "transport_parity": dict(explanation.get("transport_parity") or {}),
        "authentication_assurance": dict(explanation.get("authentication_assurance") or {}),
    }
