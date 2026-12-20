"""Content-free, user-facing activity events for canonical Scan actions."""

from __future__ import annotations

import re
from typing import Any, Mapping, Sequence

from .action_plan import ScanAction, ScanActionPlan
from .capability_result import CapabilityResultReference


_ACRONYMS = {
    "api": "API",
    "dns": "DNS",
    "http": "HTTP",
    "sqli": "SQLi",
    "tls": "TLS",
    "xss": "XSS",
}


_CHARGE_BASES = frozenset({
    "wire_count", "rate_time_bound", "process_upper_bound", "observed_minimum", "reservation",
})


def _action_label(action_id: str) -> str:
    tokens = str(action_id or "Action").replace("_", ".").split(".")
    return " ".join(
        _ACRONYMS.get(token.lower(), token.capitalize())
        for token in tokens
        if token
    ) or "Action"


class ScanActivity:
    """Track one plan's completed actions independently of parallel start order."""

    def __init__(self, plan: ScanActionPlan, start: int, end: int) -> None:
        self.plan = plan
        self.start = start
        self.end = end
        self.running: dict[str, None] = {}
        self.completed: set[str] = set()

    def record(self, action: ScanAction, event: str, result: CapabilityResultReference | None) -> dict[str, Any]:
        next_completed = (
            len(self.completed)
            if event == "running"
            else len(self.completed | {action.action_id})
        )
        activity = scan_action_activity_event(
            plan=self.plan, action=action, event=event, result=result,
            progress_start=self.start, progress_end=self.end, completed_count=next_completed,
        )
        if event == "running":
            self.running[action.action_id] = None
        else:
            self.running.pop(action.action_id, None)
            self.completed.add(action.action_id)
        # The log describes this transition. The live phase describes work still underway.
        if self.running:
            activity["phase"] = next(reversed(self.running))
        return activity


def scan_action_activity_event(
    *,
    plan: ScanActionPlan,
    action: ScanAction,
    event: str,
    result: CapabilityResultReference | None = None,
    progress_start: int = 5,
    progress_end: int = 95,
    completed_count: int | None = None,
) -> dict[str, Any]:
    """Project an action transition into a bounded, secret-free UI event."""
    if event not in {"running", "restored", "settled"}:
        raise ValueError("unsupported Scan action activity event")
    if event == "running" and result is not None:
        raise ValueError("running Scan action activity cannot include a result")
    if event != "running" and result is None:
        raise ValueError("terminal Scan action activity requires a result")
    if not 0 <= progress_start <= progress_end <= 99:
        raise ValueError("Scan action activity progress range is invalid")
    action_ids = tuple(item.action_id for item in plan.actions)
    try:
        index = action_ids.index(action.action_id)
    except ValueError as exc:
        raise ValueError("Scan action activity is detached from its plan") from exc
    position = index if event == "running" else index + 1
    if completed_count is not None:
        position = completed_count
    span = progress_end - progress_start
    progress = round(progress_start + span * position / max(1, len(action_ids)))
    label = _action_label(action.action_id)
    if event == "running":
        line = f"[scan] Started {label} · {progress}%"
    else:
        status = result.status.value
        verb = "Restored" if event == "restored" else "Finished"
        line = f"[scan] {verb} {label} · {status} · {progress}%"
    return {
        "phase": action.action_id,
        "progress": progress,
        "line": line[:1000],
    }


# A specific cause, safe to publish: every member is a fixed token this code produces, never
# free text from a tool, so no target data can travel in it.
_DIAGNOSTIC_ERROR_CLASSES = frozenset({
    "timed_out", "timeout", "connection_limit_exceeded",
    "external_process_contract", "scanner_not_available",
    "cancelled_before_execution", "output_limit_exceeded", "output_truncated",
    "crawler_memory_bound_exceeded", "source_not_published", "declared_out_of_scope",
    "declared_partly_out_of_scope",
    # A bound HTTP request that never got a response, by cause: a certificate the client
    # would not trust is a different finding from a port nobody answers on.
    "tls_certificate_untrusted", "request_error",
    # The dimension that stopped a batch, a tool killed by a signal the worker did not
    # send, and cancellation are stated reasons, not unclassified adapter errors.
    "http_request_budget_exhausted", "state_changing_budget_exhausted",
    "process_killed", "cancelled",
    # Every endpoint was attempted; the named endpoints were too slow to finish the pack.
    "slow_endpoints",
    # The Scan's own time limit stopped the action or kept it from starting.
    "scan_time_limit",
    # A proof met a service that did not serve the page it tests (the status after the colon
    # is dropped with the rest of the token).
    "target_unavailable",
})
# Labels a batch prepends to say *that* it failed rather than *why*. They are honest answers
# only when nothing more specific follows, so the scan must look past them.
_DIAGNOSTIC_GENERIC_LABELS = frozenset({"adapter_failed", "parser_failed"})


def diagnostic_error_class(value: Any) -> str:
    """The most specific safe class in a receipt's errors.

    A batch prepends `adapter_failed` and appends the real per-attempt errors, so returning
    on the first unrecognised token classified every batch failure as
    `unclassified_adapter_error` and hid the cause: a deep scan whose `active.templates`
    actions died on the wire limiter reported nothing but that. The scan now keeps going
    past a generic label, and falls back to it only when nothing more specific is present.
    """
    errors = value if isinstance(value, (list, tuple)) else ()
    fallback: str | None = None
    for raw in errors:
        token = str(raw or "").strip().lower().split(":", 1)[0]
        token = re.sub(r"[^a-z0-9_-]+", "_", token)[:80]
        if not token:
            continue
        if token in _DIAGNOSTIC_ERROR_CLASSES or re.fullmatch(r"exit_-?[0-9]+", token):
            return token
        if fallback is None:
            fallback = token if token in _DIAGNOSTIC_GENERIC_LABELS else "unclassified_adapter_error"
    return fallback or "none"


# Outcomes decided before any adapter launched. The reason for one of these is retained in
# receipt.errors to explain the scheduler's decision, and is not an adapter error.
_NEVER_LAUNCHED_STATUSES = frozenset({"skipped", "blocked"})
_NEVER_LAUNCHED_REASONS = frozenset({
    "insufficient_plan_budget", "not_applicable", "dependency_incomplete", "dependency_failed",
})


def action_diagnostic_error_class(
    *, status: Any, reason: Any, execution_started: Any, errors: Any,
) -> str:
    """The failure class for an action, or "none" when no adapter ever ran.

    The operator log had this rule and the public receipt projection did not, so a
    `not_applicable` skip whose receipt retained ["target_is_http"] was published as
    `unclassified_adapter_error` -- an empty candidate set dressed up as a broken adapter,
    which is the confusion the diagnostic exists to remove. Both readers now share it.
    """
    if (
        str(status or "") in _NEVER_LAUNCHED_STATUSES
        and execution_started is False
        and str(reason or "") in _NEVER_LAUNCHED_REASONS
    ):
        return "none"
    return diagnostic_error_class(errors)


def scan_action_diagnostic_line(
    *,
    action: ScanAction,
    result: CapabilityResultReference,
    receipt: Mapping[str, Any] | None,
) -> str | None:
    """Render allowlisted process telemetry without target or payload content."""
    public_receipt = dict(receipt or {})
    execution = (
        dict(public_receipt.get("redacted_execution") or {})
        if isinstance(public_receipt.get("redacted_execution"), Mapping) else {}
    )
    enforcement = (
        dict(execution.get("process_enforcement") or {})
        if isinstance(execution.get("process_enforcement"), Mapping) else {}
    )
    wire = (
        dict(execution.get("wire_telemetry") or {})
        if isinstance(execution.get("wire_telemetry"), Mapping) else {}
    )
    execution_started = execution.get("execution_started")
    execution_state = (
        "started" if execution_started is True
        else "not_started" if execution_started is False
        else "unknown"
    )
    reason = result.reason_code.value if result.reason_code is not None else "none"
    error_class = action_diagnostic_error_class(
        status=result.status.value, reason=reason,
        execution_started=execution_started, errors=public_receipt.get("errors"),
    )
    label = _action_label(action.action_id)
    if not enforcement and not wire:
        if result.status.value == "success":
            return None
        accounted_http = int(result.budget_consumed.get("http_requests", 0))
        reserved_http = int(result.budget_reserved.get("http_requests", 0))
        accounted_wall = int(result.budget_consumed.get("tool_wall_seconds", 0))
        reserved_wall = int(result.budget_reserved.get("tool_wall_seconds", 0))
        return (
            f"[scan] Diagnostic {label} · outcome={result.status.value}"
            f" · reason={reason} · error={error_class}"
            f" · execution={execution_state}"
            f" · http={accounted_http}/{reserved_http} accounted/reserved"
            f" · wall={accounted_wall}s/{reserved_wall}s accounted/reserved"
        )[:1000]

    hard = (
        dict(enforcement.get("hard_budget") or {})
        if isinstance(enforcement.get("hard_budget"), Mapping) else {}
    )
    reserved_http = int(result.budget_reserved.get("http_requests", 0))
    hard_http = max(0, int(hard.get("http_requests") or reserved_http))
    exact_http = wire.get("actual_http_requests")
    observed_http = max(
        0,
        int(
            exact_http
            if isinstance(exact_http, int) and not isinstance(exact_http, bool)
            else wire.get("observed_http_requests_minimum") or 0
        ),
    )
    reserved_wall = int(result.budget_reserved.get("tool_wall_seconds", 0))
    hard_wall = max(0, int(hard.get("tool_wall_seconds") or reserved_wall))
    observed_wall = max(0, int(wire.get("wall_seconds") or 0))
    attempted_connections = max(0, int(wire.get("connections_attempted") or 0))
    opened_connections = max(0, int(wire.get("connections_opened") or 0))
    limiter = str(wire.get("limiter_status") or "unknown").strip().lower()
    if limiter not in {"within_ceiling", "failed"}:
        limiter = "unknown"
    # What the ledger was charged and what that charge rests on: a wire count, or an
    # estimate from the run's proven bound (rate x elapsed, the hard ceiling, the hold).
    basis = str(wire.get("http_charge_basis") or "").strip().lower()
    charged = (
        f" · charged={int(result.budget_consumed.get('http_requests', 0))}"
        + ("" if basis == "wire_count" else " estimated")
        + (f" ({basis})" if basis in _CHARGE_BASES else "")
        if basis else ""
    )
    return (
        f"[scan] Diagnostic {label} · outcome={result.status.value}"
        f" · reason={reason} · error={error_class}"
        f" · execution={execution_state}"
        f" · http={observed_http}/{hard_http}/{reserved_http} observed/hard/reserved"
        f"{charged}"
        f" · wall={observed_wall}s/{hard_wall}s"
        f" · connections={opened_connections}/{attempted_connections} opened/attempted"
        f" · limiter={limiter}"
    )[:1000]


def parallel_scan_activity_lines(
    *,
    shards: Sequence[Mapping[str, Any]],
    child_logs: Mapping[str, Sequence[Any]],
    limit: int,
) -> list[str]:
    """Combine child activity into one bounded parent-scan feed."""
    bounded_limit = max(1, min(1000, int(limit)))
    lines: list[str] = []
    for position, shard in enumerate(shards, start=1):
        shard_id = str(shard.get("id") or "")
        if str(shard.get("scan_role") or "") == "parallel_discovery":
            # The discovery child is not one of the numbered shards: it runs
            # before them and feeds them, so name it for what it does.
            prefix = "[Discovery]"
        else:
            try:
                index = int(shard.get("shard_index")) + 1
            except (TypeError, ValueError):
                index = position
            prefix = f"[Shard {index}]"
        raw_lines = list(child_logs.get(shard_id) or ())
        if raw_lines:
            for raw_line in raw_lines:
                text = (
                    raw_line.decode("utf-8", "replace")
                    if isinstance(raw_line, bytes)
                    else str(raw_line)
                ).strip()
                if text:
                    lines.append(f"{prefix} {text}"[:1200])
            continue
        status = re.sub(
            r"[^a-z0-9_-]+", "_",
            str(shard.get("status") or "unknown").strip().lower(),
        )[:32] or "unknown"
        phase = re.sub(
            r"[^a-z0-9_.:-]+", "_",
            str(shard.get("current_phase") or status).strip().lower(),
        )[:120] or status
        lines.append(f"{prefix} {status} · {_action_label(phase)}")
    return lines[-bounded_limit:]
