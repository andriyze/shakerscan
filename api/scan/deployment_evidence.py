"""Execution evidence shared by deployment decisions and report exports."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .coverage_rollup import DEGRADED_STATUSES


_INCOMPLETE = DEGRADED_STATUSES | {
    "auth_missing", "auth_failed", "no_untested_endpoints", "incomplete", "degraded",
    "skipped", "stopped", "error", "timeout", "canceled", "cancelling",
}


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def device_finding_blocks(finding: Mapping[str, Any]) -> bool:
    """Service policies express their effect through disposition, independently of severity."""
    disposition = str(_mapping(finding.get("evidence")).get("disposition") or "").lower()
    return disposition in {"deny", "require"} or (
        finding.get("tool") != "device_policy" and str(finding.get("severity") or "").lower() in {"critical", "high"}
    )


def execution_complete(scan: Mapping[str, Any], report: Mapping[str, Any], product: str) -> bool:
    """A terminal row alone is insufficient. Preserve legacy reports with no coverage fields."""
    if scan.get("status") != "completed" or not report or report.get("error"):
        return False
    meta = _mapping(report.get("scan_metadata"))
    # The worker can downgrade coverage from the durable action rows after building
    # the report. Older ASM rows can also retain the queue's initial coverage value.
    states = (
        scan.get("current_phase"), scan.get("coverage_status"), report.get("technical_outcome"),
        report.get("status"), meta.get("status"), _mapping(report.get("coverage")).get("status"),
    )
    if any(str(state or "").strip().lower() in _INCOMPLETE for state in states):
        return False
    if (meta.get("partial") or meta.get("degraded") or meta.get("auth_missing")
            or meta.get("authority_stop") or meta.get("timed_out")
            or meta.get("stop_reason") in ("authorization_withdrawn", "authorization_unverified")
            or meta.get("grade_reliable") is False or _mapping(report.get("result")).get("grade_reliable") is False):
        return False
    if product in {"dast", "ai_gate"}:
        findings = report.get("findings")
        if not isinstance(findings, list) or not all(isinstance(row, dict) for row in findings):
            return False
    if product in {"ai_gate", "device_posture"}:
        decision = _mapping(_mapping(report.get(product)).get("decision")).get("decision")
        if decision not in ("allow", "review", "needs_approval", "needs_review", "block"):
            return False
    if product == "ai_gate":
        ai = _mapping(report.get("ai_gate"))
        usage = _mapping(ai.get("usage"))
        summary = _mapping(_mapping(ai.get("coverage_matrix")).get("summary"))
        rate_stop = usage.get("stopped_by_rate_limit") or summary.get("stopped_by_rate_limit")
        if (usage.get("stopped_by_cancellation") or _mapping(ai.get("execution_plan")).get("stopped")
                or (rate_stop and summary.get("skipped") != 0)):
            return False
    if product == "device_posture":
        posture = _mapping(report.get("device_posture"))
        reachability = _mapping(posture.get("reachability"))
        completeness = _mapping(posture.get("completeness"))
        # Uncertainty alone can warrant review following a complete assessment.
        if (reachability and reachability.get("status") != "online") or (
            completeness.get("execution_complete", completeness.get("complete")) is False
        ):
            return False
    return True
