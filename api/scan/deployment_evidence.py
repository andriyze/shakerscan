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
    if product == "ai_gate":
        ai = _mapping(report.get("ai_gate"))
        if (not _mapping(ai.get("decision")).get("decision")
                or _mapping(ai.get("usage")).get("stopped_by_cancellation")
                or _mapping(ai.get("execution_plan")).get("stopped")):
            return False
    return True
