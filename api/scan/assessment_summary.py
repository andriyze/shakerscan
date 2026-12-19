"""Bounded execution evidence for coverage readers. No request or response content."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any


def assessment_summary(
    result: Mapping[str, Any], required: Iterable[Mapping[str, Any]], *, terminal: bool,
) -> dict[str, Any]:
    """Count effective required occurrences, never infer an objective denominator."""
    observed = result.get("application_observed")
    state = result.get("risk_assessment_state")
    application = "unknown"
    if observed is False or state == "not_examined":
        application = "not_examined"
    elif observed is True and state == "observed":
        application = "observed"

    counts = dict.fromkeys(("succeeded", "not_applicable", "blocked", "unresolved"), 0)
    seen: set[str] = set()
    for row in required:
        # A continued slice and its replacement resolve to the same occurrence.
        # Parallel children may reuse the same action ID.
        key = row["occurrence_id"]
        if key in seen:
            continue
        seen.add(key)
        status = row["status"]
        if status == "success":
            counts["succeeded"] += 1
        elif status == "skipped" and row.get("reason_code") == "not_applicable":
            counts["not_applicable"] += 1
        elif status == "blocked":
            counts["blocked"] += 1
        else:
            counts["unresolved"] += 1
    return {
        "schema_version": "scan-assessment-summary/v1",
        "application": application,
        "terminal": terminal,
        "required_actions": {"total": len(seen), **counts},
    }
