"""Read-only reconciliation of mandatory checks against a stored immutable Scan plan."""

from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Mapping, Sequence
from typing import Any

from .action_plan import ScanActionPlan


def plan_accounting(
    scan_id: str | uuid.UUID,
    plan: Mapping[str, Any],
    actions: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """One check per required plan action, independent of retries and child occurrences.

    This measures plan execution, not whether a particular application operation ran.
    The action plan is bounded at compilation. Never export arguments or credentials.
    """
    schema = "scan-plan-accounting/v1"
    if not plan:
        return {"schema_version": schema, "state": "unavailable"}
    try:
        frozen = ScanActionPlan.from_dict(plan)
        canonical_scan_id = str(uuid.UUID(str(scan_id)))
    except (TypeError, ValueError, KeyError, AttributeError, OverflowError):
        return {"schema_version": schema, "state": "invalid"}
    if frozen.scan_id != canonical_scan_id or not plan.get("plan_digest"):
        return {"schema_version": schema, "state": "invalid"}

    groups: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for row in actions:
        groups[row["action_id"]].append(row)
    successors: dict[str, list[str]] = defaultdict(list)
    predecessors: dict[str, str] = {}
    for action in frozen.actions:
        parent = action.capability_args.get("extends")
        if isinstance(parent, str) and parent:
            if parent == action.action_id or parent not in predecessors:
                return {"schema_version": schema, "state": "invalid"}
            successors[parent].append(action.action_id)
        elif parent is not None:
            return {"schema_version": schema, "state": "invalid"}
        predecessors[action.action_id] = parent or ""

    # Runtime continuations or parallel shard extensions can extend a planned action without
    # rewriting the immutable plan blob. Only follow unambiguous linear extension chains.
    for row in actions:
        child = row.get("action_id")
        parent = row.get("extends")
        if not (isinstance(child, str) and child and isinstance(parent, str) and parent):
            continue
        if child == parent or child in predecessors:
            continue
        if parent in predecessors or parent in groups:
            if child not in successors[parent]:
                successors[parent].append(child)
            predecessors[child] = parent

    checks = []
    counts = dict.fromkeys(("succeeded", "not_applicable", "blocked", "unresolved"), 0)
    required = {
        a.action_id
        for a in frozen.actions
        if a.required and a.action_id != "finalize.report"
    }
    for action in frozen.actions:
        ancestor = predecessors[action.action_id]
        while ancestor and ancestor not in required:
            ancestor = predecessors[ancestor]
        if action.action_id not in required or ancestor:
            continue
        key = action.action_id
        visited = set()
        while len(successors.get(key, ())) == 1 and key not in visited:
            visited.add(key)
            key = successors[key][0]
        rows = groups.get(key, [])
        if not rows or key in successors:
            outcome = "unresolved"
        elif any(row["status"] == "blocked" for row in rows):
            outcome = "blocked"
        elif all(
            row["status"] == "skipped" and row.get("reason_code") == "not_applicable"
            for row in rows
        ):
            outcome = "not_applicable"
        elif all(
            row["status"] == "success"
            or (
                row["status"] == "skipped"
                and row.get("reason_code") == "not_applicable"
            )
            for row in rows
        ):
            outcome = "succeeded"
        else:
            outcome = "unresolved"
        counts[outcome] += 1
        checks.append(
            {
                "ordinal": action.ordinal,
                "action_id": action.action_id,
                "effective_action_id": key,
                "outcome": outcome,
                "occurrences": len(rows),
            }
        )
    return {
        "schema_version": schema,
        "state": "available",
        "plan_digest": frozen.plan_digest,
        "required_checks": {"total": len(checks), **counts},
        "checks": checks,
    }
