"""Read-only reconciliation of mandatory checks against a stored immutable Scan plan."""

from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Mapping, Sequence
from typing import Any

from .action_plan import ScanActionPlan


def action_owner(row: Mapping[str, Any]) -> str:
    return str(row.get("scan_id") or row.get("child_scan_id") or "")


class Continuations:
    """Follow a linear chain only within the child that executed the original slice."""

    def __init__(self, rows, parents=None):
        self.groups = defaultdict(list)
        self.successors = defaultdict(set)
        parents = parents or {}
        for row in rows:
            child = row["action_id"]
            scope = action_owner(row)
            self.groups[scope, child].append(row)
            parent = parents.get(child, row.get("extends"))
            if isinstance(parent, str) and parent:
                self.successors[scope, parent].add(child)

    def resolve(self, scope, key):
        visited = set()
        while children := self.successors.get((scope, key)):
            if key in visited or len(children) != 1:
                return None
            visited.add(key)
            key = next(iter(children))
        return self.groups.get((scope, key))

    def effective(self, row):
        scope = action_owner(row)
        if (scope, row["action_id"]) not in self.successors:
            return row
        rows = self.resolve(scope, row["action_id"])
        if not rows or len(rows) != 1:
            return {**row, "status": "missing", "reason_code": "missing_terminal_result"}
        return rows[0]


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

    predecessors: dict[str, str] = {}
    for action in frozen.actions:
        parent = action.capability_args.get("extends")
        if isinstance(parent, str) and parent:
            if parent == action.action_id or parent not in predecessors:
                return {"schema_version": schema, "state": "invalid"}
        elif parent is not None:
            return {"schema_version": schema, "state": "invalid"}
        predecessors[action.action_id] = parent or ""

    chains = Continuations(actions, predecessors)
    scopes = defaultdict(set)
    for scope, name in chains.groups:
        scopes[name].add(scope)
    # A wholly absent planned successor must still count as missing. When it
    # was run by just one shard, its edges belong only to that shard.
    for name, parent in predecessors.items():
        if parent and not scopes[name]:
            for scope in scopes[parent]:
                chains.successors[scope, parent].add(name)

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
        # A child that never continued still contributes its own outcome. When
        # children ended on different rounds the only common ID is the root.
        resolved = [chains.resolve(scope, action.action_id) for scope in scopes[action.action_id]]
        rows = [row for group in resolved if group for row in group]
        ids = {row["action_id"] for row in rows}
        key = next(iter(ids)) if len(ids) == 1 else action.action_id
        if any(row["status"] == "blocked" for row in rows):
            outcome = "blocked"
        elif not rows or not all(resolved):
            outcome = "unresolved"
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
