"""Product recipe holds are part of the Scan ceiling in every dimension."""
from __future__ import annotations

from dataclasses import replace

import pytest

from api.scan.budget_allocator import allocate_scan_action_plan
from api.scan.action_plan import ScanActionPlan
from tests.scan_round_fixtures import admitted_round_fixture


def _without_identify(plan):
    return ScanActionPlan(
        scan_id=plan.scan_id, execution_plan_digest=plan.execution_plan_digest,
        target_binding_digest=plan.target_binding_digest,
        actions=tuple(replace(action, ordinal=index, action_digest=None) for index, action in enumerate(
            a for a in plan.actions if a.capability_name != "web.identify")),
    )


@pytest.mark.parametrize("profile", ["fast", "balanced", "thorough"])
def test_identify_reservation_comes_from_the_shared_budget(profile):
    fixture = admitted_round_fixture(profile, endpoints=215, queries=14, body=True, state_changing=True,
                                     families=("recon", "nuclei_passive", "xss", "sqli"))
    plan = fixture["parent_plan"]
    identify = [a for a in plan.actions if a.capability_name == "web.identify"]
    assert len(identify) == 1 and identify[0].admission_status == "planned"
    budget = fixture["execution_plan"].budget
    raw = [replace(a, admission_status="planned", reason_code=None, action_digest=None) for a in plan.actions]
    with_it = allocate_scan_action_plan(replace(plan, actions=tuple(raw)), budget, require_finalizer=False)
    without = allocate_scan_action_plan(_without_identify(replace(plan, actions=tuple(raw))), budget,
                                        require_finalizer=False)
    for allocation in (with_it, without):
        for name, limit in budget.ledger_limits().items():
            assert allocation.allocated[name] + allocation.unallocated_budget[name] == limit


def test_identify_hold_counts_toward_declared_limits():
    fixture = admitted_round_fixture("fast", endpoints=1, queries=0, state_changing=False,
                                     families=("recon", "nuclei_passive", "nuclei_active", "xss", "sqli"))
    plan = fixture["parent_plan"]
    identify, = [a for a in plan.actions if a.capability_name == "web.identify"]
    assert identify.requested_budget["http_requests"] > 0
    for name, limit in fixture["execution_plan"].budget.ledger_limits().items():
        assert sum(a.requested_budget.get(name, 0) for a in plan.actions) <= limit
