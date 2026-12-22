"""Contracts for assessment visibility and effective action counts."""

import json
from pathlib import Path

import pytest

from api.scan.assessment_summary import assessment_summary


def test_required_occurrences_match_consumer_fixture():
    resolved = {"occurrence_id": "a:1", "action_id": "1", "status": "success"}
    rows = [
        resolved, dict(resolved),
        {**resolved, "occurrence_id": "b:1", "status": "blocked"},
        {"occurrence_id": "c", "status": "skipped", "reason_code": "not_applicable"},
        {"occurrence_id": "d", "status": "timed_out", "reason_code": "private detail"},
    ]
    report = {"application_observed": True, "risk_assessment_state": "observed"}
    fixture = Path(__file__).parent / "fixtures" / "assessment_summary_v1.json"
    assert assessment_summary(report, rows, terminal=True) == json.loads(fixture.read_text())


def test_incomplete_and_conflicting_signals_cannot_prove_observation():
    for result in ({}, {"application_observed": 1, "risk_assessment_state": "observed"}):
        summary = assessment_summary(result, [], terminal=False)
        assert summary["application"] == "unknown"
        assert summary["required_actions"]["total"] == 0
        assert not summary["terminal"]
    for result in (
        {"application_observed": False, "risk_assessment_state": "observed"},
        {"application_observed": True, "risk_assessment_state": "not_examined"},
    ):
        assert assessment_summary(result, [], terminal=True)["application"] == "not_examined"


def test_coverage_exposes_summary_without_assuming_success_means_examined():
    from api.scan.explanation import build_scan_execution_explanation, coverage_response

    explanation = build_scan_execution_explanation(
        scan_id="scan", scan_status="completed", plan_payload=None, action_rows=[],
        report={"result": {"application_observed": False}},
    )
    response = coverage_response(explanation)
    assert response["schema_version"] == "scan-coverage-explanation/v1"
    assert response["assessment_summary"]["application"] == "not_examined"
    assert response["assessment_summary"]["terminal"]


def test_continued_work_is_counted_once_and_missing_required_work_remains_visible():
    from api.scan.explanation import build_scan_execution_explanation, coverage_response

    plan = {"actions": [
        {"action_id": "original", "required": True},
        {"action_id": "continued", "required": True, "capability_args": {"extends": "original"}},
        {"action_id": "missing", "required": True},
        {"action_id": "optional", "required": False},
    ]}
    result = {"risk_assessment_state": "observed", "application_observed": True}
    explanation = build_scan_execution_explanation(
        scan_id="scan", scan_status="completed", plan_payload=plan, report={"result": result},
        action_rows=[
            {"action_id": "original", "status": "timed_out"},
            {"action_id": "continued", "status": "success"},
        ],
    )
    summary = coverage_response(explanation)["assessment_summary"]
    assert summary["application"] == "observed"
    assert summary["required_actions"] == {
        "total": 2, "succeeded": 1, "blocked": 0, "not_applicable": 0, "unresolved": 1,
    }


def test_frozen_plan_counts_missing_actions_and_checks_digest():
    from api.scan.action_plan import ScanAction, ScanActionPlan
    from api.scan.plan_accounting import plan_accounting

    scan_id = "00000000-0000-4000-8000-000000000001"
    binding = "a" * 64
    actions = tuple(
        ScanAction(
            action_id=name, stage="verify", ordinal=i, capability_name="test.verify",
            capability_args={"extends": "first"} if name == "extension" else {"private": "secret"},
            target_binding_digest=binding, input_binding_digest=binding, requested_budget={},
            placement={}, dependencies=(), required=name != "optional", supporting=False,
            output_schema="result/v1",
        )
        for i, name in enumerate(("first", "extension", "absent", "optional"))
    )
    plan = ScanActionPlan(scan_id, binding, binding, actions).canonical_dict()
    rows = [{"action_id": "first", "status": "timed_out"},
            {"action_id": "extension", "status": "success"}]
    snapshot = plan_accounting(scan_id, plan, rows)
    assert snapshot["required_checks"]["total"] == 2
    assert snapshot["required_checks"]["succeeded"] == 1
    assert snapshot["required_checks"]["unresolved"] == 1
    assert snapshot["checks"][1]["occurrences"] == 0
    missing = plan_accounting(scan_id, plan, [{"action_id": "first", "status": "success"}])
    assert missing["required_checks"]["unresolved"] == 2
    assert "secret" not in json.dumps(snapshot)
    assert plan_accounting(scan_id, {}, rows)["state"] == "unavailable"
    assert plan_accounting("other", plan, rows)["state"] == "invalid"
    plan["actions"][0]["required"] = False
    assert plan_accounting(scan_id, plan, rows)["state"] == "invalid"


def test_plan_accounting_accepts_uuid_scan_id_and_runtime_extensions():
    import uuid

    from api.scan.action_plan import ScanAction, ScanActionPlan
    from api.scan.plan_accounting import plan_accounting

    scan_uuid = uuid.UUID("00000000-0000-4000-8000-000000000002")
    binding = "b" * 64
    plan = ScanActionPlan(
        str(scan_uuid),
        binding,
        binding,
        (
            ScanAction(
                action_id="verify.sqli",
                stage="verify",
                ordinal=0,
                capability_name="sqli.verify_batch",
                capability_args={},
                target_binding_digest=binding,
                input_binding_digest=binding,
                requested_budget={},
                placement={},
                dependencies=(),
                required=True,
                supporting=False,
                output_schema="result/v1",
            ),
        ),
    ).canonical_dict()

    # Runtime continuation across two parallel shards extends the frozen planned action.
    rows = [
        {"action_id": "verify.sqli", "status": "timed_out"},
        {"action_id": "verify.sqli.r01", "extends": "verify.sqli", "status": "success"},
        {
            "action_id": "verify.sqli.r01",
            "extends": "verify.sqli",
            "status": "skipped",
            "reason_code": "not_applicable",
        },
    ]
    for raw_id in (scan_uuid, str(scan_uuid).upper()):
        snap = plan_accounting(raw_id, plan, rows)
        assert snap["state"] == "available"
        assert snap["required_checks"] == {
            "total": 1, "succeeded": 1, "not_applicable": 0, "blocked": 0, "unresolved": 0,
        }
        assert snap["checks"][0]["effective_action_id"] == "verify.sqli.r01"
        assert snap["checks"][0]["occurrences"] == 2

    # Ambiguous runtime fork stays fail-closed (unresolved).
    forked = [
        *rows,
        {"action_id": "verify.sqli.r02", "extends": "verify.sqli", "status": "success"},
    ]
    assert plan_accounting(scan_uuid, plan, forked)["checks"][0]["outcome"] == "unresolved"


def test_parallel_parent_coverage_response_reconciles_plan_accounting_and_summary():
    from api.scan.action_plan import ScanAction, ScanActionPlan
    from api.scan.explanation import build_scan_execution_explanation, coverage_response

    scan_id = "00000000-0000-4000-8000-000000000003"
    binding = "c" * 64
    plan = ScanActionPlan(
        scan_id,
        binding,
        binding,
        (
            ScanAction(
                action_id="baseline.http",
                stage="deterministic_baseline",
                ordinal=0,
                capability_name="http.request",
                capability_args={},
                target_binding_digest=binding,
                input_binding_digest=binding,
                requested_budget={},
                placement={},
                dependencies=(),
                required=True,
                supporting=False,
                output_schema="result/v1",
            ),
            ScanAction(
                action_id="verify.xss",
                stage="active_verification",
                ordinal=1,
                capability_name="xss.verify_batch",
                capability_args={},
                target_binding_digest=binding,
                input_binding_digest=binding,
                requested_budget={},
                placement={},
                dependencies=("baseline.http",),
                required=True,
                supporting=False,
                output_schema="result/v1",
            ),
        ),
    ).canonical_dict()
    report = {
        "result": {"application_observed": True, "risk_assessment_state": "observed"},
        "canonical_action_execution": {
            "plan_digest": plan["plan_digest"],
            "actions": [],
            "finalization_action": {"action_id": "finalize.report", "status": "success"},
        },
        "parallel": {
            "canonical_action_execution": {
                "actions": [
                    {
                        "action_id": "baseline.http",
                        "child_scan_id": "child-1",
                        "stage": "deterministic_baseline",
                        "capability_name": "http.request",
                        "required": True,
                        "status": "success",
                    },
                    {
                        "action_id": "verify.xss",
                        "child_scan_id": "child-1",
                        "stage": "active_verification",
                        "capability_name": "xss.verify_batch",
                        "required": True,
                        "status": "success",
                    },
                    {
                        "action_id": "verify.xss",
                        "child_scan_id": "child-2",
                        "stage": "active_verification",
                        "capability_name": "xss.verify_batch",
                        "required": True,
                        "status": "failed",
                        "reason_code": "adapter_failed",
                    },
                ]
            }
        },
    }
    explanation = build_scan_execution_explanation(
        scan_id=scan_id,
        scan_status="completed",
        plan_payload=plan,
        action_rows=[],
        report=report,
    )
    cov = coverage_response(explanation)
    assert cov["plan_digest"] == plan["plan_digest"]
    assert cov["plan_accounting"]["state"] == "available"
    assert cov["plan_accounting"]["plan_digest"] == plan["plan_digest"]
    assert cov["plan_accounting"]["required_checks"] == {
        "total": 2, "succeeded": 1, "not_applicable": 0, "blocked": 0, "unresolved": 1,
    }
    assert cov["assessment_summary"]["application"] == "observed"
    assert cov["assessment_summary"]["required_actions"]["unresolved"] == 1


@pytest.mark.parametrize("planned", [True, False])
@pytest.mark.parametrize("owner_key", ["scan_id", "child_scan_id"])
def test_parallel_extension_cannot_settle_a_sibling(planned, owner_key):
    from dataclasses import replace
    from api.scan.action_plan import ScanActionPlan
    from api.scan.explanation import build_scan_execution_explanation, coverage_response
    from tests.test_scan_orchestrator import SCAN_ID, _action

    root = _action("verify.xss", 0)
    ext = replace(_action("verify.xss.r02", 1), capability_args={"extends": root.action_id},
                  action_digest=None, required=False)
    plan = ScanActionPlan(SCAN_ID, "b" * 64, "a" * 64, (root, ext) if planned else (root,))
    rows = [
        {owner_key: "left-child", "action_id": root.action_id, "status": "blocked", "required": True},
        {owner_key: "right-child", "action_id": root.action_id, "status": "partial", "required": True},
        {owner_key: "right-child", "action_id": ext.action_id, "status": "success",
         **({} if planned else {"extends": root.action_id})},
    ]
    for order in (rows, rows[::-1]):
        explanation = build_scan_execution_explanation(
            scan_id=SCAN_ID, scan_status="completed", plan_payload=plan.canonical_dict(),
            action_rows=[], report={"parallel": {"canonical_action_execution": {"actions": order}}})
        assert "left-child" not in json.dumps(explanation)
        cov = coverage_response(explanation)
        assert cov["assessment_summary"]["required_actions"] == {
            "total": 2, "blocked": 1, "succeeded": 1, "not_applicable": 0, "unresolved": 0}
        check, = cov["plan_accounting"]["checks"]
        assert (check["outcome"], check["occurrences"]) == ("blocked", 2)
        assert cov["grade_reliability"]["reliable"] is False
        assert [a["status"] for a in cov["capability_coverage"]["actions"] if "continued_by" in a] == ["partial"]


@pytest.mark.parametrize("source", ["ledger", "terminal"])
def test_runtime_extensions_survive_projection_without_exposing_arguments(source):
    from api.scan.action_plan import ScanActionPlan
    from api.scan.explanation import build_scan_execution_explanation, coverage_response
    from tests.test_scan_orchestrator import SCAN_ID, _action

    plan = ScanActionPlan(SCAN_ID, "b" * 64, "a" * 64, (_action("verify", 0),))
    rows = [{"action_id": "verify", "status": "partial"},
            {"action_id": "latest", "status": "success", "extends": "retry"},
            {"action_id": "retry", "status": "partial", "capability_args": {"extends": "verify", "private": "hidden"}},
            {"action_id": "unrelated", "status": "success", "extends": "unknown"}]
    explanation = build_scan_execution_explanation(
        scan_id=SCAN_ID, scan_status="completed", plan_payload=plan.canonical_dict(),
        action_rows=rows if source == "ledger" else [],
        report={"canonical_action_execution": {"actions": rows}} if source == "terminal" else {})
    assert "hidden" not in json.dumps(explanation)
    assert {item["action_id"] for item in explanation["actions"]} == {"verify", "retry", "latest"}
    cov = coverage_response(explanation)
    assert cov["assessment_summary"]["required_actions"]["succeeded"] == 1
    check, = cov["plan_accounting"]["checks"]
    assert (check["outcome"], check["effective_action_id"]) == ("succeeded", "latest")
