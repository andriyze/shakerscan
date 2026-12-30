import pytest

from scripts.score_hunt_investigation import score_run


def inputs():
    record = {"schema_version": "hunt-record/v1", "hunt": {"hunt_id": "h1", "target_id": "t1", "status": "completed"},
              "decision_trace": [{"action_id": "a1", "status": "completed", "result": {
                  "reference_ids": {"finding_ids": ["f1"]},
                  "budget_accounting": {"basis": "exact_settlement", "charge_basis": "capability_reported_settlement", "actual": {"http_requests": 4}, "reserved": {"http_requests": 24}}}}],
              "methodology_trace": [{"event_type": "bound", "skill_id": "selected"},
                  {"event_type": "used", "skill_id": "executed", "body_sha256": "digest", "action_id": "a1"}]}
    oracle = {"hunt_id": "h1", "target_id": "t1", "baseline_fingerprints": ["old"],
              "expected": [{"cwe": "CWE-79", "path": "/search"}],
              "negative_controls": [{"cwe": "CWE-79", "path": "/escaped"}]}
    finding = {"id": "f1", "target_id": "t1", "fingerprint": "new", "is_verified": True,
               "proof_state": "verified", "cwe": "CWE-79", "url": "https://app.test/search?q=redacted"}
    return record, [finding], oracle


def test_scoring_requires_linked_authoritative_proof_and_measured_cost():
    record, findings, oracle = inputs()
    record["decision_trace"][0]["result"]["reference_ids"]["finding_ids"] += ["f2", "f3", "f4"]
    findings += [dict(findings[0], id="f2", fingerprint="claim", is_verified=False),
                 dict(findings[0], id="f3", fingerprint="foreign", target_id="other"),
                 dict(findings[0], id="f4", fingerprint="old"),
                 dict(findings[0], id="unlinked", fingerprint="unrelated")]
    result = score_run(record, findings, oracle)
    assert result["recall"] == 1
    assert result["new_verified_fingerprints"] == 1
    assert result["rejected_linked_findings"] == 2
    assert result["measured_action_budget"] == {"http_requests": 4}
    assert result["action_linked_skill_revisions"] == 1
    assert result["methodology_compliance_proven"] is False


def test_negative_controls_unlisted_discoveries_and_incomplete_cost_are_distinct():
    record, findings, oracle = inputs()
    record["decision_trace"][0]["result"]["reference_ids"]["finding_ids"] += ["f2", "f3"]
    findings += [dict(findings[0], id="f2", fingerprint="false", url="https://app.test/escaped"),
                 dict(findings[0], id="f3", fingerprint="unknown", url="https://app.test/unknown")]
    record["decision_trace"][0]["result"]["budget_accounting"]["basis"] = "legacy_reported_charge"
    result = score_run(record, findings, oracle)
    assert result["false_promotion_classes"] == 1
    assert result["unexpected_classes_requiring_review"] == [["CWE-79", "/unknown"]]
    assert result["complete_exact_accounting"] is False
    assert result["measured_action_budget"] == {}


def test_omitting_linked_findings_cannot_hide_negative_control_failures():
    record, findings, oracle = inputs()
    record["decision_trace"][0]["result"]["reference_ids"]["finding_ids"].append("omitted")
    with pytest.raises(ValueError, match="omits"):
        score_run(record, findings, oracle)


@pytest.mark.parametrize("field,value", [("hunt_id", "wrong"), ("target_id", "wrong"), ("status", "active"), ("status", "awaiting_planner")])
def test_scope_and_terminal_status_are_required(field, value):
    record, findings, oracle = inputs()
    record["hunt"][field] = value
    with pytest.raises(ValueError): score_run(record, findings, oracle)


def pair():
    record, findings, oracle = inputs()
    oracle["paired_scan_id"] = "s1"
    record["decision_trace_count"] = 1
    record["decision_trace"][0].update(decision={"origin": "external"}, verified_finding_ids=["f1"])
    scan = {"scan_id": "s1", "target_id": "t1", "status": "completed", "total": 2,
            "findings": [dict(findings[0], id="s-a", scan_id="s1", fingerprint="shared", verified_by_scan=True),
                         dict(findings[0], id="s-b", scan_id="s1", fingerprint="scan-only", verified_by_scan=True)]}
    return record, findings, oracle, scan


def test_scan_observing_an_earlier_hunt_proof_gets_no_credit():
    record, findings, oracle, _ = pair()
    row = dict(findings[0], verified_by_scan=False)
    del row["target_id"]
    scan = {"id": "s1", "target_id": "t1", "status": "completed", "findings_total": 1,
            "findings_truncated": False, "findings": [row]}
    result = score_run(record, findings, oracle, scan=scan)["scan_comparison"]
    assert (result["hunt_only"], result["shared"], result["scan"]) == (1, 0, 0)
    row["verified_by_scan"] = True
    assert score_run(record, findings, oracle, scan=scan)["scan_comparison"]["shared"] == 1
    scan["findings_truncated"] = True
    with pytest.raises(ValueError, match="Incomplete"):
        score_run(record, findings, oracle, scan=scan)


def test_comparison_refuses_legacy_snapshot_with_only_a_durable_verdict():
    record, findings, oracle, scan = pair()
    del scan["findings"][0]["verified_by_scan"]
    with pytest.raises(ValueError, match="run-specific proof"):
        score_run(record, findings, oracle, scan=scan)


def test_compare_uses_verified_fingerprints_and_proof_links_instead_of_result_references():
    record, findings, oracle, scan = pair()
    oracle["planner_action_ids"] = ["a1"]
    for key in ("shared", "both", "old", "engine", "unknown", "mentioned"):
        findings.append(dict(findings[0], id=key, fingerprint=key))
    findings.append(dict(findings[0], id="unproven", fingerprint="unproven", proof_state="suspected", is_verified=False))
    actions = record["decision_trace"]
    actions[0]["result"]["reference_ids"]["finding_ids"].append("mentioned")
    actions[0]["verified_finding_ids"] += ["shared", "both", "old", "unproven"]
    for aid, origin, ids in (("a2", "engine", ["engine", "both"]), ("a3", "unknown", ["unknown"]),
                             ("a4", "engine", ["engine"])):
        actions.append({"action_id": aid, "status": "partial", "decision": {"origin": origin},
                        "verified_finding_ids": ids})
    record["decision_trace_count"] = len(actions)
    assert score_run(record, findings, oracle, scan=scan)["scan_comparison"] == {
        "scan_id": "s1", "unit": "verified_fingerprint",
        "scan": 2, "hunt": 6, "shared": 1, "scan_only": 1, "hunt_only": 5, "combined": 7,
        "new_hunt_only": 4,
        "new_hunt_only_expected": 4, "new_hunt_only_negative_controls": 0, "new_hunt_only_needing_review": 0,
        "expected_additions_by_verification_request": {
            "engine_only": 1, "external_only": 1, "both": 1, "unknown": 1},
        "expected_additions_exclusively_planner_requested": 1,
    }


def test_ledger_controls_recall_and_negative_controls_and_unlisted_rows_get_no_credit():
    record, findings, oracle, scan = pair()
    oracle["planner_action_ids"] = ["a1"]
    findings += [dict(findings[0], id="ctrl", fingerprint="ctrl", url="/escaped"),
                 dict(findings[0], id="review", fingerprint="review", url="/unlisted")]
    record["decision_trace"][0]["verified_finding_ids"] = ["ctrl", "review"]
    score = score_run(record, findings, oracle, scan=scan)
    assert score["recall"] == 0 and score["false_promotion_classes"] == 1
    delta = score["scan_comparison"]
    assert delta["new_hunt_only"] == 2 and delta["new_hunt_only_expected"] == 0
    assert delta["new_hunt_only_negative_controls"] == delta["new_hunt_only_needing_review"] == 1
    assert delta["expected_additions_exclusively_planner_requested"] == 0


def test_mixed_or_truncated_trace_is_rejected():
    record, findings, oracle, scan = pair()
    record["decision_trace_count"] = 2
    with pytest.raises(ValueError, match="Incomplete Hunt trace"):
        score_run(record, findings, oracle, scan=scan)
    record["decision_trace"].append({"action_id": "a2", "status": "completed"})
    with pytest.raises(ValueError, match="Incomplete verification"):
        score_run(record, findings, oracle)


def test_manual_reverification_and_ambiguous_fingerprints_cannot_inflate_planner_credit():
    record, findings, oracle, scan = pair()
    oracle["planner_action_ids"] = ["a1"]
    record["decision_trace"].append({**record["decision_trace"][0], "action_id": "manual"})
    record["decision_trace_count"] = 2
    delta = score_run(record, findings, oracle, scan=scan)["scan_comparison"]
    assert delta["hunt_only"] == 1
    assert delta["expected_additions_exclusively_planner_requested"] == 0
    findings.append(dict(findings[0], id="f2", url="/escaped"))
    record["decision_trace"][1]["verified_finding_ids"] = ["f2"]
    with pytest.raises(ValueError, match="Conflicting benchmark"):
        score_run(record, findings, oracle, scan=scan)


def test_legacy_reference_only_scoring_cannot_report_a_paired_improvement():
    record, findings, oracle = inputs()
    assert score_run(record, findings, oracle)["finding_linkage"] == "legacy_references"
    _, _, oracle, scan = pair()
    with pytest.raises(ValueError, match="Re-export"):
        score_run(record, findings, oracle, scan=scan)


def test_missing_baseline_or_planner_attestation_is_not_zero():
    record, findings, oracle, scan = pair()
    assert score_run(record, findings, oracle)["scan_comparison"] is None
    result = score_run(record, findings, oracle, scan=scan)["scan_comparison"]
    assert result["expected_additions_exclusively_planner_requested"] is None
    assert result["expected_additions_by_verification_request"]["external_only"] == 1
    oracle["planner_action_ids"] = []
    assert score_run(record, findings, oracle, scan=scan)["scan_comparison"]["expected_additions_exclusively_planner_requested"] == 0


@pytest.mark.parametrize("change", [
    {"total": 3}, {"scan_id": "other"}, {"target_id": "other"}, {"status": "failed"},
    {"next_cursor": "next"}, {"has_more": True},
])
def test_comparison_refuses_wrong_or_incomplete_scan_snapshot(change):
    record, findings, oracle, scan = pair()
    with pytest.raises(ValueError):
        score_run(record, findings, oracle, scan={**scan, **change})


@pytest.mark.parametrize("change", [
    {"id": "s-b"}, {"scan_id": "other"}, {"target_id": "other"}, {"is_verified": False},
    {"proof_state": "unverified"}, {"fingerprint": ""}, {"is_candidate": True},
])
def test_comparison_refuses_ambiguous_scan_rows(change):
    record, findings, oracle, scan = pair()
    scan["findings"][0].update(change)
    with pytest.raises(ValueError):
        score_run(record, findings, oracle, scan=scan)


def test_cannot_assign_engine_proof_to_planner_or_infer_from_legacy_trace():
    record, findings, oracle, scan = pair()
    action = record["decision_trace"][0]
    oracle["planner_action_ids"] = ["a1"]
    action["decision"]["origin"] = "engine"
    with pytest.raises(ValueError, match="external action"):
        score_run(record, findings, oracle, scan=scan)
    del oracle["planner_action_ids"]
    action["verified_finding_ids"] = ["missing"]
    with pytest.raises(ValueError, match="omits"):
        score_run(record, findings, oracle, scan=scan)
    del action["verified_finding_ids"]
    with pytest.raises(ValueError, match="Re-export"):
        score_run(record, findings, oracle, scan=scan)
