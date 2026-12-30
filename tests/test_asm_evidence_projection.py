"""ASM evidence projections from local V2 manifests and receipts."""

import json

from api.asm_inventory import normalize_path
from api.scan.asm_batch_helpers import project_canonical_v2_endpoint_outcomes


def _claim(key, shape="", location="none", method="GET", path="/items"):
    return {
        "id": key, "method": method, "path": path, "param_shape": shape, "param_location": location,
    }


def _candidate(cid, name, **extra):
    return {
        "candidate_id": cid, "method": "GET", "canonical_path": "/items", "parameter_name": name,
        "query_parameter_names": [name], "family_hints": ["sqli", "xss"], **extra,
    }


def _attempt(cid, family="sqli", **extra):
    return {
        "kind": "candidate_attempt", "family": family, "candidate_id": cid,
        "attempt_id": f"{cid}-{family}", "status": "success",
        "budget_consumed": {"http_requests": 1}, **extra,
    }


def _project(claims, candidates, receipts, family="sqli", selected=()):
    return project_canonical_v2_endpoint_outcomes(
        claimed=claims, check_family=family, normalize_path=normalize_path,
        work_manifests=[{"kind": "candidate", "content_json": json.dumps({"entries": candidates})}],
        observation_rows=[{"action_id": "verify.1", "observations_json": json.dumps(receipts)}],
        result={
            "target": "https://example.test", "coverage": {
                "status": "complete", "family_coverage": [{"family": f, "selected": True} for f in selected],
            },
        },
    )


def test_same_path_query_and_body_variants_keep_independent_evidence():
    claims = [
        _claim("bare"), _claim("query", "q", "query"), _claim("other", "sort", "query"),
        _claim("both", "q,sort", "query"), _claim("json", "q", "json", "POST"),
        _claim("form", "q", "form", "POST"),
    ]
    candidates = [
        _candidate("a", "q"), _candidate("b", "sort"),
        _candidate("c", "q", query_parameter_names=["sort", "q"]),
        _candidate("d", "q", method="POST", query_parameter_names=[],
                   body_field_names=["q"], content_type="application/json"),
    ]
    outcomes = _project(claims, candidates, [
        _attempt("a"), _attempt("b", inconclusive_reason="authentication_required"), _attempt("d"),
    ])
    assert {key: row["outcome"] for key, row in outcomes.items()} == {
        "bare": "no_evidence", "query": "completed", "other": "auth_blocked",
        "both": "no_evidence", "json": "completed", "form": "no_evidence",
    }
    assert outcomes["query"]["attempt_ids"] == ["a-sqli"]


def test_all_requires_every_selected_family_for_each_candidate():
    claims = [_claim("query", "q", "query")]
    candidates = [_candidate("a", "q")]
    receipts = [_attempt("a")]
    outcome = _project(claims, candidates, receipts, "all", ["xss", "sqli"])["query"]
    assert outcome["outcome"] == "partial"
    assert outcome["completed_count"] == 0
    assert _project(claims, candidates, receipts, "all", ["sqli"])["query"]["outcome"] == "completed"
    assert _project(claims, candidates, receipts, "xss")["query"]["outcome"] == "no_evidence"
    receipts.append(_attempt("a", "xss"))
    outcome = _project(claims, candidates, receipts, "all", ["xss", "sqli"])["query"]
    assert outcome["outcome"] == "completed"
    assert outcome["completed_count"] == 1
    assert outcome["families"] == ["sqli", "xss"]


def test_examined_needs_a_response_when_no_request_count_or_hash_is_present():
    claims = [_claim("query", "q", "query")]
    candidates = [_candidate("a", "q")]
    url = "https://example.test/items?q=1"
    for examined in ({}, {"request_url": url}, {"request_url": url, "response_status": 0}):
        attempt = _attempt("a", budget_consumed={}, examined=examined)
        outcome = _project(claims, candidates, [attempt])["query"]
        assert outcome["outcome"] == "partial"
        assert outcome["error_summary"] == "missing_wire_evidence"
    examined = {"request_url": url, "response_status": 200}
    attempt = _attempt("a", budget_consumed={}, examined=examined)
    assert _project(claims, candidates, [attempt])["query"]["outcome"] == "completed"


def test_shared_candidate_manifest_respects_family_inapplicability_and_verification():
    claims = [_claim("item", path="/items/42")]
    candidates = [_candidate(
        "id", "segment_2", parameter_location="path", canonical_path="/items/{int}",
        query_parameter_names=[], family_hints=["sqli"],
    )]
    receipts = [_attempt("id")]
    selected = ["sqli", "nosqli"]
    assert _project(claims, candidates, receipts, "all", selected)["item"]["outcome"] == "partial"
    receipts.append({"kind": "candidate_inapplicable", "candidate_id": "id", "family": "nosqli"})
    assert _project(claims, candidates, receipts, "all", selected)["item"]["outcome"] == "completed"
    proof_only = [_attempt("id", "sqli_proof")]
    assert _project(claims, candidates, proof_only)["item"]["outcome"] == "partial"


def test_ambiguous_candidate_id_never_falls_back_to_a_different_variant():
    claims = [_claim("query", "q", "query"), _claim("other", "sort", "query")]
    candidates = [_candidate("shared", "q"), _candidate("shared", "sort")]
    outcomes = _project(claims, candidates, [
        _attempt("shared", examined={"request_url": "https://example.test/items?q=1"}),
    ])
    assert all(row["outcome"] == "no_evidence" for row in outcomes.values())


def test_url_only_receipts_must_match_target_and_variant():
    claims = [_claim("bare"), _claim("query", "q", "query")]
    attempt = _attempt("a", examined={"request_url": "https://example.test/items?q=1"})
    outcomes = _project(claims, [], [attempt])
    assert outcomes["query"]["outcome"] == "completed"
    assert outcomes["bare"]["outcome"] == "no_evidence"
    attempt["examined"]["request_url"] = "https://other.test/items?q=1"
    assert _project(claims, [], [attempt])["query"]["outcome"] == "no_evidence"


def test_auth_comparison_needs_complete_responses_for_both_lanes_and_a_matching_read():
    claims = [_claim("get"), _claim("post", method="POST")]
    statuses = {"anonymous": [401, 401], "authenticated": [200, 200]}
    attempts = [_attempt(
        cid, "authz_surface", budget_consumed={}, comparison_statuses=statuses,
    ) for cid in ("get", "post")]

    def project():
        return project_canonical_v2_endpoint_outcomes(
            claimed=claims, check_family="auth", normalize_path=normalize_path, result={},
            work_manifests=[{"kind": "endpoint", "content_json": {"entries": [
                {"route_id": c["id"], "method": c["method"], "canonical_path": c["path"]} for c in claims
            ]}}],
            observation_rows=[{"observations_json": attempts}],
        )

    outcomes = project()
    assert outcomes["get"]["outcome"] == "completed"
    assert outcomes["post"]["outcome"] == "no_evidence"
    for bad in ([], [200], [200, None], [0, 200], [True, 200]):
        statuses["authenticated"] = bad
        outcome = project()["get"]
        assert outcome["outcome"] == "partial"
        assert outcome["error_summary"] == "missing_wire_evidence"
        assert outcome["completed_count"] == 0


def test_bola_credits_only_verified_consumer_never_other_routes_or_aggregate_counts():
    claims = [_claim("producer"), _claim("consumer", path="/items/42"), _claim("other", path="/other")]
    receipt = {
        "kind": "authz_differential", "proof_state": "verified", "proof_type": "cross_principal_replay",
        "principal_contexts_distinct": True, "object_absent_from_secondary_listing": True,
        "responses_equivalent": True, "producers_tested": 1, "producer_url": "https://example.test/items",
        "consumer_url": "https://example.test/items/<owner-object>", "method": "GET",
    }
    outcomes = _project(claims, [], [receipt], "bola")
    assert outcomes["consumer"]["outcome"] == "completed"
    assert outcomes["consumer"]["verdict"] == "findings"
    assert outcomes["producer"]["outcome"] == outcomes["other"]["outcome"] == "no_evidence"
    receipt.update(proof_state="inconclusive", consumer_url=None)
    outcomes = _project(claims, [], [receipt, _attempt("other", "authz_surface", url="/other")], "bola")
    assert all(row["outcome"] == "no_evidence" for row in outcomes.values())
