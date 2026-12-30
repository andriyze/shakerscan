"""Regressions for a review of recent Hunt changes: the seeded finish guard, MCP answer
compaction, bodies on read methods, graph path masking, authz route methods, tool settings
from the environment, the lab tool profile and the sweep's credential pacing.

Transports and refusals here are synthetic unit fixtures; nothing reaches a real target.
"""
from __future__ import annotations

import asyncio
import json
import logging
import types
from unittest.mock import AsyncMock
import uuid

import httpx
import pytest
from capabilities.http import execute_bound_http_request
from hunt import auto_discovery, server_sweep
from hunt.coverage_map import finish_guard, targeted_seed_routes
from hunt.graph_projection import mask_path, project_graph_node
from hunt.seed_findings import SEEDED_DEFAULT_GOAL
from runtime import hunt_http_contract as contract
from runtime.capability_registry import (
    CAPABILITY_REGISTRY,
    CapabilityInputContractError,
)
from runtime.models import TargetBinding

import scripts.shakerscan_mcp as mcp

# --- 1. the finish guard of a Hunt started from findings ----------------------------------


def _report(*items):
    return {"pairs_open": sum(len(item["untested"]) for item in items), "endpoints_open": len(items),
            "endpoints": 10, "open": list(items), "discovery": {"pending": ["crawl"]}}


def _seeded_run(*, goal=SEEDED_DEFAULT_GOAL, locations=("https://app.test/api/orders/7?id=1",)):
    items = [{"finding_id": str(uuid.uuid4()), "untrusted_data": {"location": where}} for where in locations]
    return {"id": "h1", "target_kind": "web", "objective": goal, "policy_json": {},
            "context_pack": json.dumps({
                "hunt_start_contract": {"goal": goal, "seed_finding_ids": [i["finding_id"] for i in items]},
                "seed_findings": {"items": items}})}


SEED_ITEM = {"endpoint": "GET /api/orders/{id}", "untested": ["sqli", "object_authz"], "params": ["id"],
             "requested": False, "sources": ["seed"]}
OTHER_ITEM = {"endpoint": "GET /admin", "untested": ["function_authz"], "params": [],
              "requested": False, "sources": ["crawl"]}


def test_targeted_hunt_is_held_while_its_seed_route_is_open():
    refusal = finish_guard(_seeded_run(), _report(SEED_ITEM, OTHER_ITEM), force=False, force_reason=None)
    assert refusal is not None and "/api/orders/{id}" in refusal
    # Only the seed route holds it: the rest of the map is not this Hunt's question.
    assert "/admin" not in refusal and "discovery not finished" not in refusal


def test_targeted_hunt_finishes_once_its_seed_routes_are_closed():
    assert finish_guard(_seeded_run(), _report(OTHER_ITEM), force=False, force_reason=None) is None


def test_targeted_hunt_still_needs_a_force_reason():
    refusal = finish_guard(_seeded_run(), _report(SEED_ITEM), force=True, force_reason=None)
    assert refusal is not None and "force_reason" in refusal


@pytest.mark.parametrize("run", [
    _seeded_run(goal="Find every vulnerability in the whole application."),
    _seeded_run(locations=("https://app.test/api/orders/7", None)),
])
def test_broad_or_unlocated_seeded_hunt_keeps_the_whole_guard(run):
    assert targeted_seed_routes(run) == frozenset()
    refusal = finish_guard(run, _report(OTHER_ITEM), force=False, force_reason=None)
    assert refusal is not None and "/admin" in refusal


def test_a_policy_flag_no_longer_lifts_the_guard():
    run = {"id": "h2", "target_kind": "web", "policy_json": {"skip_auto_discovery": True}}
    assert finish_guard(run, _report(OTHER_ITEM), force=False, force_reason=None) is not None


def _discovery(run, monkeypatch):
    # Only the start of the run matters here: no report loader or candidate writer from the
    # composition root, so a broad Hunt stops after its first discovery step.
    monkeypatch.setattr(auto_discovery, "_DEFAULTS", {})
    executed = []

    async def load_run(_hunt_id):
        return {**run, "status": "active", "target_kind": "web",
                "policy_json": {"active_testing": True, "approval_receipt_id": "a",
                                "allowed_capabilities": ["web.crawl"]}}

    async def execute(*args):
        executed.append(args)
        raise RuntimeError("stop")

    state = asyncio.run(auto_discovery.DiscoveryRunner(
        f"h-{uuid.uuid4()}", load_run=load_run, execute=execute).run())
    return executed, state


def test_discovery_is_skipped_only_for_a_targeted_hunt(monkeypatch):
    executed, state = _discovery(_seeded_run(), monkeypatch)
    assert executed == [] and any("targeted Hunt" in note for note in state.get("notes") or [])
    _executed, state = _discovery(_seeded_run(goal="Map and test the whole application."), monkeypatch)
    assert not any("targeted Hunt" in note for note in state.get("notes") or [])


def test_the_start_contract_reexports_the_seeded_goal():
    from hunt import start_contract
    assert start_contract.SEEDED_DEFAULT_GOAL == SEEDED_DEFAULT_GOAL


# --- 2. MCP compaction keeps the coverage guidance and non-HTTP records ------------------------


OPEN_COVERAGE = {
    "pairs_open": 12, "endpoints_open": 4, "endpoints_known": 10, "discovery_pending": ["crawl"],
    "sweep": "following", "sweep_checks": {"sqli": 40, "xss": 30},
    "discovery_not_run": ["content_discovery"],
    "next": ["GET /a (id): sqli"], "next_calls": [{"capability": "sqli.verify", "input": {"path": "/a"}}],
    "list": "POST /hunts/h1/query kind=coverage",
}


def test_open_coverage_guidance_survives_compaction():
    raw = {"capability": "request.verify", "result": {"status": "completed", "budget_reservation_id": "r"},
           "action_result": {"observations": []}, "open_coverage": dict(OPEN_COVERAGE)}
    kept = mcp._compact_capability_answer(raw, idempotency_key="k")["open_coverage"]
    for key in ("next", "next_calls", "list", "discovery_not_run", "sweep", "pairs_open", "discovery_pending"):
        assert kept[key] == OPEN_COVERAGE[key]
    assert "sweep_checks" not in kept


def test_non_http_answer_keeps_receipt_typed_output_job_and_parser_failures():
    observations = [{"kind": "verification", "verified": False}]
    raw = {"capability": "sqli.verify",
           "result": {"receipt": {"receipt_id": "rc", "parser_status": "failed", "stderr_tail": "boom"},
                      "typed_output": {"parser_status": "failed", "records": [{"kind": "other"}]},
                      "job_id": "job-1", "budget_reservation_id": "res-1", "started_at": "t"},
           "action_result": {"observations": observations, "action_id": "a1", "hunt_id": "h1",
                             "redacted_execution": {"exit_code": 2}}}
    compacted = mcp._compact_capability_answer(raw, idempotency_key="k")
    result = compacted["result"]
    assert result["receipt"]["parser_status"] == "failed" and result["receipt"]["stderr_tail"] == "boom"
    assert result["typed_output"] == {"parser_status": "failed", "records": [{"kind": "other"}]}
    assert result["job_id"] == "job-1"
    assert compacted["action_result"]["redacted_execution"] == {"exit_code": 2}
    assert compacted["action_result"]["action_id"] == "a1"
    assert "budget_reservation_id" not in result and "hunt_id" not in compacted["action_result"]
    note = compacted["mcp_view"]["reduced"]["bookkeeping"]
    assert "result.budget_reservation_id" in note and "view=full" in note


def test_http_answer_says_bookkeeping_was_left_out_and_how_to_read_it():
    raw = {"capability": "http.request",
           "result": {"receipt": {"receipt_id": "rc"}, "job_id": "j", "typed_output": {}},
           "action_result": {"observations": [{"kind": "http_observation", "request": {"method": "GET"},
                                               "response": {"status": 200, "body_sample": "ok"}}]},
           "open_coverage": dict(OPEN_COVERAGE)}
    compacted = mcp._compact_capability_answer(raw, idempotency_key="k")
    assert compacted["result"]["receipt_id"] == "rc"
    note = compacted["mcp_view"]["reduced"]["bookkeeping"]
    assert "result.receipt" in note and "view=full" in note and "idempotency_key" in note
    assert compacted["open_coverage"]["next_calls"] == OPEN_COVERAGE["next_calls"]


# --- 3. bodies on read methods ---------------------------------------------------------------


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS"])
@pytest.mark.parametrize("body", [{"raw_body": "<a/>"}, {"raw_body": ""}, {"json_body": {"x": 1}},
                                  {"form_body": {"x": "1"}}])
def test_read_method_with_a_body_is_refused_by_the_contract(method, body):
    with pytest.raises(ValueError, match="write method"):
        contract.validate_http_request_input({"method": method, "path": "/", **body})
    with pytest.raises(CapabilityInputContractError):
        CAPABILITY_REGISTRY.validate_hunt_input("http.request", {"method": method, "path": "/", **body})


def test_raw_body_is_one_body_and_never_in_a_receipt():
    with pytest.raises(ValueError):
        contract.validate_http_request_input({"method": "POST", "path": "/", "raw_body": "a", "json_body": {}})
    with pytest.raises(ValueError):
        contract.validate_http_request_input({"method": "POST", "path": "/", "raw_body": 1})
    contract.validate_http_request_input({"method": "POST", "path": "/", "raw_body": "<x/>"})
    redacted = contract.redact_http_request_body({"method": "POST", "raw_body": "<pin>7319</pin>"})
    assert "7319" not in json.dumps(redacted) and redacted["body_kind"] == "raw"


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS"])
def test_http_request_sends_no_body_on_a_read_method(monkeypatch, method):
    seen = []
    original = httpx.AsyncClient

    class Client(original):
        def __init__(self, **kwargs):
            kwargs.pop("transport", None)
            super().__init__(transport=httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(200)),
                             **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", Client)
    target = TargetBinding(target_id=str(uuid.UUID(int=1)), target_kind="web", canonical_host="app.test",
                           allowed_addresses=("203.0.113.10",), allowed_origins=("http://app.test",),
                           scope_receipt_id=str(uuid.UUID(int=2)))
    result = asyncio.run(execute_bound_http_request(
        "http://app.test", {"method": method, "path": "/orders", "raw_body": '{"delete":true}'}, target=target))
    assert result["ok"] is False and "write method" in result["error"]
    assert seen == []


# --- 4. graph projection paths ---------------------------------------------------------------


@pytest.mark.parametrize("path,shown", [
    ("/reset/9f86d081884c7d659a2feaa0c55ad015", "/reset/{redacted}"),
    ("/u/550e8400-e29b-41d4-a716-446655440000/files", "/u/{redacted}/files"),
    ("/t/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcDEF123_-x", "/t/{redacted}"),
    ("/invite/Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA", "/invite/{redacted}"),
    ("/k/AKIAIOSFODNN7EXAMPLE", "/k/{redacted}"),
    ("/api/v2/orders/{id}", "/api/v2/orders/{id}"),
    ("/api/v1/user_profile_settings2", "/api/v1/user_profile_settings2"),
    ("/orders/123", "/orders/123"),
])
def test_graph_paths_mask_token_like_segments(path, shown):
    assert mask_path(path) == shown
    node = project_graph_node({"node_type": "endpoint", "attributes": {"method": "GET", "path": path}})
    assert node["attributes"]["path"] == shown


def test_graph_projection_says_when_it_carries_structure():
    endpoint = project_graph_node({"node_type": "endpoint", "attributes": {"method": "GET", "path": "/a"}})
    assert endpoint["attributes_are_references_only"] is False
    assert endpoint["structural_attributes"] == ["method", "path"]
    reference = project_graph_node({"node_type": "authorization_decision",
                                    "attributes": {"hunt_id": str(uuid.uuid4())}})
    assert reference["attributes_are_references_only"] is True
    assert "structural_attributes" not in reference


# --- 5. worker capability admission -----------------------------------------------------------


def test_http_batch_requires_active_worker_authority_and_reserves_writes(monkeypatch):
    from capabilities import http_batch

    spec = CAPABILITY_REGISTRY.require("http.concurrent_batch")
    assert spec.planner_visible and spec.hunt_executor == "worker_http"
    assert spec.requires_active_approval and spec.credential_transport == "exact_origin"
    values = CAPABILITY_REGISTRY.validate_hunt_input(spec.name, {"requests": [
        {"method": "GET", "path": "/items"}, {"method": "POST", "path": "/orders"},
    ]})
    hold = http_batch.batch_budget_requirements(values)
    assert hold["http_requests"] == 2 and hold["state_changing_requests"] == hold["active_actions"] == 1
    sender = AsyncMock()
    monkeypatch.setattr(http_batch, "execute_bound_http_request", sender)
    target = TargetBinding(target_id="test", target_kind="web", canonical_host="app.test",
                           allowed_addresses=("192.0.2.1",), allowed_origins=("https://app.test",))
    for policy in ({"active_testing": True}, {"allow_state_changing_http": True}):
        result = asyncio.run(http_batch.execute_concurrent_http_batch(
            "https://app.test", values, target=target, policy=policy))
        assert result["status"] == "blocked" and not result["execution_started"]
        assert result["budget_consumed"]["http_requests"] == result["budget_consumed"]["state_changing_requests"] == 0
    sender.assert_not_awaited()


def test_write_authz_routes_keep_their_method():
    from capabilities.authz import _normalized_routes

    target = types.SimpleNamespace(allowed_origins=("https://app.test",), canonical_host="app.test")
    routes = ["GET /items", "POST /orders", {"method": "delete", "path": "/orders/1"}, "/plain"]
    assert _normalized_routes("https://app.test", routes, target=target) == [
        "https://app.test/items", "https://app.test/plain"]
    assert _normalized_routes("https://app.test", routes, target=target, allow_state_changing=True) == [
        "https://app.test/items", "POST https://app.test/orders", "DELETE https://app.test/orders/1",
        "https://app.test/plain"]


def test_browser_active_controls_stay_off_by_default():
    from capabilities.browser import (
        BrowserCapabilityInputError,
        _validate_read_only_interaction,
    )

    prepared = types.SimpleNamespace(origin="https://app.test")
    with pytest.raises(BrowserCapabilityInputError):
        _validate_read_only_interaction(prepared, {"tag": "button", "type": "submit", "semantics": "Delete"})


# --- 6. tool settings from the environment ---------------------------------------------------


@pytest.mark.parametrize("raw,expected", [("fast", 5), ("", 5), ("  ", 5), ("12", 12)])
def test_an_unparsable_tool_setting_keeps_the_default(monkeypatch, caplog, raw, expected):
    import agent_tools

    monkeypatch.setenv("SHAKERSCAN_KATANA_MAX_RATE", raw)
    with caplog.at_level(logging.WARNING):
        assert agent_tools._env_int("SHAKERSCAN_KATANA_MAX_RATE", 5) == expected
    assert ("SHAKERSCAN_KATANA_MAX_RATE" in caplog.text) is (raw == "fast")


@pytest.mark.parametrize("name,flag,default", [
    ("SHAKERSCAN_DALFOX_DELAY_MS", "--delay", "1000"), ("SHAKERSCAN_DALFOX_WORKERS", "--worker", "3")])
def test_dalfox_settings_are_numbers_or_the_default(monkeypatch, name, flag, default):
    import agent_tools

    monkeypatch.setenv(name, "1; --proxy x")
    argv = agent_tools._tmpl_dalfox("https://app.test/?q=1", {})
    assert argv[argv.index(flag) + 1] == default


@pytest.mark.parametrize("name,flag,default", [
    ("SHAKERSCAN_SQLMAP_THREADS", "--threads", "1"), ("SHAKERSCAN_SQLMAP_DELAY", "--delay", "1")])
def test_sqlmap_settings_are_numbers_or_the_default(monkeypatch, name, flag, default):
    import agent_tools

    monkeypatch.setenv(name, "many")
    argv = agent_tools._tmpl_sqlmap("https://app.test/?id=1", {})
    assert argv[argv.index(flag) + 1] == default


def test_an_unparsable_sweep_setting_keeps_the_default(monkeypatch):
    monkeypatch.setenv("SHAKERSCAN_SWEEP_CALLS_IN_FLIGHT", "lots")
    assert server_sweep._env_number("SHAKERSCAN_SWEEP_CALLS_IN_FLIGHT", 4) == 4
    for raw in ("slow", "inf", "nan"):
        monkeypatch.setenv("SHAKERSCAN_CREDENTIAL_PACE_SECONDS", raw)
        assert server_sweep.credential_pace_seconds() == 2.2


# --- 7. the lab tool profile is never planner input ------------------------------------------


@pytest.mark.parametrize("capability", ["xss.verify", "sqli.verify"])
def test_lab_environment_is_not_a_planner_or_scan_field(capability):
    for validate in (CAPABILITY_REGISTRY.validate_hunt_input, CAPABILITY_REGISTRY.validate_input):
        with pytest.raises(CapabilityInputContractError, match="lab_environment"):
            validate(capability, {"lab_environment": True})


# --- 8. the sweep's credential pacing and slot waits -----------------------------------------


def test_credential_pacing_is_not_quickened(monkeypatch):
    assert server_sweep.DEFAULT_CREDENTIAL_PACE_SECONDS >= 2.2
    monkeypatch.setenv("SHAKERSCAN_CREDENTIAL_PACE_SECONDS", "0.1")
    assert server_sweep.credential_pace_seconds() == 2.2
    monkeypatch.setenv("SHAKERSCAN_CREDENTIAL_PACE_SECONDS", "5")
    assert server_sweep.credential_pace_seconds() == 5.0


def test_slot_wait_honours_the_refusals_retry_after():
    assert server_sweep.slot_retry_seconds(server_sweep.Refused("x", retry_after=60)) == 60.0
    assert server_sweep.slot_retry_seconds(server_sweep.Refused("x")) == server_sweep.LONG_SLOT_RETRY_SECONDS
    assert server_sweep.LONG_SLOT_RETRY_SECONDS >= 30.0


def test_discovery_carries_the_refusals_retry_after_to_the_sweep():
    from hunt.permission_reasons import HuntRefusal

    refusal = HuntRefusal("long_actions_in_flight", "This Hunt already has 2 long actions in flight.",
                          headers={"Retry-After": "60"})
    assert auto_discovery._retry_after_of(refusal) == 60.0
    assert auto_discovery._retry_after_of(RuntimeError("x")) is None


def test_sweep_waits_out_the_retry_after_before_resending(monkeypatch):
    slept: list[float] = []
    calls = {"n": 0}

    async def fake_sleep(seconds):
        slept.append(seconds)

    async def call(capability, values, key):
        calls["n"] += 1
        if calls["n"] == 1:
            raise server_sweep.Refused("This Hunt already has 2 long actions in flight", retry_after=60)
        return {"ok": True}

    async def live():
        return True

    monkeypatch.setattr(server_sweep.asyncio, "sleep", fake_sleep)
    sweep = server_sweep.Sweep(call=call, create_candidate=lambda values: None, state={}, live=live)
    asyncio.run(sweep._safe("sqli.verify", {"path": "/a"}, "k", slot_wait_seconds=600))
    assert calls["n"] == 2 and slept == [60.0]
