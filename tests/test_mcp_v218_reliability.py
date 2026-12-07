"""Regression tests for v2.18 MCP reliability fixes and API parity."""
from __future__ import annotations

import json
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, os.path.join(ROOT, "api"))

import mcp_agent_tools as agent_tools  # noqa: E402
import shakerscan_mcp as mcp  # noqa: E402
from runtime.request_shape import resolve_json_field_path  # noqa: E402


def test_capability_failure_inlines_next_call_in_message():
    body = json.dumps({
        "detail": {
            "code": "bola_owned_references_missing",
            "message": "Send next_call: it establishes ownership on the target itself.",
            "next_call": {"capability": "authz.verify", "input": {"mode": "object", "routes": ["/api/orders/1"]}},
        },
    })
    exc = mcp.MCPError(-32002, "Send next_call", body, http_status=422)
    out = mcp._capability_failure(exc, {
        "hunt_id": "h1", "capability_name": "candidate.verify",
        "mcp_idempotency_key": "k1", "mcp_generated_idempotency_key": False,
    })
    assert "next_call=" in out.message
    assert '"authz.verify"' in out.message
    assert out.data["next_call"]["capability"] == "authz.verify"


def test_validate_argument_enum_includes_description():
    with pytest.raises(mcp.MCPError) as exc:
        mcp.ArsenalClient._validate_argument("input.method", "GET", {
            "type": "string",
            "enum": ["POST", "PUT", "PATCH"],
            "description": "Leave it out to test the URL parameters in path.",
        })
    assert "Leave it out to test the URL parameters in path." in exc.value.message


def test_status_hunt_view_strips_static_boilerplate():
    record = {
        "hunt_id": "h1",
        "status": "active",
        "target_id": "t1",
        "target_kind": "web",
        "budget_profile": "balanced",
        "budget_used": {"http_requests": 42},
        "capabilities": [{"name": "http.request", "risk_tier": "read_only", "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}}}] * 25,
        "briefing": {"objective": "x" * 10000},
        "policy": {"active_testing": True},
        "saved_logins": [{"id": "s1"}],
        "actions": [],
        "actions_omitted": True,
        "actions_total": 120,
        "recent_actions": [{"action_id": "a1", "capability": "http.request", "status": "completed"}],
        "in_flight_actions": [{"action_id": "a2", "capability": "sqli.verify", "status": "running"}],
        "pending_permission_requests": [{"id": "p1", "title": "Need account"}],
    }
    status_view = mcp._status_hunt(record)
    assert status_view["hunt_id"] == "h1"
    assert status_view["counts"]["actions"] == 120
    assert "capabilities" not in status_view
    assert "briefing" not in status_view
    assert status_view["pending_permission_requests"] == [{"id": "p1", "title": "Need account"}]
    assert len(json.dumps(status_view)) < 3000


def test_finding_summary_keys_preserve_inline_threat_intel():
    assert "known_exploited" in mcp.FINDING_SUMMARY_KEYS
    assert "briefing_id" in mcp.FINDING_SUMMARY_KEYS


def test_resolve_json_field_path_accepts_rfc6901_json_pointer():
    doc = {"jsonrpc": "2.0", "params": {"arguments": {"command": "id", "a/b": "ok", "c~d": "ok"}}}
    assert resolve_json_field_path(doc, "/params/arguments/command") == ("params", "arguments", "command")
    assert resolve_json_field_path(doc, "params.arguments.command") == ("params", "arguments", "command")
    assert resolve_json_field_path(doc, "/params/arguments/a~1b") == ("params", "arguments", "a/b")
    assert resolve_json_field_path(doc, "/params/arguments/c~0d") == ("params", "arguments", "c~d")


def test_mcp_agent_tools_q_encodes_repeated_list_params_and_v218_actions():
    url = agent_tools._q("/exposure/services", intel=["kev", "briefed"], sort="risk", include_candidates=False)
    assert "intel=kev&intel=briefed" in url
    assert "sort=risk" in url
    assert "include_candidates=false" in url
    assert "exposure_briefings" in agent_tools.ASM.actions
    assert "exposure_intel_status" in agent_tools.ASM.actions
    assert "handoff_id" in agent_tools.HUNTS.actions["list"][0]
    assert "updated_after" in agent_tools.HUNTS.actions["list"][0]
    assert "updated_after" in agent_tools.SCANS.actions["list"][0]
