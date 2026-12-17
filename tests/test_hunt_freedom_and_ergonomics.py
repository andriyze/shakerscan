"""Regression tests for Hunt freedom, budget headroom, and REST/CLI/MCP ergonomics."""

from __future__ import annotations

import asyncio
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "api", ROOT / "scanner", ROOT / "scripts"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from hunt.start_contract import HUNT_BUDGET_PROFILES  # noqa: E402
from hunt.run_router import HuntFinishRequest, HuntSavedLoginRequest, HuntStartV2Request  # noqa: E402
from hunt.interaction_router import HuntCapabilityRequest  # noqa: E402
from hunt import agent_job_concurrency as jobs  # noqa: E402
from runtime.hunt_http_contract import MAX_RAW_BODY_BYTES, validate_http_request_input  # noqa: E402
import v2_cli  # noqa: E402
import shakerscan_mcp as mcp  # noqa: E402


def test_hunt_budget_profiles_have_generous_ceilings():
    assert HUNT_BUDGET_PROFILES["fast"].max_duration_seconds >= 7_200
    assert HUNT_BUDGET_PROFILES["fast"].max_state_changing_requests >= 500
    assert HUNT_BUDGET_PROFILES["balanced"].max_duration_seconds >= 28_800
    assert HUNT_BUDGET_PROFILES["balanced"].max_state_changing_requests >= 3_000
    assert HUNT_BUDGET_PROFILES["thorough"].max_state_changing_requests >= 15_000


def test_hunt_start_and_capability_schema_ergonomics():
    # policy defaults to passive when omitted; auto_discovery opt-out is accepted.
    req = HuntStartV2Request.model_validate({
        "target_id": "00000000-0000-4000-8000-000000000001",
        "target_kind": "web",
        "goal": "Focused check",
        "auto_discovery": False,
    })
    assert req.policy.active_testing is False
    assert req.auto_discovery is False

    # saved_logins allows up to 50 logins per profile.
    sl = HuntSavedLoginRequest(profile_id="00000000-0000-4000-8000-000000000002", max_logins=25)
    assert sl.max_logins == 25

    # idempotency_key is optional on capability invocation and generates a valid auto key.
    cap = HuntCapabilityRequest.model_validate({"input": {"method": "GET", "path": "/"}})
    assert cap.idempotency_key.startswith("auto-")
    assert cap.input == {"method": "GET", "path": "/"}


def test_http_raw_body_ceiling_and_env_agent_concurrency(monkeypatch):
    assert MAX_RAW_BODY_BYTES == 262_144
    validate_http_request_input({"method": "POST", "path": "/upload", "raw_body": "x" * 100_000})

    monkeypatch.setenv("SHAKERSCAN_MAX_CONCURRENT_AGENT_JOBS", "8")
    assert jobs._env_agent_concurrency(3) == 8


@pytest.mark.asyncio
async def test_finish_route_implies_force_when_force_reason_provided(monkeypatch):
    from hunt import run_router

    captured = {}

    class FakeService:
        async def finish(self, hunt_id, *, summary, next_actions, force, force_reason):
            captured.update(
                hunt_id=hunt_id, summary=summary, next_actions=next_actions,
                force=force, force_reason=force_reason,
            )
            return {"status": "completed"}

    monkeypatch.setattr(run_router, "_service", lambda: FakeService())
    res = await run_router.finish_hunt(
        "hunt-1",
        HuntFinishRequest(summary="Done", force_reason="Focused verification complete"),
    )
    assert res["status"] == "completed"
    assert captured["force"] is True
    assert captured["force_reason"] == "Focused verification complete"


def test_cli_inline_json_and_new_hunt_flags():
    assert v2_cli._read_json('{"method":"GET","path":"/hub"}', default={}) == {
        "method": "GET", "path": "/hub",
    }
    assert v2_cli._read_json('["a","b"]', default=[]) == ["a", "b"]

    parser = v2_cli.build_parser()
    args = parser.parse_args([
        "--api-url", "http://localhost:8080",
        "hunt", "start",
        "--target-id", "00000000-0000-4000-8000-000000000001",
        "--target-kind", "web",
        "--active-testing", "--authorized",
        "--allow-identity-headers",
        "--allow-direct-origin",
        "--direct-origin-address", "203.0.113.10",
        "--no-auto-discovery",
        "--method", "security-key",
    ])
    contract = {
        "schema_version": "hunt-start/v2",
        "target_kinds": ["web", "api", "device", "network"],
        "budget_profiles": {"balanced": {"max_http_requests": 100000}},
        "budget_dimensions": [],
    }
    payload = v2_cli._hunt_start_payload(args, contract)
    assert payload["policy"]["allow_identity_headers"] is True
    assert payload["policy"]["allow_direct_origin"] is True
    assert payload["direct_origin_addresses"] == ["203.0.113.10"]
    assert payload["auto_discovery"] is False

    verify_args = parser.parse_args(["--api-url", "http://localhost:8080", "hunt", "verify", "hunt-1", "cand-1", "--attempt", "3"])
    assert verify_args.attempt == 3


def test_mcp_hunt_start_schema_ergonomics():
    tool = mcp._hunt_start_tool({
        "schema_version": "hunt-start/v2",
        "target_kinds": ["web", "api"],
        "budget_profiles": {"balanced": {"max_http_requests": 1000}},
        "budget_dimensions": [],
        "policy_fields": ["active_testing", "allow_direct_origin"],
        "credential_ref_fields": [],
        "limits": {},
    })
    assert tool.required == ("target_id", "target_kind")
    assert "direct_origin_addresses" in tool.properties
    assert "auto_discovery" in tool.properties
    assert tool.properties["skill_ids"]["maxItems"] == 12
