"""Regression tests for PR #885 review findings and ASM P0/P1 audit fixes."""
from __future__ import annotations

import asyncio
import inspect
from unittest.mock import AsyncMock, patch

import pytest

from api import asm_inventory, tenant_schema
from api.capabilities import authz_modes, http_batch
from api.hunt import credential_uses, grant_authority, permission_bounds
from api.runtime.capability_registry import CAPABILITY_REGISTRY
from api.schedules import router as schedules_router
from scanner.scanner_tools import subdomain_discovery


def test_http_batch_budget_accounting_read_only_and_multi_write():
    read_budget = http_batch.batch_budget_requirements({
        "request": {"method": "GET", "path": "/api/items"},
        "count": 5,
    })
    assert read_budget["http_requests"] == 5
    assert read_budget["active_actions"] == 1
    assert "state_changing_requests" not in read_budget

    write_budget = http_batch.batch_budget_requirements({
        "requests": [
            {"method": "POST", "path": "/api/redeem", "json_body": {"code": "A"}},
            {"method": "POST", "path": "/api/redeem", "json_body": {"code": "B"}},
            {"method": "GET", "path": "/api/balance"},
            {"method": "DELETE", "path": "/api/item/1"},
        ]
    })
    assert write_budget["http_requests"] == 4
    assert write_budget["state_changing_requests"] == 3


def test_authz_call_budget_accounts_for_write_routes():
    budget = authz_modes.authz_call_budget({
        "mode": "function",
        "allow_state_changing": True,
        "routes": ["POST /api/admin/users", "GET /api/admin/settings", "DELETE /api/admin/users/1"],
    })
    assert budget["http_requests"] == 18
    assert budget["state_changing_requests"] == 12


def test_browser_workflow_advertised_writes_matches_default_reservation():
    spec = CAPABILITY_REGISTRY.require("browser.workflow")
    assert spec.budget_cost["state_changing_requests"] == 12


def test_full_hunt_permission_bound_and_authority_flags():
    for flag in (
        "allow_identity_headers",
        "allow_proxy_override_headers",
        "allow_crafted_auth_headers",
        "allow_auth_path_probes",
    ):
        assert flag in grant_authority.AUTHORITY_FLAGS

    bounds = permission_bounds.parse_bounds(["capability:full-hunt"])
    for sub_flag in (
        "active-testing",
        "state-changing",
        "oob",
        "account-creation",
        "tcp-discovery",
        "active-replay",
        "identity-headers",
        "proxy-headers",
        "crafted-auth-headers",
        "auth-path-probes",
    ):
        assert bounds.covers_capability(sub_flag), f"full-hunt must cover {sub_flag}"


def test_authenticated_batch_records_credential_references():
    context = {
        "credential_refs": [
            {
                "source": "credential_profiles",
                "profile_id": "11111111-1111-4111-8111-111111111111",
                "profile_version": 2,
                "principal_slot": "primary",
                "allowed_capabilities": ["http.request"],
            }
        ]
    }
    refs = credential_uses.action_credential_references(
        "http.concurrent_batch",
        {"as_principal": "primary", "request": {"method": "GET", "path": "/me"}, "count": 2},
        context,
    )
    assert len(refs) == 1
    assert refs[0][0] == "primary"
    assert refs[0][1]["profile_id"] == "11111111-1111-4111-8111-111111111111"


@pytest.mark.asyncio
async def test_http_concurrent_batch_cancels_before_dispatch():
    from api.runtime.models import TargetBinding

    target = TargetBinding(
        target_id="t1",
        target_kind="web",
        canonical_host="example.test",
        allowed_origins=("https://example.test",),
        allowed_addresses=("93.184.216.34",),
        scope_receipt_id=None,
    )
    with patch("api.capabilities.http_batch.execute_bound_http_request", new_callable=AsyncMock) as mock_req:
        result = await http_batch.execute_concurrent_http_batch(
            "https://example.test",
            {"request": {"method": "GET", "path": "/slow"}, "count": 4},
            target=target,
            policy={"active_testing": True},
            cancelled=lambda: True,
        )
    assert result["status"] == "cancelled"
    assert result["execution_started"] is False
    mock_req.assert_not_called()


def test_asm_probe_curl_config_strips_newlines_against_directive_injection():
    cfg = asm_inventory._probe_auth_curl_config({
        "auth_header": "Bearer tok\noutput = /tmp/pwned",
        "auth_cookies": "sid=1\r\nurl = http://169.254.169.254/",
    })
    assert "\r" not in cfg
    lines = cfg.splitlines()
    assert len(lines) == 2
    assert lines[0].startswith('header = "')
    assert lines[1].startswith('cookie = "')


def test_asm_claimable_count_accepts_check_family():
    sig = inspect.signature(asm_inventory.claimable_count)
    assert "check_family" in sig.parameters


def test_asm_schedule_options_allow_standing_authorization_without_pasted_receipt():
    normalized = schedules_router._resolve_asm_schedule_options({
        "batch_size": 25,
        "stale_days": 14,
        "check_family": "sqli",
    })
    assert normalized["batch_size"] == 25
    assert normalized["stale_days"] == 14
    assert normalized["check_family"] == "sqli"
    assert "approval_receipt_id" not in normalized


def test_tenant_schema_asm_parent_mappings():
    by_table = dict(tenant_schema.CHILD_TENANT_TABLES)
    assert by_table["scan_campaigns"] == (("target_id", "targets"),)
    assert by_table["asm_endpoint_attempts"] == (
        ("endpoint_id", "target_endpoints"),
        ("scan_id", "scans"),
    )


def test_gungnir_zero_hit_timeout_does_not_mask_total_discovery_failure():
    async def _run():
        with (
            patch.object(subdomain_discovery, "check_gungnir_available", new=AsyncMock(return_value=True)),
            patch.object(subdomain_discovery, "gungnir_scan", new=AsyncMock(return_value={"subdomains": [], "error": None})),
            patch.object(subdomain_discovery, "subfinder_scan", new=AsyncMock(return_value={"subdomains": [], "error": "subfinder failed"})),
            patch.object(subdomain_discovery, "check_certificate_transparency", new=AsyncMock(return_value={"subdomains": [], "error": "crt.sh 503"})),
        ):
            return await subdomain_discovery.discover_subdomains("example.test")

    res = asyncio.run(_run())
    assert res["sources_answered"] == []
    assert "subfinder" in res["source_errors"]
    assert "crtsh" in res["source_errors"]


def test_v2_asm_completion_telemetry_counts_as_completed_in_attempt_coverage():
    from api.scan.asm_batch_helpers import record_canonical_v2_asm_completion

    captured = {}

    class _FakeAsmInventory:
        ENDPOINT_ATTEMPT_SCHEMA_V1 = asm_inventory.ENDPOINT_ATTEMPT_SCHEMA_V1

        async def mark_tested(self, conn, endpoint_ids, *, verdict):
            captured["verdict"] = verdict

        async def record_endpoint_attempts(self, conn, endpoint_ids, **kwargs):
            captured.update(kwargs)

    asyncio.run(
        record_canonical_v2_asm_completion(
            object(),
            _FakeAsmInventory(),
            endpoint_ids=["00000000-0000-0000-0000-000000000001"],
            findings=[],
            result={"canonical_action_execution": {"actions": [{"status": "completed"}]}},
            scan_id="00000000-0000-0000-0000-000000000002",
            parent_id=None,
            campaign_id=None,
            worker_id="w1",
            auth_state="anonymous",
            check_family="sqli",
            started_at=None,
            completed_at=None,
        )
    )
    assert captured["verdict"] == "clean"
    assert (
        asm_inventory.normalize_attempt_status_for_coverage(
            captured["status"], captured["scanner_telemetry_json"]
        )
        == "completed"
    )

