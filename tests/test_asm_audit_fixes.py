"""Regression tests for PR #885 review findings and ASM P0/P1 audit fixes."""
from __future__ import annotations

import asyncio
from contextlib import nullcontext
import inspect
from pathlib import Path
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


def test_asm_auth_focus_keeps_credentials_required_and_read_only_v2_authority():
    from api.targets import router as targets

    with pytest.raises(targets.HTTPException) as exc:
        targets._enforce_asm_family_preconditions("auth", {}, exploit_depth=False)
    assert exc.value.status_code == 400 and "primary user credentials" in exc.value.detail
    guard = {"canonical_host": "app.test", "allowed_origins": ["https://app.test"],
             "allowed_addresses": ["192.0.2.1"], "environment": "production"}
    with patch.object(targets, "_freeze_scan_target_binding", new=AsyncMock(return_value=guard)):
        opts, contract = asyncio.run(targets._canonical_asm_scan_options(
            target_id="00000000-0000-0000-0000-000000000099", target_url="https://app.test",
            base_options={"asm_check_family": "auth", "scan_policy": {"allow_state_changing_http": True}},
            check_family="auth",
        ))
    assert opts["asm_check_family"] == "auth"
    assert tuple(contract.policy.include_families) == ("authz_surface",)
    assert contract.policy.allow_state_changing_http is False
    assert contract.policy.approval_receipt_id is None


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


def test_v2_asm_zero_attempted_candidates_never_marks_endpoints_clean():
    from api.scan.asm_batch_helpers import (
        canonical_v2_asm_batch_completed,
        project_canonical_v2_endpoint_outcomes,
    )

    synthetic_report = {
        "canonical_action_execution": {"actions": [{"status": "success"}]},
        "coverage": {
            "status": "complete",
            "reasons": ["selected_family_no_candidates"],
            "family_coverage": [
                {
                    "family": "sqli",
                    "reason": "no_candidates",
                    "coverage_status": "complete",
                    "planned_candidates": 0,
                    "attempted_candidates": 0,
                    "unattempted_candidates": 0,
                }
            ],
        },
    }
    assert canonical_v2_asm_batch_completed(synthetic_report) is False
    claimed = [
        {"id": "00000000-0000-0000-0000-000000000001", "method": "GET", "path": "/robots.txt"},
        {"id": "00000000-0000-0000-0000-000000000002", "method": "GET", "path": "/healthcheck"},
    ]
    outcomes = project_canonical_v2_endpoint_outcomes(
        claimed=claimed,
        work_manifests=[],
        observation_rows=[],
        check_family="sqli",
        result=synthetic_report,
        normalize_path=asm_inventory.normalize_path,
    )
    for eid in ("00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000002"):
        assert outcomes[eid]["outcome"] == "no_evidence"
        assert outcomes[eid]["ledger_status"] == "partial"
        assert outcomes[eid]["per_endpoint_telemetry"] is False


def test_v2_asm_per_endpoint_receipt_evidence_separates_completed_auth_blocked_and_unattempted():
    from api.scan.asm_batch_helpers import record_canonical_v2_asm_evidence

    claimed = [
        {"id": "00000000-0000-0000-0000-000000000001", "method": "GET", "path": "/books/v1/42"},
        {"id": "00000000-0000-0000-0000-000000000002", "method": "GET", "path": "/users/v1/alice"},
        {"id": "00000000-0000-0000-0000-000000000003", "method": "GET", "path": "/robots.txt"},
    ]
    manifests = [
        {
            "kind": "candidate",
            "content_json": {
                "entries": [
                    {
                        "candidate_id": "cand-books",
                        "method": "GET",
                        "canonical_path": "/books/v1/{int}",
                        "family_hints": ["sqli"],
                    },
                    {
                        "candidate_id": "cand-users",
                        "method": "GET",
                        "canonical_path": "/users/v1/alice",
                        "family_hints": ["sqli"],
                    },
                ]
            },
        }
    ]
    observations = [
        {
            "action_id": "verify.sqli.r01",
            "observations_json": [
                {
                    "kind": "candidate_attempt",
                    "family": "sqli",
                    "candidate_id": "cand-books",
                    "attempt_id": "att-1",
                    "status": "success",
                    "budget_consumed": {"http_requests": 4},
                },
                {
                    "kind": "candidate_attempt",
                    "family": "sqli",
                    "candidate_id": "cand-users",
                    "attempt_id": "att-2",
                    "status": "partial",
                    "verdict": "inconclusive",
                    "inconclusive_reason": "authentication_required",
                    "budget_consumed": {"http_requests": 1},
                },
            ],
        }
    ]

    class _FakeConn:
        transaction = staticmethod(nullcontext)

        async def fetch(self, sql, *_args):
            if "scan_work_manifests" in sql:
                return manifests
            return observations

    recorded_attempts = []
    tested_calls = []
    partial_calls = []

    class _FakeAsmInventory:
        ENDPOINT_ATTEMPT_SCHEMA_V1 = asm_inventory.ENDPOINT_ATTEMPT_SCHEMA_V1
        normalize_path = staticmethod(asm_inventory.normalize_path)

        async def record_endpoint_attempts(self, conn, endpoint_ids, **kwargs):
            recorded_attempts.append((list(endpoint_ids), kwargs))
            return len(endpoint_ids)

        async def mark_tested(self, conn, endpoint_ids, *, verdict, lease_owner=None):
            tested_calls.append((list(endpoint_ids), verdict, lease_owner))
            return len(endpoint_ids)

        async def mark_partial(self, conn, endpoint_ids, *, verdict, lease_owner=None):
            partial_calls.append((list(endpoint_ids), verdict, lease_owner))
            return len(endpoint_ids)

    completed_n, incomplete_n = asyncio.run(
        record_canonical_v2_asm_evidence(
            _FakeConn(),
            _FakeAsmInventory(),
            claimed=claimed,
            findings=[],
            result={"coverage": {"status": "partial", "reasons": ["authentication_required"]}},
            scan_id="00000000-0000-0000-0000-000000000099",
            parent_id=None,
            campaign_id=None,
            worker_id="w1",
            auth_state="anonymous",
            check_family="sqli",
            started_at=None,
            completed_at=None,
            lease_owner="job-owner-1",
        )
    )
    assert (completed_n, incomplete_n) == (1, 2)
    assert tested_calls == [(["00000000-0000-0000-0000-000000000001"], "clean", "job-owner-1")]
    partial_map = {ids[0]: (verdict, owner) for ids, verdict, owner in partial_calls}
    assert partial_map["00000000-0000-0000-0000-000000000002"] == ("auth_blocked", "job-owner-1")
    assert partial_map["00000000-0000-0000-0000-000000000003"] == ("missing_endpoint_telemetry", "job-owner-1")

    by_eid = {ids[0]: kw for ids, kw in recorded_attempts}
    assert (
        asm_inventory.normalize_attempt_status_for_coverage(
            by_eid["00000000-0000-0000-0000-000000000001"]["status"],
            by_eid["00000000-0000-0000-0000-000000000001"]["scanner_telemetry_json"],
        )
        == "completed"
    )
    assert by_eid["00000000-0000-0000-0000-000000000002"]["status"] == "auth_failed"
    assert by_eid["00000000-0000-0000-0000-000000000003"]["status"] == "partial"


def test_pinned_resolve_arg_uses_real_action_scope_policy():
    with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]):
        assert asm_inventory._pinned_resolve_arg("https://example.test/api") == "example.test:443:93.184.216.34"
    with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("169.254.169.254", 80))]):
        assert asm_inventory._pinned_resolve_arg("http://metadata.test/latest") == ""
    with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("127.0.0.1", 80))]):
        assert asm_inventory._pinned_resolve_arg("http://localhost.test/") == ""


def test_permission_bounds_do_not_escalate_narrow_capabilities():
    from api.hunt.permission_bounds import parse_bounds

    narrow = parse_bounds(["capability:state-changing"])
    assert narrow.covers_capability("state-changing") is True
    assert narrow.covers_capability("active-replay") is False
    assert narrow.covers_capability("active-testing") is False
    assert narrow.covers_capability("account-creation") is False
    assert narrow.covers_capability("full-hunt") is False

    full = parse_bounds(["capability:full-hunt"])
    assert full.covers_capability("state-changing") is True
    assert full.covers_capability("proxy-headers") is True
    assert full.covers_capability("crafted-auth-headers") is True
    assert full.covers_capability("auth-path-probes") is True
    assert full.covers_capability("unknown-flag") is False


def test_mark_tested_and_mark_partial_enforce_lease_owner_guard():
    executed = []

    class _FakeConn:
        async def execute(self, sql, *args):
            executed.append((sql, args))
            return "UPDATE 1"

    asyncio.run(asm_inventory.mark_tested(_FakeConn(), ["e1"], verdict="clean", lease_owner="owner-A"))
    asyncio.run(asm_inventory.mark_partial(_FakeConn(), ["e1"], verdict="error", lease_owner="owner-A"))
    assert len(executed) == 2
    for sql, args in executed:
        assert "test_status = 'in_progress'" in sql
        assert "lease_owner = $3" in sql
        assert "lease_expires_at > NOW()" in sql
        assert args[2] == "owner-A"


def test_gungnir_asm_policy_inheritance_is_tenant_isolated():
    src = Path("api/gungnir_worker.py").read_text(encoding="utf-8")
    assert "RETURNING id, tenant_id" in src
    assert "AND tenant_id = $3" in src
    assert "WHERE t.id = $1 AND t.tenant_id = $3" in src


