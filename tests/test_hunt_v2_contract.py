from __future__ import annotations

import sys

from tests.api_sources import (
    api_tree_source, definition_source, route_is_declared, route_source,
)
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "api"))

from hunt.contracts import capability_manifest
from hunt.start_contract import HUNT_BUDGET_PROFILES, normalize_hunt_start_payload
from runtime.capability_registry import CAPABILITY_REGISTRY


def _contract(
    target_kind: str,
    *,
    budget_profile: str = "balanced",
    active: bool = False,
    credentials_requested: bool = False,
    budgets: dict[str, int] | None = None,
    policy_overrides: dict[str, object] | None = None,
):
    return normalize_hunt_start_payload({
        "schema_version": "hunt-start/v2",
        "target_id": "target-1",
        "target_kind": target_kind,
        "goal": "Inspect the target",
        "budget_profile": budget_profile,
        "budgets": budgets or {},
        "policy": {
            "active_testing": active,
            "authorization_confirmed": active or credentials_requested,
            "approval_receipt_id": "receipt" if active or credentials_requested else None,
            **(policy_overrides or {}),
        },
        "credential_refs": (
            {"ssh_credential_profile_id": "credential-1"}
            if credentials_requested else {}
        ),
        "capabilities": [],
        "request_collection_ids": [],
    })


def test_hunt_without_receipt_is_passive_and_target_filtered():
    contract = _contract("web")
    names = {
        item["name"]
        for item in capability_manifest(contract, credentials_available=False)
    }
    assert contract.policy.active_testing is False
    assert "web.probe" in names
    assert "http.request" in names
    assert "tls.inspect" not in names
    assert "collections.replay_safe" in names
    assert "templates.scan" not in names
    assert "ports.discover" not in names


def test_hunt_with_valid_receipt_gets_active_capabilities_but_never_mutation():
    contract = _contract(
        "device", budget_profile="thorough", active=True,
        credentials_requested=True,
        policy_overrides={"allow_state_changing_http": False, "network_discovery": False},
    )
    capabilities = capability_manifest(contract, credentials_available=True)
    assert contract.policy.active_testing is True
    assert contract.policy.allow_state_changing_http is False
    names = {item["name"] for item in capabilities}
    assert names >= {"device.inspect", "device.http.probe", "device.scan", "device.ssh.propose"}
    assert "device.ssh.execute_confirmed" not in names
    # A device that serves HTTP now carries the web capabilities too, so the claim this test
    # protects is the one in its name: mutation authority was never asked for, so nothing
    # gated on it appears, whatever the target kind.
    assert {"web.probe", "web.crawl", "http.request"} <= names
    assert not names & {
        spec.name for spec in CAPABILITY_REGISTRY.list(include_active=True)
        if spec.risk_tier == "mutation"
        or spec.required_approval == "state_changing_http"
        or spec.placement_requirements.get("state_changing_http")
    }
    assert not names & {"ports.discover", "service.fingerprint", "service.nse_check"}, (
        "network discovery was not granted"
    )


def test_device_ssh_proposal_requires_bound_credentials():
    contract = _contract("device", budget_profile="thorough", active=True)
    assert "device.ssh.propose" not in {
        item["name"]
        for item in capability_manifest(contract, credentials_available=False)
    }


def test_known_ssh_service_does_not_require_or_enable_discovery():
    contract = _contract(
        "network", active=True, credentials_requested=True,
        policy_overrides={"network_discovery": False},
    )
    names = {item["name"] for item in capability_manifest(contract, credentials_available=True)}
    assert {"ssh.connect", "ssh.exec"} <= names
    assert not names & {"ports.discover", "service.fingerprint", "service.nse_check", "device.scan"}
    assert contract.policy.network_discovery is False
    assert contract.resolved_budget["max_tcp_ports"] > 0
    assert contract.resolved_budget["max_udp_ports"] == 0


def test_non_ssh_credentials_never_retain_network_budgets_without_discovery():
    from dataclasses import replace
    contract = replace(
        _contract("web", active=True, credentials_requested=True, policy_overrides={"network_discovery": False}),
        credential_refs={"primary_credential_profile_id": "web-profile"},
    )
    assert contract.resolved_budget["max_hosts"] == 0
    assert contract.resolved_budget["max_tcp_ports"] == 0
    assert contract.resolved_budget["max_udp_ports"] == 0
    names = {item["name"] for item in capability_manifest(contract, credentials_available=True)}
    assert not names & {"ssh.exec", "ssh.connect", "ports.discover", "service.fingerprint", "service.nse_check"}


def test_hunt_budget_profile_is_bounded():
    contract = _contract("api", budget_profile="fast")
    fast = HUNT_BUDGET_PROFILES["fast"]
    assert contract.resolved_budget_object.max_capability_calls == fast.max_capability_calls
    assert contract.resolved_budget_object.max_candidates == fast.max_candidates


def test_zero_ceiling_removes_capabilities_that_require_that_dimension():
    passive = _contract("web", budgets={"max_browser_actions": 0})
    passive_names = {
        item["name"]
        for item in capability_manifest(passive, credentials_available=False)
    }
    assert "browser.navigate" not in passive_names
    assert "browser.interact" not in passive_names

    active = _contract("web", active=True, budgets={"max_active_actions": 0})
    active_names = {
        item["name"]
        for item in capability_manifest(active, credentials_available=False)
    }
    assert "templates.scan" not in active_names
    assert "xss.verify" not in active_names


def test_hunt_actions_emit_capability_receipts_and_never_accept_raw_argv():
    root = Path(__file__).resolve().parents[1]
    api = api_tree_source()
    migration = (root / "api" / "retest_contract.py").read_text()

    assert route_is_declared("POST", "/hunts/{hunt_id}/capabilities/{capability_name:path}")
    assert route_is_declared("POST", "/hunts/{hunt_id}/shell-plans/{plan_id}/confirm")
    assert "capability_name=name" in api
    assert "adapter_name=str(spec.adapter)" in api
    assert '"used_after_reconciliation": reconciled_used' in api
    assert "reconcile_budget_snapshot" in api
    assert "_enqueue_canonical_network_capability" in api
    assert "hunt_id=str(run[\"id\"])" in api
    assert "reserve_budget_snapshot" in api
    assert 'action_name=f"hunt.capability:{name}"' in api
    assert "require_expiry=True" in api
    assert "require_target_binding=True" in api
    assert 'elif name == "http.request"' in api
    assert "inspect_tls_origin" in api
    assert "_hunt_tls_inspect" not in api
    # device_agent.validate_tool_call was only reachable from the deleted legacy
    # reply handler. Canonical Hunt validates every capability input through the
    # semantic registry before any reservation or action write.
    assert "validate_hunt_input" in api
    assert "ADD COLUMN IF NOT EXISTS capability_name" in migration
    assert "ADD COLUMN IF NOT EXISTS hunt_id" in migration
    assert "argv" not in capability_manifest(
        _contract("web", budget_profile="fast"),
        credentials_available=False,
    )[0]["input_schema"].get("properties", {})
