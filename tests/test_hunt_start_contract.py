from __future__ import annotations

import os
import sys

import pytest


sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "api"))

from hunt.start_contract import HUNT_BUDGET_PROFILES, HuntStartContractError, normalize_hunt_start_payload


def _payload(**overrides):
    value = {
        "schema_version": "hunt-start/v2",
        "target_id": "target-1",
        "target_kind": "web",
        "goal": "Find exploitable vulnerabilities.",
        "budget_profile": "balanced",
        "budgets": {"max_duration_seconds": 900, "max_http_requests": 500},
        "credential_refs": {},
        "capabilities": [],
        "request_collection_ids": ["collection-1"],
        "policy": {
            "active_testing": False,
            "allow_state_changing_http": False,
            "network_discovery": False,
            "authorization_confirmed": False,
        },
    }
    value.update(overrides)
    return value


def test_passive_hunt_contract_is_explicit_and_resolves_lowered_budget():
    contract = normalize_hunt_start_payload(_payload())
    assert contract.schema_version == "hunt-start/v2"
    assert contract.target_kind == "web"
    assert contract.budget_profile == "balanced"
    assert contract.budgets == {"max_duration_seconds": 900, "max_http_requests": 500}
    assert contract.resolved_budget["max_duration_seconds"] == 900
    assert contract.resolved_budget["max_http_requests"] == 500
    assert contract.resolved_budget["max_capability_calls"] == HUNT_BUDGET_PROFILES["balanced"].max_capability_calls
    assert contract.resolved_budget["max_active_actions"] == 0
    assert contract.resolved_budget["max_state_changing_requests"] == 0
    assert contract.resolved_budget["max_tcp_ports"] == 0
    assert contract.resolved_budget["max_udp_ports"] == 0
    assert contract.resolved_budget["max_hosts"] == 0
    assert contract.resolved_budget["max_oob_interactions"] == 0
    assert contract.resolved_budget["max_device_fragility_points"] == 0
    assert contract.policy.active_testing is False
    assert contract.request_collection_ids == ("collection-1",)


def test_policy_and_target_kind_are_mandatory_for_v2_admission():
    missing_policy = _payload()
    missing_policy.pop("policy")
    with pytest.raises(HuntStartContractError, match="policy is required"):
        normalize_hunt_start_payload(missing_policy)

    missing_kind = _payload(target_kind=None)
    with pytest.raises(HuntStartContractError, match="target_kind"):
        normalize_hunt_start_payload(missing_kind)


def test_active_network_and_mutation_authority_requires_confirmation_and_receipt():
    with pytest.raises(HuntStartContractError, match="authorization_confirmed"):
        normalize_hunt_start_payload(_payload(policy={"active_testing": True}))

    with pytest.raises(HuntStartContractError, match="approval receipt"):
        normalize_hunt_start_payload(_payload(policy={
            "active_testing": True,
            "authorization_confirmed": True,
        }))

    contract = normalize_hunt_start_payload(_payload(policy={
        "active_testing": True,
        "network_discovery": True,
        "allow_state_changing_http": True,
        "allow_oob_interactions": True,
        "authorization_confirmed": True,
        "approval_receipt_id": "approval-1",
    }))
    assert contract.policy.authorized is True
    assert contract.policy.network_discovery is True
    assert contract.policy.allow_state_changing_http is True
    assert contract.policy.allow_oob_interactions is True


@pytest.mark.parametrize("authority", [
    "network_discovery", "allow_state_changing_http", "allow_oob_interactions",
])
def test_a_sub_authority_enables_active_testing_rather_than_refusing(authority):
    """These refused with a 422 that told the operator to write one more boolean they had
    already implied. The authorization gate below is what actually decides."""
    contract = normalize_hunt_start_payload(_payload(policy={
        authority: True,
        "authorization_confirmed": True,
        "approval_receipt_id": "approval-1",
    }))
    assert contract.policy.active_testing is True
    assert getattr(contract.policy, authority) is True
    assert any("active_testing was enabled" in line for line in contract.adjustments)


def test_credential_references_require_explicit_authority_and_remain_opaque():
    with pytest.raises(HuntStartContractError, match="authorization_confirmed"):
        normalize_hunt_start_payload(_payload(
            credential_refs={"web_credential_profile_id": "credential-1"},
        ))

    contract = normalize_hunt_start_payload(_payload(
        credential_refs={
            "ssh_credential_profile_id": "credential-1",
            "service_credential_profile_id": "credential-2",
        },
        target_kind="device",
        policy={
            "authorization_confirmed": True,
            "approval_receipt_id": "approval-1",
        },
    ))
    assert contract.credential_refs == {
        "ssh_credential_profile_id": "credential-1",
        "service_credential_profile_id": "credential-2",
    }
    assert "password" not in repr(contract.public_dict()).lower()

    with pytest.raises(HuntStartContractError, match="distinct profile IDs"):
        normalize_hunt_start_payload(_payload(
            credential_refs={
                "primary_credential_profile_id": "credential-1",
                "secondary_credential_profile_id": "credential-1",
            },
            policy={
                "authorization_confirmed": True,
                "approval_receipt_id": "approval-1",
            },
        ))


def test_budget_overrides_can_lower_but_not_raise_profile_limits():
    with pytest.raises(HuntStartContractError, match="exceeds the fast Hunt profile ceiling"):
        normalize_hunt_start_payload(_payload(
            budget_profile="fast",
            budgets={"max_http_requests": HUNT_BUDGET_PROFILES["fast"].max_http_requests + 1},
        ))
    contract = normalize_hunt_start_payload(_payload(
        budget_profile="fast",
        budgets={"max_http_requests": 250},
    ))
    assert contract.resolved_budget["max_http_requests"] == 250
    assert contract.resolved_budget["max_duration_seconds"] == HUNT_BUDGET_PROFILES["fast"].max_duration_seconds


def test_zeroable_hunt_dimensions_accept_zero_but_mandatory_dimensions_do_not():
    contract = normalize_hunt_start_payload(_payload(budgets={
        "max_browser_actions": 0,
        "max_state_changing_requests": 0,
        "max_tcp_ports": 0,
        "max_udp_ports": 0,
        "max_hosts": 0,
        "max_oob_interactions": 0,
        "max_device_fragility_points": 0,
        "max_active_actions": 0,
    }))
    assert all(value == 0 for value in contract.budgets.values())

    for dimension in (
        "max_duration_seconds",
        "max_capability_calls",
        "max_http_requests",
        "max_candidates",
        "max_verifications",
    ):
        with pytest.raises(HuntStartContractError, match="positive integer"):
            normalize_hunt_start_payload(_payload(budgets={dimension: 0}))


def test_budget_cannot_restore_authority_disabled_by_policy_or_target_kind():
    for dimension in (
        "max_state_changing_requests",
        "max_tcp_ports",
        "max_udp_ports",
        "max_hosts",
        "max_oob_interactions",
        "max_device_fragility_points",
        "max_active_actions",
    ):
        # Funding a dimension never grants its authority. It now resolves to zero and says
        # so, instead of refusing the whole request only when the number was written down.
        contract = normalize_hunt_start_payload(_payload(budgets={dimension: 1}))
        assert contract.resolved_budget[dimension] == 0
        assert any(
            "resolved to 0" in line and dimension in line
            for line in contract.adjustments
        ), contract.adjustments

    active = normalize_hunt_start_payload(_payload(
        budgets={
            "max_state_changing_requests": 1,
            "max_tcp_ports": 1,
            "max_udp_ports": 1,
            "max_hosts": 1,
            "max_oob_interactions": 1,
            "max_active_actions": 1,
        },
        policy={
            "active_testing": True,
            "allow_state_changing_http": True,
            "network_discovery": True,
            "allow_oob_interactions": True,
            "authorization_confirmed": True,
            "approval_receipt_id": "approval-1",
        },
    ))
    assert active.resolved_budget["max_state_changing_requests"] == 1
    assert active.resolved_budget["max_tcp_ports"] == 1
    assert active.resolved_budget["max_oob_interactions"] == 1


def test_unknown_top_level_policy_budget_and_credential_fields_fail_closed():
    with pytest.raises(HuntStartContractError, match="unsupported Hunt start fields"):
        normalize_hunt_start_payload(_payload(shell=True))
    with pytest.raises(HuntStartContractError, match="unsupported Hunt policy fields"):
        normalize_hunt_start_payload(_payload(policy={"shell": True}))
    with pytest.raises(HuntStartContractError, match="unsupported budget fields"):
        normalize_hunt_start_payload(_payload(budgets={"unlimited": 1}))
    with pytest.raises(HuntStartContractError, match="unsupported credential reference fields"):
        normalize_hunt_start_payload(_payload(
            credential_refs={"raw_password": "secret"},
            policy={
                "authorization_confirmed": True,
                "approval_receipt_id": "approval-1",
            },
        ))


def test_goal_and_objective_aliases_cannot_conflict():
    with pytest.raises(HuntStartContractError, match="goal and objective conflict"):
        normalize_hunt_start_payload(_payload(objective="A different objective"))
    contract = normalize_hunt_start_payload(_payload(goal=None, objective="Inspect the API"))
    assert contract.goal == "Inspect the API"


def test_v2_contract_has_no_legacy_downgrade_path():
    contract = normalize_hunt_start_payload(_payload())

    assert not hasattr(contract, "legacy_payload")


def test_active_testing_defaults_standard_active_capabilities_unless_opted_out(monkeypatch):
    # Omitted sub-flags default to True when active_testing=True
    active = normalize_hunt_start_payload(_payload(
        policy={
            "active_testing": True,
            "authorization_confirmed": True,
            "approval_receipt_id": "approval-1",
        },
    ))
    assert active.policy.active_testing is True
    assert active.policy.allow_state_changing_http is True
    assert active.policy.network_discovery is True
    assert active.policy.allow_oob_interactions is True
    # High-risk / off-target authorities stay opt-in (False) by default
    assert active.policy.allow_account_creation is False
    assert active.policy.allow_identity_headers is False
    assert active.policy.allow_direct_origin is False
    assert active.resolved_budget["max_state_changing_requests"] > 0
    assert active.resolved_budget["max_tcp_ports"] > 0
    assert active.resolved_budget["max_oob_interactions"] > 0

    # Explicit false is always honored
    narrowed = normalize_hunt_start_payload(_payload(
        policy={
            "active_testing": True,
            "allow_state_changing_http": False,
            "network_discovery": False,
            "allow_oob_interactions": False,
            "authorization_confirmed": True,
            "approval_receipt_id": "approval-1",
        },
    ))
    assert narrowed.policy.active_testing is True
    assert narrowed.policy.allow_state_changing_http is False
    assert narrowed.policy.network_discovery is False
    assert narrowed.policy.allow_oob_interactions is False
    assert narrowed.resolved_budget["max_state_changing_requests"] == 0
    assert narrowed.resolved_budget["max_oob_interactions"] == 0

    # Out-of-band approvals default to False on OSS and flip with SHAKERSCAN_HUNT_OUT_OF_BAND_APPROVALS
    from hunt.start_contract import hunt_start_public_contract
    monkeypatch.delenv("SHAKERSCAN_HUNT_OUT_OF_BAND_APPROVALS", raising=False)
    assert hunt_start_public_contract()["hunt_out_of_band_approvals"] is False
    monkeypatch.setenv("SHAKERSCAN_HUNT_OUT_OF_BAND_APPROVALS", "true")
    assert hunt_start_public_contract()["hunt_out_of_band_approvals"] is True
