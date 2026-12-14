from __future__ import annotations

from dataclasses import replace

import os
import sys

import pytest


sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "api"))

from scan.contracts import (
    BUDGET_PROFILES, bind_scan_scope_receipt, public_scan_contract,
    resolve_scan_contract,
)


def test_canonical_scan_defaults_to_balanced_passive_v2():
    contract = resolve_scan_contract()
    assert contract.generation == "v2"
    assert contract.budget_profile == "balanced"
    assert contract.budget.max_duration_seconds == 3_600
    assert contract.budget.max_http_requests == 20_000
    assert contract.policy.active_testing is False
    assert contract.execution_plan.engine == "scan"
    assert contract.execution_plan.generation == "v2"
    assert contract.execution_plan.family_preset == "passive"
    assert contract.execution_plan.requested_families == ()
    # Read-only exposure checks are passive traffic (ADR 0001) and part of the default.
    assert contract.execution_plan.resolved_families == (
        "recon", "nuclei_passive", "sensitive_exposure",
    )
    assert contract.policy.include_families == ("recon", "nuclei_passive", "sensitive_exposure")
    assert not hasattr(contract, "execution_scan_type")
    assert not hasattr(contract, "legacy_scan_type")
    assert not hasattr(contract, "deprecations")


def test_validated_scope_binding_rebuilds_plan_and_flattened_snapshots():
    contract = resolve_scan_contract(
        budget_profile="fast",
        policy={"active_testing": True, "allow_state_changing_http": True},
        approval_receipt_id="approval-1",
    )
    original_digest = contract.execution_plan.digest

    bound = bind_scan_scope_receipt(contract, "scope-1")
    metadata = bound.option_metadata()

    assert bound.policy.scope_receipt_id == "scope-1"
    assert metadata["scan_policy"]["scope_receipt_id"] == "scope-1"
    assert metadata["scan_execution_plan"]["policy"]["scope_receipt_id"] == "scope-1"
    assert metadata["scan_execution_plan_digest"] == bound.execution_plan.digest
    assert metadata["scan_execution_plan_digest"] != original_digest


def test_contract_resolver_has_no_legacy_translation_argument():
    with pytest.raises(TypeError, match="legacy_scan_type"):
        resolve_scan_contract(legacy_scan_type="smart")


def test_budget_profile_changes_ceilings_not_engine_or_policy_semantics():
    fast = resolve_scan_contract(budget_profile="fast", policy={"active_testing": True})
    thorough = resolve_scan_contract(budget_profile="thorough", policy={"active_testing": True})
    # The one policy difference: the standard active set runs the active templates on thorough.
    assert set(thorough.policy.include_families) - set(fast.policy.include_families) == {"nuclei_active"}
    assert replace(fast.policy, include_families=()) == replace(thorough.policy, include_families=())
    assert fast.budget.max_http_requests < thorough.budget.max_http_requests
    assert fast.execution_plan.engine == thorough.execution_plan.engine == "scan"
    assert not hasattr(fast, "execution_scan_type")
    assert not hasattr(thorough, "execution_scan_type")


def test_active_permission_changes_policy_not_scan_identity():
    passive = resolve_scan_contract(budget_profile="balanced")
    active = resolve_scan_contract(
        budget_profile="balanced", policy={"active_testing": True, "preset": "passive"},
        approval_receipt_id="approval-1",
    )
    assert passive.execution_plan.engine == active.execution_plan.engine == "scan"
    assert passive.execution_plan.schema_version == active.execution_plan.schema_version
    assert passive.policy.active_testing is False
    assert active.policy.active_testing is True
    # Permission alone does not change the family set the operator chose.
    assert active.execution_plan.resolved_families == (
        "recon", "nuclei_passive", "sensitive_exposure",
    )
    assert passive.execution_plan.digest != active.execution_plan.digest
    # Without a chosen preset, permission selects the standard active set, and
    # the run is still the one Scan engine.
    implied = resolve_scan_contract(
        budget_profile="balanced", policy={"active_testing": True}, approval_receipt_id="approval-1",
    )
    assert implied.execution_plan.engine == "scan"
    assert "xss" in implied.execution_plan.resolved_families


def test_advanced_limits_are_resolved_and_bounded():
    contract = resolve_scan_contract(
        budget_profile="balanced",
        advanced={"max_http_requests": 4_000, "max_workers": 3, "max_endpoints": 1_000},
    )
    assert contract.budget.max_http_requests == 4_000
    assert contract.budget.max_workers == 3
    assert contract.budget.max_endpoints == 1_000
    with pytest.raises(ValueError, match="profile ceiling"):
        resolve_scan_contract(
            budget_profile="balanced", advanced={"max_http_requests": 25_000},
        )
    with pytest.raises(ValueError):
        resolve_scan_contract(advanced={"max_workers": 129})
    with pytest.raises(ValueError):
        resolve_scan_contract(advanced={"new_scan_mode": "smart-plus"})


def test_host_and_mutation_budgets_are_independent_first_class_authority():
    passive = resolve_scan_contract(
        budget_profile="fast", advanced={"max_hosts": 7},
    )
    assert passive.budget.max_hosts == 7
    assert passive.budget.max_state_changing_requests == 0

    active = resolve_scan_contract(
        budget_profile="fast",
        policy={
            "active_testing": True,
            "allow_state_changing_http": True,
        },
        approval_receipt_id="approval-1",
        advanced={"max_state_changing_requests": 9, "max_hosts": 6},
    )
    assert active.budget.max_state_changing_requests == 9
    assert active.budget.max_hosts == 6
    assert active.budget.ledger_limits()["state_changing_requests"] == 9
    assert active.budget.ledger_limits()["hosts_attempted"] == 6

    narrowed = resolve_scan_contract(
        budget_profile="balanced",
        policy={
            "active_testing": True,
            "allow_state_changing_http": True,
        },
        approval_receipt_id="approval-1",
        advanced={"max_http_requests": 40, "max_endpoints": 12},
    )
    assert narrowed.budget.max_state_changing_requests == 40
    assert narrowed.budget.max_hosts == 12

    with pytest.raises(ValueError, match="state-changing HTTP authority"):
        resolve_scan_contract(advanced={"max_state_changing_requests": 1})


def test_active_state_change_family_and_network_policy_fail_closed():
    with pytest.raises(ValueError, match="state-changing"):
        resolve_scan_contract(policy={"allow_state_changing_http": True})
    with pytest.raises(ValueError, match="target-bound approval receipt"):
        resolve_scan_contract(policy={
            "active_testing": True,
            "allow_state_changing_http": True,
        })
    with pytest.raises(ValueError, match="must not overlap"):
        resolve_scan_contract(
            policy={"include_families": ["xss"], "exclude_families": ["xss"]}
        )
    with pytest.raises(ValueError, match="network_discovery requires active_testing"):
        resolve_scan_contract(policy={"network_discovery": True})
    with pytest.raises(ValueError, match="target-bound approval receipt"):
        resolve_scan_contract(policy={"active_testing": True, "network_discovery": True})


def test_family_policy_uses_only_canonical_registry_names():
    contract = resolve_scan_contract(policy={
        "active_testing": True,
        "include_families": ["sql-injection", "XSS"],
        "exclude_families": ["nuclei"],
    })
    assert contract.execution_plan.requested_families == ("sqli", "xss")
    # The standard active set is implied by the permission; the explicit
    # families join it rather than replace it.
    assert contract.execution_plan.resolved_families == (
        "recon", "nuclei_passive", "xss", "sqli", "sensitive_exposure",
    )
    assert contract.policy.include_families == (
        "recon", "nuclei_passive", "xss", "sqli", "sensitive_exposure",
    )
    assert contract.policy.exclude_families == ("nuclei_active",)
    assert resolve_scan_contract(
        policy={"include_families": ["all"]},
    ).policy.include_families == ("recon", "nuclei_passive", "sensitive_exposure")
    with pytest.raises(ValueError, match="unknown family"):
        resolve_scan_contract(policy={"include_families": ["legacy_magic"]})
    with pytest.raises(ValueError, match="cannot contain all"):
        resolve_scan_contract(policy={"exclude_families": ["all"]})
    with pytest.raises(ValueError, match="not implemented by canonical Scan"):
        resolve_scan_contract(policy={"include_families": ["headers"]})
    with pytest.raises(ValueError, match="active_testing is required"):
        resolve_scan_contract(policy={"include_families": ["xss"]})


def test_standard_active_and_custom_presets_resolve_once():
    standard = resolve_scan_contract(policy={
        "preset": "standard_active",
        "active_testing": True,
    })
    assert standard.execution_plan.requested_families == ()
    assert standard.execution_plan.resolved_families == (
        "recon", "nuclei_passive", "xss", "sqli", "sensitive_exposure",
    )
    assert standard.policy.include_families == standard.execution_plan.resolved_families
    # Allowing active testing without naming a preset is a request for the
    # standard active set, not a passive run that happens to be permitted.
    implied = resolve_scan_contract(policy={"active_testing": True})
    assert implied.execution_plan.family_preset == "standard_active"
    assert implied.execution_plan.resolved_families == standard.execution_plan.resolved_families
    assert resolve_scan_contract(policy={"active_testing": False}).execution_plan.family_preset == "passive"
    explicit = resolve_scan_contract(policy={"active_testing": True, "preset": "passive"})
    assert explicit.execution_plan.resolved_families == (
        "recon", "nuclei_passive", "sensitive_exposure",
    )

    custom = resolve_scan_contract(policy={
        "preset": "custom",
        "active_testing": True,
        "include_families": ["sqli"],
    })
    assert custom.execution_plan.requested_families == ("sqli",)
    assert custom.execution_plan.resolved_families == ("sqli",)
    with pytest.raises(ValueError, match="at least one"):
        resolve_scan_contract(policy={"preset": "custom"})
    with pytest.raises(ValueError, match="requires active_testing"):
        resolve_scan_contract(policy={"preset": "standard_active"})


def test_public_scan_contract_generates_ui_vocabulary_from_server_sources():
    contract = public_scan_contract()

    assert contract["schema_version"] == "scan-public-contract/v1"
    assert contract["engine"] == "scan"
    assert list(contract["budget_profiles"]) == ["fast", "balanced", "thorough", "deep"]
    assert [item["name"] for item in contract["families"]] == [
        "recon", "nuclei_passive", "nuclei_active", "xss", "sqli", "bola",
        "sensitive_exposure", "nosqli", "authz_surface", "graphql", "recon_active",
        "server_injection",
    ]
    assert contract["passive_coverage"]["default_families"] == [
        "recon", "nuclei_passive", "sensitive_exposure",
    ]
    assert contract["family_presets"]["standard_active"] == [
        "recon", "nuclei_passive", "xss", "sqli", "sensitive_exposure",
    ]
    assert "legacy_capability" not in contract["credentials"]
    assert "http.request" in contract["credentials"]["semantic_capabilities"]
    assert contract["request_collections"]["replay_policies"] == [
        "confirmed_active", "discovery_only", "safe_authentication", "safe_reads",
    ]
    state_limit = next(
        item for item in contract["advanced_limits"]
        if item["name"] == "max_state_changing_requests"
    )
    assert state_limit["minimum"] == 0
    assert state_limit["profile_ceilings"]["balanced"] == 20_000


def test_network_discovery_is_explicitly_authorized_and_unknown_profiles_reject():
    network = resolve_scan_contract(
        policy={"active_testing": True, "network_discovery": True},
        approval_receipt_id="approval-1",
    )
    assert network.policy.network_discovery is True
    assert network.execution_plan.engine == "scan"

    with pytest.raises(ValueError, match="budget_profile must be"):
        resolve_scan_contract(budget_profile="exhaustive")


def test_resolved_metadata_contains_only_canonical_plan_and_deprecation_data():
    contract = resolve_scan_contract(
        budget_profile="fast", policy={"subdomain_discovery": True},
        approval_receipt_id="approval-1",
    )
    metadata = contract.option_metadata()
    assert metadata["scan_generation"] == "v2"
    assert metadata["scan_engine"] == "scan"
    assert metadata["scan_policy"]["approval_receipt_id"] == "approval-1"
    assert metadata["resolved_scan_budget"]["max_duration_seconds"] == 1_800
    assert metadata["resolved_scan_budget"] == {
        **BUDGET_PROFILES["fast"].__dict__,
        "max_state_changing_requests": 0,
    }
    assert metadata["scan_execution_plan"]["engine"] == "scan"
    assert metadata["scan_execution_plan_digest"] == contract.execution_plan.digest
    assert "scan_compatibility" not in metadata
    assert "legacy_scan_type" not in metadata


def test_active_family_admission_is_derived_from_the_check_registry():
    """Every registry-active Scan family must require active_testing to select.

    This is asserted against the registry rather than a literal list because the
    defect it replaces was a second hardcoded set: sensitive_exposure, nosqli,
    and authz_surface were all is_active=True in the registry and all admissible
    under a passive policy, so a passive request could select active work.
    """
    from check_registry import get_check_family
    from scan.contracts import SCAN_V2_FAMILY_NAMES

    checked_active: set[str] = set()
    checked_passive: set[str] = set()
    for family in SCAN_V2_FAMILY_NAMES:
        spec = get_check_family(family)
        assert spec is not None, f"{family} is not in the check registry"
        policy = {
            "preset": "custom",
            "active_testing": False,
            "include_families": [family],
        }
        if spec.is_active:
            checked_active.add(family)
            with pytest.raises(ValueError, match="active_testing is required"):
                resolve_scan_contract(budget_profile="balanced", policy=policy)
        else:
            checked_passive.add(family)
            resolved = resolve_scan_contract(budget_profile="balanced", policy=policy)
            assert family in resolved.policy.include_families
    # Exact, so a reclassification is a reviewed decision rather than a silent drift.
    # sensitive_exposure is read-only GET traffic: ADR 0001 places it with the
    # immutable content-discovery wordlist and the reviewed passive templates.
    assert checked_active == {
        "nuclei_active", "xss", "sqli", "bola", "nosqli", "authz_surface", "graphql",
        "recon_active",
        "server_injection",
    }
    assert checked_passive == {"recon", "nuclei_passive", "sensitive_exposure"}


def test_unknown_scan_family_cannot_widen_passive_admission():
    """A family missing from the registry must fail closed as active."""
    from scan.contracts import SCAN_V2_FAMILY_NAMES
    import scan.contracts as contracts_module

    original = contracts_module.get_check_family
    try:
        contracts_module.get_check_family = lambda name: None
        with pytest.raises(ValueError, match="active_testing is required"):
            resolve_scan_contract(
                budget_profile="balanced",
                policy={
                    "preset": "custom",
                    "active_testing": False,
                    "include_families": [SCAN_V2_FAMILY_NAMES[0]],
                },
            )
    finally:
        contracts_module.get_check_family = original


@pytest.mark.parametrize("profile,runs_active_templates", [
    ("fast", False), ("balanced", False), ("thorough", True), ("deep", True),
])
def test_the_standard_active_set_runs_the_active_templates_on_thorough_and_deep(profile, runs_active_templates):
    contract = resolve_scan_contract(budget_profile=profile, policy={"active_testing": True})
    assert ("nuclei_active" in contract.execution_plan.resolved_families) is runs_active_templates
    named = resolve_scan_contract(budget_profile=profile, policy={
        "active_testing": True, "preset": "standard_active"})
    assert named.execution_plan.resolved_families == contract.execution_plan.resolved_families
    assert "nuclei_active" not in resolve_scan_contract(
        budget_profile=profile, policy={"active_testing": True, "exclude_families": ["nuclei_active"]},
    ).execution_plan.resolved_families
    passive = resolve_scan_contract(budget_profile=profile, policy={})
    assert "nuclei_active" not in passive.execution_plan.resolved_families


@pytest.mark.parametrize("profile", ["thorough", "deep"])
def test_a_ceiling_lowered_below_its_floor_keeps_the_standard_set_without_active_templates(profile):
    """The sweep holds 4,000 requests (and as many mutations with state-changing HTTP) at admission.
    A request ceiling lowered below twice that, or a mutation ceiling below a quarter above it
    (under thorough's own 6,000), keeps the standard set without the active templates."""
    from scan.contracts import standard_active_template_floors

    assert standard_active_template_floors(state_changing_allowed=False) == {"max_http_requests": 8_000}
    assert standard_active_template_floors(state_changing_allowed=True) == {
        "max_http_requests": 8_000, "max_state_changing_requests": 5_000}

    def families(policy, advanced, receipt=None):
        return resolve_scan_contract(budget_profile=profile, policy={"active_testing": True, **policy},
                                     advanced=advanced, approval_receipt_id=receipt).execution_plan.resolved_families

    ceiling = BUDGET_PROFILES[profile].max_http_requests
    # A ceiling lowered a little, or to twice the hold, keeps them.
    for kept in (ceiling - 1, 10_000, 8_000):
        assert "nuclei_active" in families({}, {"max_http_requests": kept}), kept
    for dropped in (7_999, 4_500, 3_000):
        assert "nuclei_active" not in families({}, {"max_http_requests": dropped}), dropped
    state_changing = {"allow_state_changing_http": True}
    mutations = BUDGET_PROFILES[profile].max_state_changing_requests
    assert "nuclei_active" in families(state_changing, {"max_state_changing_requests": mutations}, "approval-1")
    assert "nuclei_active" not in families(state_changing, {"max_state_changing_requests": 2_000}, "approval-1")
    assert "nuclei_active" not in families(state_changing, {"max_state_changing_requests": 4_999}, "approval-1")
    # Lowered by any amount down to the floor, the mutation ceiling keeps them as the profile's own
    # does (thorough's 6,000 is under twice the hold).
    for kept in (mutations - 1, 5_999, 5_000):
        assert "nuclei_active" in families(state_changing, {"max_state_changing_requests": kept}, "approval-1"), kept
    # A request ceiling at the hold's floor leaves the mutation ceiling at the profile's.
    assert "nuclei_active" in families(state_changing, {"max_http_requests": max(8_000, mutations)}, "approval-1")
    # A lowered mutation ceiling without state-changing HTTP changes nothing the sweep holds.
    assert "nuclei_active" in families({}, {"max_state_changing_requests": 0})
    # Naming them still adds them at any ceiling.
    assert "nuclei_active" in families({"include_families": ["nuclei_active"]}, {"max_http_requests": 3_000})


def test_bind_scan_approval_receipt_binds_passive_standing_and_rebinds_derived():
    from api.scan.contracts import bind_scan_approval_receipt

    passive = resolve_scan_contract(budget_profile="fast", policy={"active_testing": False}, signed_in=True)
    assert passive.policy.approval_receipt_id is None

    # Late standing authorization resolution binds None -> standing receipt and updates plan digest.
    bound = bind_scan_approval_receipt(passive, None, "standing-1")
    assert bound.policy.approval_receipt_id == "standing-1"
    assert bound.execution_plan.policy.approval_receipt_id == "standing-1"
    assert bound.execution_plan.digest != passive.execution_plan.digest

    # Rebinding standing -> derived replaces only when expected matches.
    derived = bind_scan_approval_receipt(bound, "standing-1", "derived-1")
    assert derived.policy.approval_receipt_id == "derived-1"
    assert derived.execution_plan.policy.approval_receipt_id == "derived-1"

    # Mismatched expected receipt leaves the contract untouched (never overwrites another receipt).
    unchanged = bind_scan_approval_receipt(derived, None, "intruder-1")
    assert unchanged.policy.approval_receipt_id == "derived-1"
    unchanged2 = bind_scan_approval_receipt(derived, "wrong-id", "intruder-2")
    assert unchanged2.policy.approval_receipt_id == "derived-1"
