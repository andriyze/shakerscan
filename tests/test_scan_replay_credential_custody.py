"""Credential-custody unit tests for worker._bind_scan_replay_primary_credential."""
from __future__ import annotations

import asyncio
import os
import re
import sys
import types
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "api"))
sys.modules.setdefault("asyncpg", types.SimpleNamespace(Pool=object))
sys.modules.setdefault("redis", types.SimpleNamespace(from_url=lambda *args, **kwargs: None))

import worker  # noqa: E402
from runtime.models import ScanBudget, ScanPolicy, TargetBinding  # noqa: E402
from scan.execution import ScanExecutionPlan  # noqa: E402
from scanner_tools.request_replay import ReplayAuthorization, build_replay_plan  # noqa: E402


def _authority(
    *, enabled: bool = True, network: bool = False, approval: bool = False,
    budget: ScanBudget | None = None,
):
    plan = ScanExecutionPlan(
        policy=ScanPolicy(
            active_testing=network,
            network_discovery=network,
            subdomain_discovery=enabled,
            scope_receipt_id="scope-1",
            approval_receipt_id="approval-1" if network or approval else None,
        ),
        budget_profile="balanced",
        budget=budget or ScanBudget(1_200, 100, 50, 20, 10, 60, 2),
    )
    target = TargetBinding(
        target_id="target-1",
        target_kind="web",
        canonical_host="app.example.test",
        allowed_origins=("https://app.example.test",),
        allowed_addresses=("192.0.2.10",),
        allowed_root_domains=("example.test",),
        scope_receipt_id="scope-1",
    )
    options = plan.option_metadata()
    options.update({
        "active": network,
        "network_discovery": network,
        "subfinder": enabled,
        "_canonical_target_binding": target.canonical_dict(),
    })
    return plan, target, options


def _replay_profile_options(options, allowed_capabilities):
    return {
        **options,
        "credential_profile_refs": [{
            "profile_id": "00000000-0000-0000-0000-000000000009",
            "profile_version": 3,
            "auth_kind": "form_login",
            "principal_slot": "primary",
            "scan_lane": "primary",
            "allowed_capabilities": list(allowed_capabilities),
            "credential_resolution_capability": "auth.session.establish",
        }],
    }


def test_collection_replay_uses_only_an_established_interactive_session(monkeypatch):
    _plan, target, options = _authority(enabled=True, approval=True)
    profile_id = "00000000-0000-0000-0000-000000000009"
    options = {
        **options,
        "credential_profile_refs": [{
            "profile_id": profile_id,
            "profile_version": 3,
            "auth_kind": "form_login",
            "principal_slot": "primary",
            "scan_lane": "primary",
            "allowed_capabilities": [
                "auth.session.establish", "collections.replay_active", "http.request",
            ],
        }],
    }
    session_cookie = "session=worker-private-replay-cookie"
    replay_plan = build_replay_plan(
        [{
            "id": "request-1",
            "method": "GET",
            "url": "https://app.example.test/account",
            "headers": {},
            "body": b"",
        }],
        allowed_origins=target.allowed_origins,
        authorization=ReplayAuthorization(),
    )

    class Resolution:
        profile = SimpleNamespace(
            profile_id=profile_id,
            current_version=3,
            auth_kind="form_login",
            principal_slot="primary",
            target_kind="web",
        )

        def http_headers(self):
            raise worker.CredentialResolutionError("interactive exchange required")

    class ResolutionContext:
        async def __aenter__(self):
            return Resolution()

        async def __aexit__(self, *_args):
            return False

    resolved_capabilities = []

    class Resolver:
        def resolve(self, *_args, **kwargs):
            resolved_capabilities.append(kwargs["capability"])
            return ResolutionContext()

    async def validate_authority(*_args, **_kwargs):
        return SimpleNamespace()

    monkeypatch.setattr(worker, "WorkerCredentialResolver", Resolver)
    monkeypatch.setattr(worker, "validate_worker_credential_authority", validate_authority)

    bound, receipt_context = asyncio.run(
        worker._bind_scan_replay_primary_credential(
            object(),
            plan=replay_plan,
            target=target,
            scan_id="00000000-0000-0000-0000-000000000001",
            options=options,
            capability_name="collections.replay_active",
            trusted_primary_headers={"Cookie": session_cookie},
        )
    )

    assert resolved_capabilities == ["collections.replay_active"]
    assert bound.wire_requests()[0]["headers"]["Cookie"] == session_cookie
    assert session_cookie not in repr(bound.public_dict())
    assert receipt_context["principal_profile_ref"] == profile_id
    assert receipt_context["principal_profile_version"] == 3
    assert receipt_context["principal_slot"] == "primary"
    assert re.fullmatch(r"[0-9a-f]{64}", receipt_context["principal_binding_digest"])


def test_collection_replay_without_profile_authority_runs_unbound(monkeypatch):
    _plan, target, options = _authority(enabled=True, approval=True)
    options = _replay_profile_options(options, (
        "auth.session.establish", "auth.session.refresh", "auth.session.revoke",
        "http.request",
    ))
    replay_plan = build_replay_plan(
        [{
            "id": "request-1",
            "method": "GET",
            "url": "https://app.example.test/hub/login",
            "headers": {"Accept": "text/html"},
            "body": b"",
        }],
        allowed_origins=target.allowed_origins,
        authorization=ReplayAuthorization(),
    )

    class Resolver:
        def resolve(self, *_args, **_kwargs):
            raise AssertionError("a profile was opened for a capability it does not allow")

    async def validate_authority(*_args, **_kwargs):
        raise AssertionError("credential authority was loaded for an unbound replay")

    monkeypatch.setattr(worker, "WorkerCredentialResolver", Resolver)
    monkeypatch.setattr(worker, "validate_worker_credential_authority", validate_authority)

    for capability_name in ("collections.replay_active", "collections.replay_safe"):
        bound, receipt_context = asyncio.run(
            worker._bind_scan_replay_primary_credential(
                object(),
                plan=replay_plan,
                target=target,
                scan_id="00000000-0000-0000-0000-000000000001",
                options=options,
                capability_name=capability_name,
                trusted_primary_headers={},
            )
        )
        assert bound is replay_plan
        assert receipt_context is None
        headers = {name.lower() for name in bound.wire_requests()[0]["headers"]}
        assert not headers & {"cookie", "authorization"}


def test_collection_replay_scan_execute_profile_keeps_its_custody_receipt(monkeypatch):
    _plan, target, options = _authority(enabled=True, approval=True)
    options = _replay_profile_options(options, ("scan.execute",))
    replay_plan = build_replay_plan(
        [{
            "id": "request-1",
            "method": "GET",
            "url": "https://app.example.test/account",
            "headers": {},
            "body": b"",
        }],
        allowed_origins=target.allowed_origins,
        authorization=ReplayAuthorization(),
    )
    resolved_capabilities = []

    class Resolution:
        profile = SimpleNamespace(
            profile_id="00000000-0000-0000-0000-000000000009",
            current_version=3,
            auth_kind="form_login",
            principal_slot="primary",
            target_kind="web",
        )

        def http_headers(self):
            raise worker.CredentialResolutionError("interactive exchange required")

    class ResolutionContext:
        async def __aenter__(self):
            return Resolution()

        async def __aexit__(self, *_args):
            return False

    class Resolver:
        def resolve(self, *_args, **kwargs):
            resolved_capabilities.append(kwargs["capability"])
            return ResolutionContext()

    async def validate_authority(*_args, **_kwargs):
        return SimpleNamespace()

    monkeypatch.setattr(worker, "WorkerCredentialResolver", Resolver)
    monkeypatch.setattr(worker, "validate_worker_credential_authority", validate_authority)

    bound, receipt_context = asyncio.run(
        worker._bind_scan_replay_primary_credential(
            object(),
            plan=replay_plan,
            target=target,
            scan_id="00000000-0000-0000-0000-000000000001",
            options=options,
            capability_name="collections.replay_active",
            trusted_primary_headers={"Cookie": "session=established"},
        )
    )

    assert resolved_capabilities == ["scan.execute"]
    assert bound.wire_requests()[0]["headers"]["Cookie"] == "session=established"
    assert receipt_context["principal_slot"] == "primary"
