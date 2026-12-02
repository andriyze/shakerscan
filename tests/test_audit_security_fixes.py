"""Regression tests for security and reliability audit fixes."""
from __future__ import annotations

import os
from pathlib import Path
import sys
import types

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_egress_guard_blocks_cloud_metadata_and_loopback(monkeypatch) -> None:
    from api.egress_guard import origin_tuple, validate_egress_url

    assert origin_tuple("https://API.Example.com:443/v1") == ("https", "api.example.com", 443)
    assert origin_tuple("ftp://example.com") is None

    monkeypatch.setenv("SHAKERSCAN_PRIVATE_NETWORK_TARGETS", "allow")
    for blocked in (
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8080/health",
        "http://[::1]:8080/health",
        "http://[fd00:ec2::254]/latest/meta-data/",
    ):
        with pytest.raises(ValueError, match="blocked by egress policy"):
            validate_egress_url(blocked)

    monkeypatch.setenv("SHAKERSCAN_PRIVATE_NETWORK_TARGETS", "refuse")
    with pytest.raises(ValueError, match="blocked by egress policy"):
        validate_egress_url("http://10.0.0.5:11434/v1")

    monkeypatch.setenv("SHAKERSCAN_PRIVATE_NETWORK_TARGETS", "allow")
    assert validate_egress_url("http://10.0.0.5:11434/v1") == ["10.0.0.5"]


def test_fleet_operator_requires_token_on_loopback_when_configured(monkeypatch) -> None:
    from api import operator_auth

    token = "f" * 40
    monkeypatch.setenv("FLEET_OPERATOR_TOKEN", token)
    monkeypatch.delenv("SHAKERSCAN_BIND_HOST", raising=False)
    monkeypatch.delenv("SHAKERSCAN_TRUSTED_REMOTE_TRANSPORT", raising=False)

    def make_req(auth: str | None = None):
        headers = {"authorization": auth} if auth else {}
        return types.SimpleNamespace(
            client=types.SimpleNamespace(host="127.0.0.1"),
            url=types.SimpleNamespace(scheme="http"),
            headers=headers,
        )

    with pytest.raises(operator_auth.HTTPException) as exc:
        operator_auth._require_fleet_operator(make_req())
    assert exc.value.status_code == 401

    assert operator_auth._require_fleet_operator(make_req(f"Bearer {token}")) is None


def test_client_save_profile_replaces_symlink_without_following(tmp_path) -> None:
    sys.path.insert(0, str(ROOT / "client" / "src"))
    try:
        from shakerscan import cli
    finally:
        sys.path.pop(0)

    cfg = tmp_path / "cfg"
    cfg.mkdir(mode=0o700)
    victim = tmp_path / "victim.txt"
    victim.write_text("do-not-overwrite", encoding="utf-8")
    (cfg / "token").symlink_to(victim)

    cli.save_profile("https://scanner.example", "secret-token-value", {"SHAKERSCAN_CONFIG_DIR": str(cfg)})

    assert victim.read_text(encoding="utf-8") == "do-not-overwrite"
    token_path = cfg / "token"
    assert not token_path.is_symlink()
    assert token_path.read_text(encoding="utf-8").strip() == "secret-token-value"
    assert (os.stat(token_path).st_mode & 0o777) == 0o600


def test_graph_projection_exposes_safe_structural_attributes_only() -> None:
    from api.hunt.graph_projection import project_graph_node

    ep = project_graph_node({
        "node_type": "endpoint",
        "attributes": {
            "method": "post",
            "path": "/api/v2/orders/{id}",
            "status_code": 200,
            "auth_required": True,
            "param_names": ["order_id", "bad param; drop"],
            "raw_body": "secret-token",
        },
    })
    assert ep["attributes"] == {
        "method": "POST",
        "path": "/api/v2/orders/{id}",
        "status_code": 200,
        "auth_required": True,
        "param_names": ["order_id"],
    }
    assert ep["attributes_omitted"] is True


def test_mcp_compacts_non_http_capability_bookkeeping_and_describes_request_verify() -> None:
    import scripts.shakerscan_mcp as mcp

    assert "request.verify" in mcp.DESCRIBED_CAPABILITIES
    raw = {
        "capability": "request.verify",
        "result": {
            "receipt": {"receipt_id": "rcpt-1", "heavy": "blob"},
            "job_id": "job-1",
            "budget_reservation_id": "res-1",
            "used_after_reconciliation": {"http_requests": 2},
            "status": "completed",
        },
        "action_result": {
            "observations": [{"kind": "verification", "verified": True}],
            "redacted_execution": {"noise": True},
            "parser_version": "1",
        },
        "lifecycle": {"state": "completed", "phases": ["queued", "running", "completed"]},
    }
    compacted = mcp._compact_capability_answer(raw, idempotency_key="k1")
    # A non-HTTP answer keeps its receipt, job and execution record (they can name a parser
    # failure); only the budget and timing accounting is left out, and the answer says so.
    assert compacted["result"]["receipt"] == {"receipt_id": "rcpt-1", "heavy": "blob"}
    assert compacted["result"]["job_id"] == "job-1"
    assert "budget_reservation_id" not in compacted["result"]
    assert "used_after_reconciliation" not in compacted["result"]
    assert "parser_version" in compacted["action_result"]
    assert "phases" not in compacted["lifecycle"]
    assert "view=full" in compacted["mcp_view"]["reduced"]["bookkeeping"]
    assert compacted["action_result"]["observations"] == [{"kind": "verification", "verified": True}]


def test_auto_discovery_skips_targeted_seed_finding_hunts() -> None:
    import asyncio
    from api.hunt.auto_discovery import DiscoveryRunner
    from api.hunt.seed_findings import SEEDED_DEFAULT_GOAL

    executed: list[str] = []

    async def load_run(_hunt_id: str):
        return {
            "id": "hunt-1",
            "status": "active",
            "target_kind": "web",
            "objective": SEEDED_DEFAULT_GOAL,
            "context_pack": {
                "hunt_start_contract": {"seed_finding_ids": ["finding-1"]},
                "seed_findings": {"items": [{"finding_id": "finding-1",
                                             "untrusted_data": {"location": "https://app.example.test/api/orders/1"}}]},
            },
            "policy_json": {"active_testing": True, "approval_receipt_id": "appr-1", "allowed_capabilities": ["web.crawl"]},
        }

    async def execute(*args):
        executed.append(str(args))
        return {}

    runner = DiscoveryRunner("hunt-1", load_run=load_run, execute=execute)
    state = asyncio.run(runner.run())
    assert executed == []
    assert any("targeted Hunt" in note for note in state.get("notes") or [])


def test_scan_orchestrator_runs_independent_sibling_actions_concurrently() -> None:
    import asyncio
    import hashlib
    import uuid
    from api.runtime.observation_manifests import ObservationManifest
    from api.scan.action_plan import ScanAction, ScanActionPlan
    from api.scan.capability_result import (
        CapabilityReceiptReference,
        CapabilityResultReference,
        CapabilityResultStatus,
    )
    from api.scan.execution_backend import ActionLease
    from api.scan.orchestrator import ScanOrchestrator

    scan_id = "30000000-0000-4000-8000-000000000002"

    def mk_action(aid: str, ordinal: int, deps: tuple[str, ...] = ()) -> ScanAction:
        return ScanAction(
            action_id=aid,
            stage="deterministic_baseline",
            ordinal=ordinal,
            capability_name="http.request",
            capability_args={"method": "GET"},
            target_binding_digest="a" * 64,
            input_binding_digest=hashlib.sha256(aid.encode()).hexdigest(),
            requested_budget={"http_requests": 1, "tool_wall_seconds": 2},
            placement={"eligible_backends": ["local"], "adapter_name": "httpx", "adapter_version": "1"},
            dependencies=deps,
            required=True,
            supporting=False,
            output_schema="http-observation/v1",
        )

    plan = ScanActionPlan(
        scan_id=scan_id,
        execution_plan_digest="b" * 64,
        target_binding_digest="a" * 64,
        actions=(mk_action("a1", 0), mk_action("a2", 1), mk_action("a3", 2, ("a1", "a2"))),
    )

    async def scenario():
        started: set[str] = set()
        both_started = asyncio.Event()

        class Backend:
            async def load_result(self, action_id: str):
                return None

            async def cancellation_requested(self) -> bool:
                return False

            async def acquire_action(self, action: ScanAction) -> ActionLease:
                return ActionLease(
                    lease_id=str(uuid.uuid4()),
                    lease_token=hashlib.sha256(action.action_id.encode()).hexdigest(),
                    scan_id=scan_id,
                    plan_digest=str(plan.plan_digest),
                    execution_plan_digest=plan.execution_plan_digest,
                    target_binding_digest=plan.target_binding_digest,
                    action=action,
                    backend="local",
                    worker_id="w1",
                    lease_seconds=60,
                    attempt=1,
                )

            async def heartbeat(self, lease: ActionLease):
                return None

            async def settle(self, lease: ActionLease, result: CapabilityResultReference):
                return result

        class Executor:
            async def execute(self, action: ScanAction, lease: ActionLease, heartbeat):
                if action.action_id in {"a1", "a2"}:
                    started.add(action.action_id)
                    if len(started) == 2:
                        both_started.set()
                    await asyncio.wait_for(both_started.wait(), timeout=2.0)
                manifest = ObservationManifest(
                    manifest_id=str(uuid.uuid5(uuid.NAMESPACE_URL, f"manifest:{action.action_id}")),
                    owner_id=scan_id,
                    action_id=action.action_id,
                    capability_name=action.capability_name,
                    output_schema=action.output_schema,
                    observation_count=0,
                    content_sha256=hashlib.sha256(b"").hexdigest(),
                    size_bytes=0,
                    object_key=f"scans/{scan_id}/{action.action_id}.jsonl",
                ).reference()
                return CapabilityResultReference(
                    action_id=action.action_id,
                    action_digest=action.action_digest,
                    capability_name=action.capability_name,
                    adapter_name="httpx",
                    adapter_version="1",
                    output_schema=action.output_schema,
                    status=CapabilityResultStatus.SUCCESS,
                    partial=False,
                    timed_out=False,
                    reason_code=None,
                    receipt_ref=CapabilityReceiptReference(receipt_id=str(uuid.uuid4()), receipt_hash="c" * 64),
                    observation_manifest_ref=manifest,
                    budget_reserved=action.requested_budget,
                    budget_consumed={},
                )

        res = await ScanOrchestrator(backend=Backend(), executor=Executor(), max_concurrency=4).run(plan)
        assert list(res.action_ids) == ["a1", "a2", "a3"]
        assert all(v == "success" for v in res.status_matrix.values())

    asyncio.run(scenario())


def test_wave2_open_coverage_compaction_and_targeted_finish_guard() -> None:
    import scripts.shakerscan_mcp as mcp
    from api.hunt.coverage_map import finish_guard

    raw = {
        "capability": "request.verify",
        "result": {"status": "completed"},
        "action_result": {"observations": []},
        "open_coverage": {
            "pairs_open": 12,
            "endpoints_open": 4,
            "endpoints_known": 10,
            "discovery_pending": ["crawl", "templates"],
            "next": ["/a: sqli", "/b: xss"],
            "next_calls": [{"capability": "sqli.verify"}],
            "list": "POST /hunts/h1/query kind=coverage",
        },
    }
    compacted = mcp._compact_capability_answer(raw, idempotency_key="k2")
    # The coverage guidance is what the agent sends next: it stays whole.
    assert compacted["open_coverage"] == raw["open_coverage"]

    report = {"pairs_open": 5, "endpoints_open": 2, "endpoints": 5, "open": [], "discovery": {"pending": ["crawl"]}}
    # Seeds without the context a targeted Hunt is recognised by, or a bare policy flag, never
    # lift the guard.
    seeded_only = {"id": "h1", "target_kind": "web", "seed_finding_ids": ["f1"], "policy_json": {}}
    assert finish_guard(seeded_only, report, force=False, force_reason=None) is not None
    skip_run = {"id": "h2", "target_kind": "web", "policy_json": {"skip_auto_discovery": True}}
    assert finish_guard(skip_run, report, force=False, force_reason=None) is not None


def test_wave2_browser_active_interaction_and_http_raw_body_schema() -> None:
    from api.capabilities.browser import (
        BrowserCapabilityInputError,
        _validate_read_only_interaction,
    )
    from api.runtime.capability_registry import CAPABILITY_REGISTRY

    http_spec = CAPABILITY_REGISTRY.require("http.request")
    props = http_spec.input_schema["properties"]
    assert "raw_body" in props and "content_type" in props

    prepared = types.SimpleNamespace(origin="https://app.example.test")
    submit_btn = {"tag": "button", "type": "submit", "semantics": "Submit Order"}
    with pytest.raises(BrowserCapabilityInputError):
        _validate_read_only_interaction(prepared, submit_btn, allow_state_changing=False)
    assert _validate_read_only_interaction(prepared, submit_btn, allow_state_changing=True) == "authorized_action_control"


def test_hunt_and_dast_limits_and_guardrails_cleanup() -> None:
    from api import agent_tools
    from api.capabilities.authz import _normalized_routes
    from api.hunt import server_sweep

    assert server_sweep.MAX_FIELDS_PER_BODY == 12
    assert server_sweep.MAX_HEADER_CHECK_ROUTES == 20
    assert server_sweep.LONG_SLOT_RETRY_SECONDS >= 30.0

    sqlmap_lab = agent_tools._tmpl_sqlmap("https://lab.example/items?id=1", {"lab_environment": True})
    assert "--threads" in sqlmap_lab and sqlmap_lab[sqlmap_lab.index("--threads") + 1] == "4"
    assert "--delay" in sqlmap_lab and sqlmap_lab[sqlmap_lab.index("--delay") + 1] == "0"

    target = types.SimpleNamespace(
        allowed_origins=("https://app.example.test",),
        canonical_host="app.example.test",
    )
    routes = ["GET /items", "POST /orders", "DELETE /orders/1"]
    assert _normalized_routes("https://app.example.test", routes, target=target) == [
        "https://app.example.test/items"
    ]
    assert _normalized_routes(
        "https://app.example.test", routes, target=target, allow_state_changing=True
    ) == [
        "https://app.example.test/items",
        "POST https://app.example.test/orders",
        "DELETE https://app.example.test/orders/1",
    ]




