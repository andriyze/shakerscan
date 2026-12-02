"""Ready-wave concurrency of the Scan orchestrator stays inside the Scan budget.

Unit tests with in-memory backend/executor fixtures (no database, no tools).
"""

from __future__ import annotations

import asyncio
import hashlib
import uuid
from typing import Any

import pytest

from api.runtime.observation_manifests import ObservationManifest
from api.scan.action_plan import ScanAction, ScanActionPlan
from api.scan.capability_result import (
    CapabilityReceiptReference,
    CapabilityResultReason,
    CapabilityResultReference,
    CapabilityResultStatus,
)
from api.scan.execution_backend import ActionLease
from api.scan.orchestrator import (
    ScanOrchestrator,
    resolve_wave_concurrency,
    scan_wave_worker_ceiling,
)

SCAN_ID = "30000000-0000-4000-8000-0000000000a1"


def _action(
    aid: str,
    ordinal: int,
    *,
    binary: str | None = None,
    stage: str = "deterministic_baseline",
    network_reachability: bool = True,
    admission_status: str = "planned",
) -> ScanAction:
    placement: dict[str, Any] = {
        "eligible_backends": ["local"], "adapter_name": "httpx", "adapter_version": "1",
    }
    requirements: dict[str, Any] = {}
    if not network_reachability:
        requirements["network_reachability"] = False
    if binary is not None:
        requirements["network_reachability"] = network_reachability
        requirements["binary"] = binary
    if requirements:
        placement["requirements"] = requirements
    return ScanAction(
        action_id=aid,
        stage=stage,
        ordinal=ordinal,
        capability_name="http.request",
        capability_args={"method": "GET"},
        target_binding_digest="a" * 64,
        input_binding_digest=hashlib.sha256(aid.encode()).hexdigest(),
        requested_budget={"http_requests": 1, "tool_wall_seconds": 2},
        placement=placement,
        dependencies=(),
        required=True,
        supporting=False,
        output_schema="http-observation/v1",
        admission_status=admission_status,
        reason_code="insufficient_plan_budget" if admission_status == "skipped" else None,
    )


def _plan(*actions: ScanAction, scan_id: str = SCAN_ID) -> ScanActionPlan:
    return ScanActionPlan(
        scan_id=scan_id,
        execution_plan_digest="b" * 64,
        target_binding_digest="a" * 64,
        actions=actions,
    )


def _result(
    action: ScanAction,
    *,
    status: CapabilityResultStatus = CapabilityResultStatus.SUCCESS,
    reason: CapabilityResultReason | None = None,
    scan_id: str = SCAN_ID,
) -> CapabilityResultReference:
    manifest = ObservationManifest(
        manifest_id=str(uuid.uuid5(uuid.NAMESPACE_URL, f"m:{scan_id}:{action.action_id}")),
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
        status=status,
        partial=False,
        timed_out=False,
        reason_code=reason,
        receipt_ref=CapabilityReceiptReference(receipt_id=str(uuid.uuid4()), receipt_hash="c" * 64),
        observation_manifest_ref=manifest,
        budget_reserved=action.requested_budget,
        budget_consumed={},
    )


class _Backend:
    def __init__(self, plan: ScanActionPlan, *, settle_fails: set[str] = frozenset()) -> None:
        self.plan = plan
        self.settle_fails = set(settle_fails)
        self.settled: dict[str, CapabilityResultReference] = {}

    async def load_result(self, action_id: str):
        return None

    async def cancellation_requested(self) -> bool:
        return False

    async def acquire_action(self, action: ScanAction) -> ActionLease:
        return ActionLease(
            lease_id=str(uuid.uuid4()),
            lease_token=hashlib.sha256(action.action_id.encode()).hexdigest(),
            scan_id=self.plan.scan_id,
            plan_digest=str(self.plan.plan_digest),
            execution_plan_digest=self.plan.execution_plan_digest,
            target_binding_digest=self.plan.target_binding_digest,
            action=action,
            backend="local",
            worker_id="w1",
            lease_seconds=60,
            attempt=1,
        )

    async def heartbeat(self, lease: ActionLease):
        return None

    async def settle(self, lease: ActionLease, result: CapabilityResultReference):
        if lease.action.action_id in self.settle_fails:
            raise RuntimeError("settle failed")
        self.settled[lease.action.action_id] = result
        return result


class _Executor:
    """Records how many actions run at once, overall and per tool."""

    def __init__(self, *, scan_id: str = SCAN_ID, delay: float = 0.02,
                 tracker: dict[str, int] | None = None) -> None:
        self.scan_id = scan_id
        self.delay = delay
        self.tracker = tracker if tracker is not None else {"now": 0, "peak": 0}
        self.per_tool_now: dict[str, int] = {}
        self.per_tool_peak: dict[str, int] = {}
        self.slow: dict[str, asyncio.Event] = {}
        self.cancelled: set[str] = set()

    async def execute(self, action: ScanAction, lease: ActionLease, heartbeat):
        tool = str((action.placement.get("requirements") or {}).get("binary") or "")
        self.tracker["now"] += 1
        self.tracker["peak"] = max(self.tracker["peak"], self.tracker["now"])
        if tool:
            self.per_tool_now[tool] = self.per_tool_now.get(tool, 0) + 1
            self.per_tool_peak[tool] = max(
                self.per_tool_peak.get(tool, 0), self.per_tool_now[tool],
            )
        try:
            if action.action_id in self.slow:
                try:
                    await self.slow[action.action_id].wait()
                except asyncio.CancelledError:
                    self.cancelled.add(action.action_id)
                    raise
            else:
                await asyncio.sleep(self.delay)
        finally:
            self.tracker["now"] -= 1
            if tool:
                self.per_tool_now[tool] -= 1
        return _result(action, scan_id=self.scan_id)

    async def terminal_without_execution(
        self, action, lease, *, status, reason_code, charge_full_reservation,
    ):
        return _result(
            action,
            status=CapabilityResultStatus(status),
            reason=CapabilityResultReason(reason_code),
            scan_id=self.scan_id,
        )


def _independent(count: int, **kwargs: Any) -> ScanActionPlan:
    return _plan(*(_action(f"a{i}", i, **kwargs) for i in range(count)))


def _peak(plan: ScanActionPlan, **orchestrator_kwargs: Any) -> int:
    executor = _Executor()

    async def scenario() -> None:
        result = await ScanOrchestrator(
            backend=_Backend(plan), executor=executor, **orchestrator_kwargs,
        ).run(plan)
        assert set(result.status_matrix.values()) == {"success"}

    asyncio.run(scenario())
    return executor.tracker["peak"]


def test_single_worker_budget_runs_a_wave_strictly_sequentially() -> None:
    plan = _independent(4)
    assert _peak(plan, max_concurrency=4, max_workers=1) == 1
    assert _peak(plan, max_workers=1) == 1


def test_wave_concurrency_never_exceeds_the_budget_max_workers(monkeypatch) -> None:
    plan = _independent(6)
    monkeypatch.setenv("SHAKERSCAN_SCAN_DAG_CONCURRENCY", "16")
    assert _peak(plan, max_workers=2) == 2
    monkeypatch.setenv("SHAKERSCAN_SCAN_DAG_CONCURRENCY", "3")
    assert _peak(plan, max_workers=8) == 3


def test_no_budget_means_sequential_and_bad_settings_do_not_crash(monkeypatch) -> None:
    monkeypatch.setenv("SHAKERSCAN_SCAN_DAG_CONCURRENCY", "8")
    assert resolve_wave_concurrency() == 1
    for raw in ("", "four", "-3", "0", "1e9", "  "):
        monkeypatch.setenv("SHAKERSCAN_SCAN_DAG_CONCURRENCY", raw)
        assert resolve_wave_concurrency(max_workers=8) in {4, 8}
        assert 1 <= resolve_wave_concurrency(max_workers=8) <= 8
    monkeypatch.setenv("SHAKERSCAN_SCAN_DAG_CONCURRENCY", "99")
    assert resolve_wave_concurrency(max_workers=64) == 16
    assert resolve_wave_concurrency(max_workers=0) == 1


def test_worker_ceiling_reads_the_budget_and_every_shard_runs_one_action() -> None:
    plan_budget = {"scan_execution_plan": {"budget": {"max_workers": 8}}}
    assert scan_wave_worker_ceiling(plan_budget) == 8
    assert scan_wave_worker_ceiling(plan_budget, budget_max_workers=1) == 1
    shard = {
        **plan_budget,
        "canonical_shard_authority": {"sub_budget": {"max_workers": 1}},
    }
    assert scan_wave_worker_ceiling(shard, budget_max_workers=8) == 1
    assert scan_wave_worker_ceiling({"canonical_shard_authority": {}}, budget_max_workers=8) == 1
    assert scan_wave_worker_ceiling({}) == 1
    assert scan_wave_worker_ceiling(
        {"scan_execution_plan": {"budget": {"max_workers": "bogus"}}},
    ) == 1


def test_shards_keep_total_concurrent_actions_within_the_parent_max_workers(
    monkeypatch,
) -> None:
    """A parent runs min(20, max_workers) shards at once; each shard runs one action."""
    monkeypatch.setenv("SHAKERSCAN_SCAN_DAG_CONCURRENCY", "16")
    parent_max_workers = 3
    shard_concurrency = min(20, parent_max_workers)
    tracker = {"now": 0, "peak": 0}
    shard_options = {
        "scan_execution_plan": {"budget": {"max_workers": parent_max_workers}},
        "canonical_shard_authority": {"sub_budget": {"max_workers": 1}},
    }

    async def shard(index: int) -> None:
        scan_id = str(uuid.UUID(int=0x4000_0000_0000_4000_8000_0000_0000_0000 + index))
        plan = _plan(*(_action(f"s{index}a{i}", i) for i in range(4)), scan_id=scan_id)
        await ScanOrchestrator(
            backend=_Backend(plan),
            executor=_Executor(scan_id=scan_id, tracker=tracker),
            max_workers=scan_wave_worker_ceiling(
                shard_options, budget_max_workers=parent_max_workers,
            ),
        ).run(plan)

    async def scenario() -> None:
        await asyncio.gather(*(shard(i) for i in range(shard_concurrency)))

    asyncio.run(scenario())
    assert tracker["peak"] <= parent_max_workers


def test_two_actions_of_one_paced_tool_never_run_together() -> None:
    plan = _plan(
        _action("n1", 0, binary="nuclei"),
        _action("n2", 1, binary="nuclei"),
        _action("k1", 2, binary="katana"),
        _action("k2", 3, binary="katana"),
        _action("h1", 4),
        _action("h2", 5),
    )
    executor = _Executor()

    async def scenario() -> None:
        await ScanOrchestrator(
            backend=_Backend(plan), executor=executor, max_workers=8, max_concurrency=8,
        ).run(plan)

    asyncio.run(scenario())
    assert executor.per_tool_peak == {"nuclei": 1, "katana": 1}
    # Different tools and unpaced actions still share the wave.
    assert executor.tracker["peak"] >= 3


def test_a_failing_action_cancels_and_settles_its_running_siblings() -> None:
    plan = _plan(_action("fast", 0), _action("slow", 1))
    backend = _Backend(plan, settle_fails={"fast"})
    executor = _Executor()
    executor.slow["slow"] = asyncio.Event()  # never set: runs until cancelled
    events: list[tuple[str, str, str | None]] = []

    async def record(action, event, result) -> None:
        events.append((
            action.action_id, event,
            None if result is None else result.status.value,
        ))

    async def scenario() -> None:
        orchestrator = ScanOrchestrator(
            backend=backend, executor=executor, event_callback=record,
            max_workers=4, max_concurrency=4,
        )
        with pytest.raises(RuntimeError, match="settle failed"):
            await asyncio.wait_for(orchestrator.run(plan), timeout=5)
        # Checked before asyncio.run tears the loop down: the sibling was stopped by
        # the wave itself, not left running after the Scan failed.
        assert "slow" in executor.cancelled
        assert executor.tracker["now"] == 0

    asyncio.run(scenario())
    settled = backend.settled["slow"]
    assert settled.status is CapabilityResultStatus.FAILED
    assert settled.reason_code is CapabilityResultReason.CANCELLED
    assert ("slow", "settled", "failed") in events


def test_active_verification_and_proof_stages_serialize_per_target() -> None:
    """Active templates, external verifiers, built-in HTTP verifiers, and proofs share one target
    rate limit, TargetBackoff hold, target_pacing window, and wall ledger: never overlap them."""
    plan = _plan(
        _action("active.templates", 0, binary="nuclei", stage="deterministic_active"),
        _action("verify.xss", 1, binary="dalfox", stage="verify_candidates"),
        _action("verify.sqli", 2, binary="sqlmap", stage="verify_candidates"),
        _action("verify.server_injection", 3, stage="verify_candidates"),
        _action("verify.exposure", 4, stage="verify_candidates"),
        _action("prove.sqli", 5, stage="prove_candidates"),
    )
    executor = _Executor()

    async def scenario() -> None:
        result = await ScanOrchestrator(
            backend=_Backend(plan), executor=executor, max_workers=8, max_concurrency=8,
        ).run(plan)
        assert set(result.status_matrix.values()) == {"success"}

    asyncio.run(scenario())
    assert executor.tracker["peak"] == 1


def test_heavy_http_discovery_crawlers_serialize_while_lightweight_probes_share_the_wave() -> None:
    """katana and ffuf never flood a rate-limited/WAF target together during discovery, while
    lightweight spec/identity/baseline probes still run concurrently."""
    plan = _plan(
        _action("discover.web_crawl", 0, binary="katana", stage="discover_surface"),
        _action("discover.web_content", 1, binary="ffuf", stage="discover_surface"),
        _action("discover.spec", 2, stage="discover_surface"),
        _action("discover.identify", 3, stage="discover_surface"),
        _action("baseline.tls", 4, stage="deterministic_baseline"),
    )
    heavy = {"discover.web_crawl", "discover.web_content"}
    heavy_state = {"now": 0, "peak": 0}
    executor = _Executor()
    original_execute = executor.execute

    async def tracked_execute(action: ScanAction, lease: ActionLease, heartbeat):
        if action.action_id in heavy:
            heavy_state["now"] += 1
            heavy_state["peak"] = max(heavy_state["peak"], heavy_state["now"])
        try:
            return await original_execute(action, lease, heartbeat)
        finally:
            if action.action_id in heavy:
                heavy_state["now"] -= 1

    executor.execute = tracked_execute  # type: ignore[method-assign]

    async def scenario() -> None:
        await ScanOrchestrator(
            backend=_Backend(plan), executor=executor, max_workers=8, max_concurrency=8,
        ).run(plan)

    asyncio.run(scenario())
    assert heavy_state["peak"] == 1
    assert executor.tracker["peak"] >= 3


def test_skipped_and_offline_active_actions_do_not_block_behind_target_traffic() -> None:
    plan = _plan(
        _action("verify.sqli", 0, binary="sqlmap", stage="verify_candidates"),
        _action("verify.offline", 1, stage="verify_candidates", network_reachability=False),
        _action("verify.skipped", 2, stage="verify_candidates", admission_status="skipped"),
    )
    executor = _Executor()

    async def scenario() -> None:
        result = await ScanOrchestrator(
            backend=_Backend(plan), executor=executor, max_workers=4, max_concurrency=4,
        ).run(plan)
        assert result.status_matrix["verify.sqli"] == "success"
        assert result.status_matrix["verify.offline"] == "success"
        assert result.status_matrix["verify.skipped"] == "skipped"

    asyncio.run(scenario())
    assert executor.tracker["peak"] == 2
