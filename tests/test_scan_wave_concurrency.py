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
    TargetLanes,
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
        partial=status in {CapabilityResultStatus.PARTIAL, CapabilityResultStatus.TIMED_OUT},
        timed_out=status is CapabilityResultStatus.TIMED_OUT,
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


async def _pushed_back(_action: ScanAction) -> str | None:
    """A friction probe for a target that answered 429 during this Scan."""
    return "throttled"


def _active_stage_plan() -> ScanActionPlan:
    return _plan(
        _action("active.templates", 0, binary="nuclei", stage="deterministic_active"),
        _action("verify.xss", 1, binary="dalfox", stage="verify_candidates"),
        _action("verify.sqli", 2, binary="sqlmap", stage="verify_candidates"),
        _action("verify.server_injection", 3, stage="verify_candidates"),
        _action("verify.exposure", 4, stage="verify_candidates"),
        _action("prove.sqli", 5, stage="prove_candidates"),
    )


def test_active_verification_and_proof_stages_serialize_once_the_target_pushes_back() -> None:
    """Active templates, external verifiers, built-in HTTP verifiers, and proofs share one target
    rate limit, TargetBackoff hold, target_pacing window, and wall ledger: once the target has
    pushed back, never overlap them."""
    plan = _active_stage_plan()
    executor = _Executor()
    lanes = TargetLanes(_pushed_back)

    async def scenario() -> None:
        result = await ScanOrchestrator(
            backend=_Backend(plan), executor=executor, max_workers=8, max_concurrency=8,
            target_lanes=lanes,
        ).run(plan)
        assert set(result.status_matrix.values()) == {"success"}

    asyncio.run(scenario())
    assert executor.tracker["peak"] == 1
    assert lanes.serialized_reason("a" * 64) == "throttled"


def test_a_target_that_answers_normally_keeps_its_parallel_waves() -> None:
    """Without friction the active, verification and proof stages share the wave as before;
    only two processes of one tool are kept apart."""
    plan = _active_stage_plan()
    executor = _Executor()
    probed: list[str] = []

    async def quiet(action: ScanAction) -> str | None:
        probed.append(action.action_id)
        return None

    lanes = TargetLanes(quiet)

    async def scenario() -> None:
        result = await ScanOrchestrator(
            backend=_Backend(plan), executor=executor, max_workers=8, max_concurrency=8,
            target_lanes=lanes,
        ).run(plan)
        assert set(result.status_matrix.values()) == {"success"}

    asyncio.run(scenario())
    assert executor.tracker["peak"] >= 4
    assert lanes.serialized_reason("a" * 64) is None
    # Every lane action asked before it started (again once it held its worker slot).
    assert set(probed) == {action.action_id for action in plan.actions}


def test_heavy_http_discovery_crawlers_serialize_while_lightweight_probes_share_the_wave() -> None:
    """Once the target pushed back, katana and ffuf never flood it together during discovery,
    while lightweight spec/identity/baseline probes still run concurrently."""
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
            target_lanes=TargetLanes(_pushed_back),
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
            target_lanes=TargetLanes(_pushed_back),
        ).run(plan)
        assert result.status_matrix["verify.sqli"] == "success"
        assert result.status_matrix["verify.offline"] == "success"
        assert result.status_matrix["verify.skipped"] == "skipped"

    asyncio.run(scenario())
    assert executor.tracker["peak"] == 2


class _SharedOriginExecutor(_Executor):
    """Models one origin whose passive pack cannot finish beside an active template batch.

    The passive pack's slice holds exactly its pack's requests (seven per endpoint, no retry
    headroom below four endpoints: ``passive_batch_request_hold``). When an active nuclei batch
    shares the origin, an endpoint's first attempt is cut off by its wall share, its retry finds
    no request left to fund it, and the batch settles partial for
    ``http_request_budget_exhausted`` -- what every small target reported once the active batch
    left the nuclei tool lock. Alone, the pack finishes.
    """

    def __init__(self) -> None:
        super().__init__(delay=0.005)
        self.running: set[str] = set()
        self.windows: dict[str, tuple[int, int]] = {}
        self.clock = 0
        self.shared_origin = False

    async def execute(self, action: ScanAction, lease: ActionLease, heartbeat):
        self.clock += 1
        started = self.clock
        self.running.add(action.action_id)
        if any(item.startswith("passive.templates") for item in self.running) and any(
            item.startswith("active.templates") for item in self.running
        ):
            self.shared_origin = True
        try:
            # As measured: the pack takes seconds, the lightweight verifiers before the active
            # batch take a fraction of that.
            if action.capability_name == "templates.passive_batch":
                await asyncio.sleep(0.2)
            await super().execute(action, lease, heartbeat)
            overlapped = action.capability_name == "templates.passive_batch" and self.shared_origin
        finally:
            self.running.discard(action.action_id)
            self.clock += 1
            self.windows[action.action_id] = (started, self.clock)
        if overlapped:
            return _result(
                action, status=CapabilityResultStatus.PARTIAL,
                reason=CapabilityResultReason.HTTP_REQUEST_BUDGET_EXHAUSTED,
            )
        return _result(action)


def _templates(aid: str, ordinal: int, *, stage: str, capability: str) -> ScanAction:
    base = _action(aid, ordinal, binary="nuclei", stage=stage)
    return ScanAction(**{
        **{name: getattr(base, name) for name in (
            "action_id", "stage", "ordinal", "capability_args", "target_binding_digest",
            "input_binding_digest", "requested_budget", "placement", "dependencies", "required",
            "supporting", "output_schema", "admission_status", "reason_code",
        )},
        "capability_name": capability,
    })


def test_the_passive_pack_never_shares_its_origin_with_an_active_template_batch() -> None:
    """Regression: the passive pack (baseline stage) and active templates (active stage) are
    both nuclei. Moving the active stage onto a target lane of its own let them run together,
    and every small target's required passive pack ended http_request_budget_exhausted."""
    plan = _plan(
        _templates("passive.templates.r01", 0, stage="deterministic_baseline",
                   capability="templates.passive_batch"),
        _action("verify.exposure.r01", 1, stage="verify_candidates"),
        _action("verify.graphql.r01", 2, stage="verify_candidates"),
        _templates("active.templates.r01", 3, stage="deterministic_active",
                   capability="templates.active_batch"),
        _action("verify.xss.r01", 4, binary="dalfox", stage="verify_candidates"),
    )
    executor = _SharedOriginExecutor()

    async def scenario() -> dict[str, str]:
        result = await ScanOrchestrator(
            backend=_Backend(plan), executor=executor, max_workers=8, max_concurrency=8,
        ).run(plan)
        return dict(result.status_matrix)

    statuses = asyncio.run(scenario())
    assert statuses["passive.templates.r01"] == "success"
    assert set(statuses.values()) == {"success"}
    passive = executor.windows["passive.templates.r01"]
    active = executor.windows["active.templates.r01"]
    assert passive[1] < active[0] or active[1] < passive[0]
    assert executor.per_tool_peak["nuclei"] == 1
    # The rest of the wave still ran beside them.
    assert executor.tracker["peak"] >= 3


def test_a_switch_mid_wave_drains_lane_members_that_started_in_parallel() -> None:
    """A lane action that starts after the target pushed back waits for the lane members that
    were already running in parallel, then runs alone."""
    plan = _plan(
        _templates("passive.templates.r01", 0, stage="deterministic_baseline",
                   capability="templates.passive_batch"),
        _action("verify.sqli.r01", 1, binary="sqlmap", stage="verify_candidates"),
        _templates("active.templates.r01", 2, stage="deterministic_active",
                   capability="templates.active_batch"),
        _action("verify.nosqli.r01", 3, stage="verify_candidates"),
    )
    order: list[tuple[str, str]] = []
    sqli_release = asyncio.Event
    heard: list[str] = []

    async def probe(_action: ScanAction) -> str | None:
        return heard[-1] if heard else None

    lanes = TargetLanes(probe)

    class _Slow(_Executor):
        async def execute(self, action: ScanAction, lease: ActionLease, heartbeat):
            order.append(("start", action.action_id))
            if action.action_id == "verify.sqli.r01":
                await self.release.wait()
            else:
                await asyncio.sleep(0.01)
            order.append(("end", action.action_id))
            if action.action_id == "passive.templates.r01":
                # The pack's tunnel heard a 429 from the target.
                heard.append("throttled")
                self.release.set()
            return _result(action)

    async def scenario() -> dict[str, str]:
        executor = _Slow()
        executor.release = sqli_release()
        result = await asyncio.wait_for(ScanOrchestrator(
            backend=_Backend(plan), executor=executor, max_workers=8, max_concurrency=8,
            target_lanes=lanes,
        ).run(plan), timeout=5)
        return dict(result.status_matrix)

    statuses = asyncio.run(scenario())
    assert statuses["active.templates.r01"] == "success"
    assert lanes.serialized_reason("a" * 64) == "throttled"
    # verify.sqli started in parallel before the switch; the active batch waited for it.
    assert order.index(("start", "verify.sqli.r01")) < order.index(("end", "passive.templates.r01"))
    assert order.index(("end", "verify.sqli.r01")) < order.index(("start", "active.templates.r01"))
    # After the switch the lane runs one action at a time.
    lane = {"verify.sqli.r01", "active.templates.r01", "verify.nosqli.r01"}
    running = 0
    started_after_switch = False
    for event, aid in order:
        if aid not in lane:
            continue
        running += 1 if event == "start" else -1
        if aid == "active.templates.r01" and event == "start":
            started_after_switch = True
        if started_after_switch:
            assert running <= 1


def test_continuation_rounds_sharing_the_lanes_stay_serialized() -> None:
    first = _plan(_action("verify.xss.r01", 0, binary="dalfox", stage="verify_candidates"))
    second = _active_stage_plan()
    lanes = TargetLanes()
    executor = _Executor()

    class _Unavailable(_Executor):
        async def execute(self, action: ScanAction, lease: ActionLease, heartbeat):
            return _result(
                action, status=CapabilityResultStatus.PARTIAL,
                reason=CapabilityResultReason.TARGET_UNAVAILABLE,
            )

    async def scenario() -> None:
        await ScanOrchestrator(
            backend=_Backend(first), executor=_Unavailable(), max_workers=8, max_concurrency=8,
            target_lanes=lanes,
        ).run(first)
        await ScanOrchestrator(
            backend=_Backend(second), executor=executor, max_workers=8, max_concurrency=8,
            target_lanes=lanes,
        ).run(second)

    asyncio.run(scenario())
    assert lanes.serialized_reason("a" * 64) == "target_unavailable"
    assert executor.tracker["peak"] == 1


def test_a_resumed_scan_relearns_friction_from_its_restored_results() -> None:
    refused = _action("prove.xss.r01", 0, binary="dalfox", stage="prove_candidates")
    rest = _active_stage_plan().actions
    plan = _plan(refused, *(
        ScanAction(**{**{name: getattr(item, name) for name in (
            "action_id", "stage", "capability_name", "capability_args", "target_binding_digest",
            "input_binding_digest", "requested_budget", "placement", "dependencies", "required",
            "supporting", "output_schema", "admission_status", "reason_code",
        )}, "ordinal": index + 1})
        for index, item in enumerate(rest)
    ))
    backend = _Backend(plan)
    stored = _result(
        refused, status=CapabilityResultStatus.PARTIAL,
        reason=CapabilityResultReason.TARGET_UNAVAILABLE,
    )

    async def load_result(action_id: str):
        return stored if action_id == refused.action_id else None

    backend.load_result = load_result  # type: ignore[method-assign]
    executor = _Executor()
    lanes = TargetLanes()

    async def scenario() -> None:
        await ScanOrchestrator(
            backend=backend, executor=executor, max_workers=8, max_concurrency=8,
            target_lanes=lanes,
        ).run(plan)

    asyncio.run(scenario())
    assert lanes.serialized_reason("a" * 64) == "target_unavailable"
    assert executor.tracker["peak"] == 1


def test_a_failing_friction_probe_keeps_the_waves_parallel_and_the_scan_running() -> None:
    plan = _active_stage_plan()
    executor = _Executor()

    async def broken(_action: ScanAction) -> str | None:
        raise RuntimeError("probe unavailable")

    async def scenario() -> None:
        result = await ScanOrchestrator(
            backend=_Backend(plan), executor=executor, max_workers=8, max_concurrency=8,
            target_lanes=TargetLanes(broken),
        ).run(plan)
        assert set(result.status_matrix.values()) == {"success"}

    asyncio.run(scenario())
    assert executor.tracker["peak"] >= 4


def test_serialized_lanes_never_starve_or_deadlock_a_crowded_wave() -> None:
    """Many lane and tool members behind a small worker ceiling all finish once serialized."""
    actions = []
    for index in range(12):
        binary = ("nuclei", "sqlmap", "dalfox", None)[index % 4]
        stage = ("deterministic_active", "verify_candidates", "discover_surface")[index % 3]
        if stage == "discover_surface" and binary not in {"nuclei"}:
            binary = ("katana", "ffuf")[index % 2]
        actions.append(_action(f"x{index}", index, binary=binary, stage=stage))
    actions.append(_action("baseline.http", 12))
    plan = _plan(*actions)
    executor = _Executor(delay=0.005)

    async def scenario() -> None:
        result = await asyncio.wait_for(ScanOrchestrator(
            backend=_Backend(plan), executor=executor, max_workers=2, max_concurrency=2,
            target_lanes=TargetLanes(_pushed_back),
        ).run(plan), timeout=10)
        assert set(result.status_matrix.values()) == {"success"}

    asyncio.run(scenario())
    assert executor.tracker["now"] == 0


def test_a_refusal_or_a_slow_endpoint_alone_keeps_the_waves_parallel() -> None:
    """A 403 baseline (an ownership check as often as a WAF) and an endpoint too slow for the
    passive pack are not the target asking for less traffic."""
    for reason in (CapabilityResultReason.TARGET_REFUSED, CapabilityResultReason.SLOW_ENDPOINTS):
        first = _plan(_action("verify.xss.r01", 0, binary="dalfox", stage="verify_candidates"))
        lanes = TargetLanes()
        executor = _Executor()

        class _Stopped(_Executor):
            async def execute(self, action: ScanAction, lease: ActionLease, heartbeat):
                return _result(action, status=CapabilityResultStatus.PARTIAL, reason=reason)

        async def scenario() -> None:
            await ScanOrchestrator(
                backend=_Backend(first), executor=_Stopped(), max_workers=8, max_concurrency=8,
                target_lanes=lanes,
            ).run(first)
            second = _active_stage_plan()
            await ScanOrchestrator(
                backend=_Backend(second), executor=executor, max_workers=8, max_concurrency=8,
                target_lanes=lanes,
            ).run(second)

        asyncio.run(scenario())
        assert lanes.serialized_reason("a" * 64) is None
        assert executor.tracker["peak"] >= 4


def test_actions_still_queued_for_a_worker_slot_run_serialized_after_a_switch() -> None:
    """Lane members waiting for a worker slot are not parallel members: once the target pushes
    back mid-wave they run one at a time, not max_workers wide."""
    plan = _plan(*(
        _action(f"verify.v{index}", index, stage="verify_candidates") for index in range(6)
    ))
    heard: list[str] = []
    order: list[tuple[str, str]] = []

    async def probe(_action: ScanAction) -> str | None:
        return heard[-1] if heard else None

    class _Switching(_Executor):
        async def execute(self, action: ScanAction, lease: ActionLease, heartbeat):
            order.append(("start", action.action_id))
            await asyncio.sleep(0.01 if action.action_id == "verify.v0" else 0.03)
            if action.action_id == "verify.v0":
                heard.append("throttled")  # the first member heard a 429
            order.append(("end", action.action_id))
            return _result(action)

    lanes = TargetLanes(probe)

    async def scenario() -> None:
        result = await asyncio.wait_for(ScanOrchestrator(
            backend=_Backend(plan), executor=_Switching(), max_workers=2, max_concurrency=2,
            target_lanes=lanes,
        ).run(plan), timeout=5)
        assert set(result.status_matrix.values()) == {"success"}

    asyncio.run(scenario())
    assert lanes.serialized_reason("a" * 64) == "throttled"
    # v0 and v1 started in parallel; every member that started after the switch ran alone.
    assert order[:2] == [("start", "verify.v0"), ("start", "verify.v1")]
    switch = order.index(("end", "verify.v0"))
    running = sum(1 for event, _ in order[:switch + 1] if event == "start") - 1
    for event, _aid in order[switch + 1:]:
        running += 1 if event == "start" else -1
        if event == "start":
            assert running == 1, order
