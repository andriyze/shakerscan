"""Regression tests for scale performance and parallel active-scan stale recovery:

- BUG-001: transient heartbeat failures retry without killing the heartbeat loop, and an action
  already recovered as stale by the control plane records a FAILED coverage gap so sibling stages
  and finalize.report complete instead of failing the entire Scan.
- BUG-031: stale-while-revalidate scope rank cache serves ranked results while active scans churn
  the estate watermark; single-target /exposure/targets/{id} has its own admission group; first-page
  list/v1 /exposure/assets overview reads reuse the single-flight overview cache.
- BUG-033: /analytics/summary runs under the heavy route class, and single-pass budget
  reconciliation SQL returns exact aggregate counts.
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "api") not in sys.path:
    sys.path.insert(0, str(ROOT / "api"))

from api import request_guards
from api.exposure import service_rank
from api.scan.capability_result import CapabilityResultStatus
from api.scan.execution_backend import ActionRecoveredAsStale
from api.scan.orchestrator import ScanOrchestrator
from api.scan.worker_action_executor import ReceiptScanActionExecutor
from tests.test_scan_orchestrator import FakeBackend, FakeExecutor, _plan, _raw_receipt


def test_orchestrator_continues_scan_when_non_final_action_recovered_as_stale():
    plan = _plan()
    backend = FakeBackend(plan, "local")
    orig_settle = backend.settle

    async def stale_on_first(lease, result):
        if lease.action.action_id == "baseline.http":
            raise ActionRecoveredAsStale("action baseline.http stopped renewing its budget hold")
        return await orig_settle(lease, result)

    backend.settle = stale_on_first
    executor = FakeExecutor()

    report = asyncio.run(ScanOrchestrator(backend=backend, executor=executor).run(plan))

    assert report.status_matrix["baseline.http"] == CapabilityResultStatus.FAILED.value
    assert dict(report.action_results["baseline.http"].budget_consumed) == dict(
        plan.actions[0].requested_budget
    )
    assert report.status_matrix["finalize.report"] == CapabilityResultStatus.SUCCESS.value


def test_orchestrator_resumes_when_loaded_action_was_recovered_as_stale():
    plan = _plan()
    backend = FakeBackend(plan, "local")
    orig_load = backend.load_result

    async def stale_load(action_id):
        if action_id == "baseline.http":
            raise ActionRecoveredAsStale("recovered before resume")
        return await orig_load(action_id)

    backend.load_result = stale_load
    executor = FakeExecutor()

    report = asyncio.run(ScanOrchestrator(backend=backend, executor=executor).run(plan))

    assert report.status_matrix["baseline.http"] == CapabilityResultStatus.FAILED.value
    assert report.status_matrix["finalize.report"] == CapabilityResultStatus.SUCCESS.value


def test_worker_action_executor_heartbeat_retries_transient_db_errors():
    plan = _plan()
    action = plan.actions[0]
    backend = FakeBackend(plan, "local")
    lease = asyncio.run(backend.acquire_action(action))
    # Short lease so interval is 1.0s
    from dataclasses import replace
    lease = replace(lease, lease_seconds=5)

    calls = 0

    async def flaky_heartbeat():
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("transient connection pool timeout")

    expected_receipt = _raw_receipt(action, worker_id="local-worker-1")

    async def slow_dispatcher(act, ls, hb):
        await asyncio.sleep(2.3)
        return expected_receipt

    executor = ReceiptScanActionExecutor(
        scan_id=expected_receipt.scan_id,
        target_id=expected_receipt.target_id,
        worker_id=expected_receipt.worker_id,
        scope_receipt_id=expected_receipt.scope_receipt_id,
        approval_receipt_id=expected_receipt.approval_receipt_id,
        dispatcher=slow_dispatcher,
    )
    receipt = asyncio.run(executor.execute(action, lease, flaky_heartbeat))
    assert receipt.status == "success"
    assert calls >= 2, f"Expected heartbeat loop to recover and retry after transient error, got {calls}"


def test_exposure_target_and_analytics_route_classification():
    target_cls = request_guards.classify_request("GET", "/exposure/targets/1234")
    estate_cls = request_guards.classify_request("GET", "/exposure/services")
    analytics_cls = request_guards.classify_request("GET", "/analytics/summary")
    assert target_cls.kind == request_guards.HEAVY
    assert target_cls.admission_group == "exposure_target"
    assert estate_cls.admission_group == "exposure"
    assert target_cls.admission_group != estate_cls.admission_group
    assert analytics_cls.kind == request_guards.HEAVY
    assert analytics_cls.admission_group == "analytics"


def test_service_rank_stale_while_revalidate_serves_under_watermark_churn(monkeypatch):
    import contextlib

    warmer = service_rank.RankWarmer(service_rank.RankCache(1000))
    warmer.read_seconds = 0.05
    targets = [
        {"kind": "web", "id": f"t-{i}", "locator_generation": 1, "locator_changed_at": "2026-12-01"}
        for i in range(service_rank.RANK_CHUNK + 5)
    ]
    snapshot = {"status": "available", "snapshot_sha256": "a" * 64, "advisories": []}
    intel_sources = {"curated_briefings": False, "vendor_declared_ranges": False, "external_bundle_updates": False}
    scope_key = ("web", None, None, None, None, None)
    context = service_rank._context(snapshot, intel_sources, None, None)
    base_sig = service_rank._scope_base_signature(scope_key, context, targets)
    expected = [{"risk_score": i, "severity_counts": {}} for i in range(len(targets))]
    warmer._publish_stale(base_sig, expected)

    watermark_calls = 0

    async def changing_watermark(_conn):
        nonlocal watermark_calls
        watermark_calls += 1
        return (watermark_calls, watermark_calls, watermark_calls, None, None, 0)

    async def slow_chunk(*_args, **_kwargs):
        await asyncio.sleep(5)

    class _StubConn:
        @contextlib.asynccontextmanager
        async def transaction(self):
            yield

    ensured = []
    monkeypatch.setattr(service_rank, "_scope_watermark", changing_watermark)
    monkeypatch.setattr(service_rank, "_read_chunk", slow_chunk)
    monkeypatch.setattr(warmer, "ensure", lambda *a, **kw: ensured.append((a, kw)))

    result = asyncio.run(service_rank.rank_or_schedule(
        conn=_StubConn(),
        pool=object(),
        targets=targets,
        rows_reader=lambda _c: None,
        scope_key=scope_key,
        snapshot=snapshot,
        matcher=object(),
        intel_sources=intel_sources,
        warmer=warmer,
    ))
    assert result == expected
    assert len(ensured) == 1, "Stale-while-revalidate fallback should trigger background refresh"
