"""Regression tests for bugs found in the v2.20.0..main deep audit."""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import io
import lzma
import tarfile
from pathlib import Path

import pytest


def test_mcp_batch_start_preserves_scan_id_and_target_and_network_start_keeps_device_target_id():
    from scripts import mcp_agent_tools as tools, shakerscan_mcp as mcp

    class _FakeClient(mcp.ArsenalClient):
        def __init__(self):
            super().__init__("http://localhost:8080")
            self.calls = []

        def request_json(self, method, path, payload=None, **_kwargs):
            self.calls.append((method, path, payload))
            if method == "POST" and path == "/scans/batch":
                return {
                    "status": "queued",
                    "queued_count": 2,
                    "failed_count": 0,
                    "jobs": [
                        {"scan_id": "s-1", "job_id": "j-1", "status": "queued", "target": "https://a.example.test", "budget_profile": "balanced"},
                        {"scan_id": "s-2", "job_id": "j-2", "status": "queued", "target": "https://b.example.test", "budget_profile": "balanced"},
                    ],
                }
            if method == "GET" and path.startswith("/targets/"):
                return {"id": "11111111-1111-4111-8111-111111111111", "url": "host://10.0.0.5", "authorized_for_active_testing": True}
            if method == "POST" and path.endswith("/network-scans"):
                return {
                    "scan_id": "ns-1",
                    "status": "queued",
                    "device_target_id": "11111111-1111-4111-8111-111111111111",
                }
            raise AssertionError(f"unexpected call: {method} {path}")

    client = _FakeClient()
    batch = tools._scan_batch_start(client, {"targets": ["https://a.example.test", "https://b.example.test"]})
    assert [job["scan_id"] for job in batch["jobs"]] == ["s-1", "s-2"]
    assert all(
        (job.get("target") or (job.get("untrusted_data") or {}).get("target")) in {"https://a.example.test", "https://b.example.test"}
        for job in batch["jobs"]
    )

    net = tools._scan_network_start(client, {"target_id": "11111111-1111-4111-8111-111111111111"})
    assert net["scan_id"] == "ns-1"
    assert net["device_target_id"] == "11111111-1111-4111-8111-111111111111"


def test_mcp_scan_logs_keeps_newest_tail_lines():
    from scripts import mcp_agent_tools as tools, shakerscan_mcp as mcp

    class _FakeClient(mcp.ArsenalClient):
        def __init__(self):
            super().__init__("http://localhost:8080")

        def request_json(self, method, path, payload=None, **_kwargs):
            return {
                "scan_id": "s-1",
                "count": 80,
                "truncated": False,
                "logs": [{"seq": i, "msg": f"line-{i}"} for i in range(1, 81)],
            }

    out = tools._scan_logs(_FakeClient(), {"scan_id": "11111111-1111-4111-8111-111111111111", "limit": 80})
    logs_block = out["untrusted_data"]["logs"]
    lines = logs_block["logs"]
    assert len(lines) == 50
    assert lines[0]["seq"] == 31
    assert lines[-1]["seq"] == 80
    assert logs_block["omitted_oldest_lines"] == 30
    assert logs_block["truncated"] is True


def test_mcp_coverage_angle_record_accepts_blocker_and_coverage_accepts_pagination():
    from scripts import mcp_agent_tools as tools, shakerscan_mcp as mcp

    sent = []

    class _FakeClient(mcp.ArsenalClient):
        def __init__(self):
            super().__init__("http://localhost:8080")

        def request_json(self, method, path, payload=None, **_kwargs):
            sent.append((method, path, payload))
            return {"ok": True}

    client = _FakeClient()
    tools._hunt_coverage_angle_record(client, {
        "hunt_id": "h-1",
        "family": "bola",
        "locus": {"path": "/api/orders/1"},
        "angle_status": "blocked",
        "blocker": "secondary principal credential not granted",
        "proof_gap": "cannot compare owner vs attacker response",
    })
    assert sent[-1][0] == "POST"
    assert sent[-1][2]["status"] == "blocked"
    assert sent[-1][2]["blocker"] == "secondary principal credential not granted"
    assert sent[-1][2]["proof_gap"] == "cannot compare owner vs attacker response"

    tools._hunt_coverage(client, {"hunt_id": "h-1", "coverage_class": "sqli", "limit": 10, "offset": 20})
    assert sent[-1][0] == "GET"
    assert "class=sqli" in sent[-1][1]
    assert "limit=10" in sent[-1][1]
    assert "offset=20" in sent[-1][1]


def test_mcp_bounded_answer_compacts_nested_untrusted_data_and_preserves_mcp_view():
    from scripts import shakerscan_mcp as mcp

    oversized = {
        "hunt_id": "h-1",
        "mcp_view": {"prior": True},
        "untrusted_data": {
            "note": "untrusted",
            "coverage": {
                "open": [{"endpoint": f"GET /api/item/{i}", "detail": "x" * 400} for i in range(180)],
            },
        },
    }
    bounded = mcp._bounded_answer(oversized, tool="shakerscan_hunts")
    assert "untrusted_data" in bounded, "oversized untrusted_data dict must be compacted rather than dropped whole"
    assert "mcp_view" not in (bounded["mcp_view"].get("omitted") or {})
    assert len(bounded["untrusted_data"]["coverage"]["open"]) > 0
    assert mcp._size(bounded) <= mcp.MCP_ANSWER_BYTES


def test_merge_opencode_config_handles_unhashable_instruction_entries():
    from client.src.shakerscan import _workspace

    merged, kept = _workspace.merge_opencode_config(
        {"instructions": ["skills/hunt/SKILL.md", {"custom": True}, "NOTES.md", {"custom": True}]},
        {"type": "local", "command": ["shakerscan", "mcp"], "enabled": True},
    )
    assert "instructions" in kept
    assert merged["instructions"][:2] == list(_workspace._DEFAULT_OPENCODE_INSTRUCTIONS)
    assert merged["instructions"].count({"custom": True}) == 1
    assert "NOTES.md" in merged["instructions"]


def test_coverage_map_closes_file_upload_and_does_not_close_custom_unauthenticated_api():
    from api.hunt.coverage_map import CoverageFold

    fold = CoverageFold(endpoints=[
        {"method": "POST", "path": "/api/avatar", "query_params": [], "body_params": ["file"]},
        {"method": "GET", "path": "/api/custom-orders", "query_params": [], "body_params": []},
        {"method": "GET", "path": "/api/v1/all", "query_params": [], "body_params": []},
    ])
    fold.add_action({
        "capability_name": "request.verify",
        "status": "completed",
        "input": {"method": "POST", "path": "/api/avatar", "check": "file_upload"},
    })
    fold.add_action({
        "capability_name": "request.verify",
        "status": "completed",
        "input": {"method": "GET", "path": "/api/custom-orders", "check": "unauthenticated_api"},
    })
    fold.add_action({
        "capability_name": "request.verify",
        "status": "completed",
        "input": {"method": "GET", "path": "/api/v1/all", "check": "unauthenticated_api"},
    })
    report = fold.report()
    open_by_ep = {item["endpoint"]: set(item["untested"]) for item in report["open"]}
    assert "upload" not in open_by_ep.get("POST /api/avatar", set())
    assert "unauthenticated_api" in open_by_ep.get("GET /api/custom-orders", set())
    assert "unauthenticated_api" not in open_by_ep.get("GET /api/v1/all", set())


def test_product_api_langflow_auto_login_rejects_null_and_empty_tokens():
    from api.capabilities.product_api import product_api_for

    langflow = product_api_for("/api/v1/auto_login")
    assert langflow is not None
    assert not langflow.answers('{"access_token": null, "token_type": "bearer"}')
    assert not langflow.answers('{"access_token": "", "token_type": "bearer"}')
    assert langflow.answers('{"access_token": "eyJhbGciOiJIUzI1NiJ9.abc", "token_type": "bearer"}')


def test_bola_sensitive_fields_match_camel_case():
    from scanner.scanner_tools.access_control_checks import _sensitive_fields_from_body

    body = '{"shippingAddress":"123 Main","billingAddress":"456 Oak","cardLast4":"4242","accessToken":"abc","passwordHash":"xyz"}'
    found = set(_sensitive_fields_from_body(body))
    assert found == {"shippingAddress", "billingAddress", "cardLast4", "accessToken", "passwordHash"}


def test_network_hunt_prior_knowledge_omits_coverage_kind():
    from api.hunt import prior_knowledge

    assert "coverage" in prior_knowledge.WEB_QUERY_KINDS
    assert "coverage" not in prior_knowledge.NETWORK_QUERY_KINDS


def test_findings_merge_preserves_priority_order():
    from api.finding_routes.router import _merge_findings_and_candidates

    verified_medium = {"id": "f1", "severity": "medium", "is_verified": True, "resurfaced_count": 0, "last_seen_at": "2026-12-10T00:00:00Z"}
    unverified_crit = {"id": "c1", "severity": "critical", "is_verified": False, "resurfaced_count": 0, "last_seen_at": "2026-12-11T00:00:00Z"}
    resurfaced_high = {"id": "f2", "severity": "high", "is_verified": False, "resurfaced_count": 2, "last_seen_at": "2026-12-09T00:00:00Z"}
    plain_high = {"id": "f3", "severity": "high", "is_verified": False, "resurfaced_count": 0, "last_seen_at": "2026-12-11T00:00:00Z"}

    merged = _merge_findings_and_candidates(
        [verified_medium, resurfaced_high, plain_high],
        [unverified_crit],
        sort_by="priority",
        sort_order="desc",
        limit=10,
        offset=0,
    )
    assert [row["id"] for row in merged] == ["f1", "c1", "f2", "f3"]


def test_intel_bundle_extract_rejects_corrupt_xz_and_oversized_decompressed_stream(tmp_path):
    from scanner.scanner_tools import intel_bundle

    # Corrupt .tar.xz must raise BundleError("malformed_archive"), never raw LZMAError.
    corrupt_xz = tmp_path / "corrupt.tar.xz"
    corrupt_xz.write_bytes(b"\xfd7zXZ\x00" + b"\xff" * 64)
    staging = tmp_path / "staging1"
    staging.mkdir()
    with pytest.raises(intel_bundle.BundleError) as exc:
        intel_bundle._extract_archive(str(corrupt_xz), str(staging))
    assert exc.value.reason == "malformed_archive"

    # Oversized decompressed tar stream must raise BundleError("file_too_large") under bounded limit.
    big_xz = tmp_path / "bomb.tar.xz"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo("manifest.json")
        payload = b"0" * (256 * 1024)
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    big_xz.write_bytes(lzma.compress(buf.getvalue()))
    staging2 = tmp_path / "staging2"
    staging2.mkdir()
    orig_limit = intel_bundle.MAX_ARCHIVE_DECOMPRESSED_BYTES
    intel_bundle.MAX_ARCHIVE_DECOMPRESSED_BYTES = 16 * 1024
    try:
        with pytest.raises(intel_bundle.BundleError) as exc2:
            intel_bundle._extract_archive(str(big_xz), str(staging2))
        assert exc2.value.reason == "file_too_large"
    finally:
        intel_bundle.MAX_ARCHIVE_DECOMPRESSED_BYTES = orig_limit


def test_intel_service_rank_context_ignores_external_bundle_updates_toggle():
    from api.exposure import service_rank

    snap = {"snapshot_sha256": "abc", "status": "available"}
    ctx_off = service_rank._context(
        snap, {"curated_briefings": True, "vendor_declared_ranges": False, "external_bundle_updates": False}, None, None,
    )
    ctx_on = service_rank._context(
        snap, {"curated_briefings": True, "vendor_declared_ranges": False, "external_bundle_updates": True}, None, None,
    )
    assert ctx_off == ctx_on


def test_server_sweep_drain_honors_mid_hunt_budget_raise():
    from api.hunt import server_sweep

    cancelled = []

    async def call(capability, values, key, **_kwargs):
        return {"action_id": "a1", "result": {}}

    async def create_candidate(payload):
        return {"id": "c1"}

    async def always_live():
        return True

    async def run_test():
        sweep = server_sweep.Sweep(call=call, create_candidate=create_candidate, state={}, live=always_live)
        finished = asyncio.Event()

        async def fast_job():
            try:
                await asyncio.sleep(0.05)
                finished.set()
            except asyncio.CancelledError:
                cancelled.append(True)
                raise

        task = asyncio.create_task(fast_job())
        sweep._long_jobs.add(task)
        task.add_done_callback(sweep._long_jobs.discard)
        created_at = datetime.now(timezone.utc) - timedelta(seconds=1750)
        stale_run = {
            "id": "h1",
            "created_at": created_at,
            "budget_json": {"max_duration_seconds": 1800},
            "policy_json": {"allowed_capabilities": []},
        }
        raised_run = {
            **stale_run,
            "budget_json": {"max_duration_seconds": 3600},
        }

        async def load_run():
            return raised_run

        await sweep.run(stale_run, report={"open": []}, planner_finished=lambda: True, load_run=load_run)
        assert finished.is_set()
        assert cancelled == []

    asyncio.run(run_test())
