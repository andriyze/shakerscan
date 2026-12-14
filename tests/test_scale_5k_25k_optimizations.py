"""Regression tests for 5k-target / 25k-finding scale, DB indexing, and payload optimizations."""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parents[1]
API_DIR = REPO_ROOT / "api"
if str(API_DIR) not in sys.path:
    sys.path.insert(0, str(API_DIR))


def test_new_scale_indexes_registered_and_unique():
    from runtime.loop_scale_indexes import LOOP_SCALE_INDEXES

    names = [name for name, _table, _defn in LOOP_SCALE_INDEXES]
    assert len(names) == len(set(names)), "duplicate index names in LOOP_SCALE_INDEXES"
    expected = {
        "idx_finding_summary_counts_active",
        "idx_finding_summary_counts_status_sev",
        "idx_targets_asset_locator",
        "idx_targets_asset_owner_active_scanned",
        "idx_targets_archived_id",
        "idx_targets_active_created",
        "idx_targets_web_services_created",
        "idx_targets_active_asm",
        "idx_scans_completed_target_latest",
        "idx_scans_completed_at",
        "idx_scans_status_list_created_id",
        "idx_scans_target_list_created_id",
        "idx_scans_internal_role_created",
        "idx_target_endpoints_target_priority",
        "idx_target_endpoints_target_cov",
        "idx_device_services_target_open",
        "idx_http_transactions_target_at",
        "idx_http_transactions_hunt_action",
        "idx_hunt_runs_completed_at",
        "idx_hunt_runs_recent_activity",
        "idx_finding_verifications_candidate",
        "idx_evidence_objects_created",
        "idx_evidence_instances_target_created",
        "idx_refuter_reviews_target_created",
        "idx_exposure_target_facts_cohort",
        "idx_findings_cvss_coalesce_keyset",
        "idx_findings_status_last_seen_keyset",
        "idx_findings_active_title_key",
        "idx_findings_active_proof_priority",
        "idx_findings_device_status_severity_keyset",
        "idx_findings_target_template_id",
    }
    assert expected <= set(names)


def test_analytics_active_target_cte_uses_lateral_pk_lookup():
    from list_contract import SqlParams
    from operations import analytics

    params = SqlParams()
    cte = analytics._active_target_cte("operational", params)
    assert "LEFT JOIN LATERAL" in cte
    assert "target_url_classes" in cte
    assert "LIMIT 1" in cte


def test_exposure_omit_candidate_bodies_preserves_listener_groups():
    from exposure.service_store import _omit_candidate_bodies

    items = [
        {
            "id": "t1",
            "listener_groups": [{"key": "tcp:443", "candidate_count": 30, "known_exploited": 2}],
            "severity_counts": {"critical": 1, "high": 0, "medium": 0, "low": 0, "none": 0, "quiet": 0},
            "services": [
                {"id": "s1", "cve_candidates": [{"id": "CVE-2026-0001"}, {"id": "CVE-2026-0002"}]},
                {"id": "s2", "cve_candidates": []},
            ],
        }
    ]
    _omit_candidate_bodies(items)
    assert items[0]["listener_groups"][0]["candidate_count"] == 30
    assert items[0]["listener_groups"][0]["known_exploited"] == 2
    assert items[0]["severity_counts"]["critical"] == 1
    assert items[0]["services"][0]["cve_candidates"] == []
    assert items[0]["services"][0]["candidates_omitted"] is True
    assert items[0]["services"][0]["candidate_count"] == 2
    assert "candidates_omitted" not in items[0]["services"][1]


def test_watermark_error_rolls_back_savepoint_and_keeps_outer_read_usable():
    from contextlib import asynccontextmanager
    from exposure.service_rank import _scope_watermark

    class Connection:
        aborted = False

        def is_in_transaction(self):
            return True

        @asynccontextmanager
        async def transaction(self):
            try:
                yield
            except TimeoutError:
                self.aborted = False
                raise

        async def fetchrow(self, sql):
            self.aborted = True
            raise TimeoutError()

    conn = Connection()
    assert asyncio.run(_scope_watermark(conn)) is None
    assert not conn.aborted


def test_service_rank_watermark_fast_path_caches_and_invalidates():
    from exposure import service_rank

    class FakeConn:
        def __init__(self, watermark):
            self.watermark = watermark
            self.watermark_calls = 0

        async def fetchrow(self, sql, *args):
            self.watermark_calls += 1
            # asyncpg.Record supports get without registering as a Mapping.
            return SimpleNamespace(get=self.watermark.get)

    warmer = service_rank.RankWarmer(service_rank.RankCache(1000))
    targets = [{"kind": "web", "id": f"00000000-0000-0000-0000-{i:012d}"} for i in range(service_rank.RANK_CHUNK + 5)]
    snapshot = {"generated_at": "2026-12-11T00:00:00Z", "sha256": "abc"}
    intel_sources = {"curated_briefings": False, "vendor_declared_ranges": False}
    context = service_rank._context(snapshot, intel_sources, None, None)

    import json

    wm1 = {"t_max": 1, "s_max": 1, "f_max": 1, "h_max": 1, "ds_max": 1, "ds_cnt": 5}
    conn = FakeConn(wm1)
    sig = (
        json.dumps(("all", (), None, ""), sort_keys=True, default=str),
        json.dumps(context, sort_keys=True, default=str),
        len(targets),
        service_rank._scope_membership(targets),
        (1, 1, 1, 1, 1, 5),
    )
    cached_rows = [{"kind": "web", "kev": 1, "briefed": 0, "services": 1, "severity_counts": {}}] * len(targets)
    warmer._scope_rank_cache = service_rank.OrderedDict({sig: (service_rank.time.monotonic(), cached_rows)})

    res = asyncio.run(
        service_rank.rank_or_schedule(
            conn,
            pool=None,
            targets=targets,
            rows_reader=None,
            scope_key=("all", (), None, ""),
            snapshot=snapshot,
            matcher=None,
            intel_sources=intel_sources,
            warmer=warmer,
        )
    )
    assert len(res) == len(targets)
    assert res[0]["kev"] == 1
    assert conn.watermark_calls == 1
    for change in ({"id": "replacement"}, {"locator_generation": 2}, {"kind": "device"}):
        changed = targets.copy()
        changed[100] = {**targets[100], **change}
        assert service_rank._scope_membership(changed) != service_rank._scope_membership(targets)


def test_ascending_priority_pages_preserve_sql_resurfacing_order():
    from finding_routes.router import _merge_findings_and_candidates

    rows = [dict(id=i, severity="high", is_verified=False, resurfaced_count=i) for i in (0, 1)]
    pages = [
        _merge_findings_and_candidates(rows[:offset + 1], [], sort_by="priority",
                                       sort_order="asc", limit=1, offset=offset)
        for offset in (0, 1)
    ]
    assert [page[0]["id"] for page in pages] == [0, 1]


def test_grouped_asm_summary_uses_single_query():
    from targets import grouped_list

    class OneQueryConn:
        def __init__(self):
            self.calls = 0

        async def fetchrow(self, sql, *args):
            self.calls += 1
            assert "jsonb_agg" in sql
            return {
                "total": 100,
                "tested": 40,
                "targets": 2,
                "top_items": [
                    {"id": "t1", "url": "https://a.example", "root_domain": "example", "total": 60, "tested": 10}
                ],
            }

        async def fetch(self, *args, **kwargs):
            raise AssertionError("asm_summary should run in one SQL query, not two")

    conn = OneQueryConn()
    res = asyncio.run(grouped_list.asm_summary(conn, ["t.is_active = true"], []))
    assert conn.calls == 1
    assert res["total"] == 100
    assert res["tested"] == 40
    assert res["untested"] == 60
    assert res["targets_with_inventory"] == 2
    assert res["most_untested"][0]["untested"] == 50


def test_load_service_intelligence_reuses_index_across_labelled_shallow_copies(monkeypatch):
    from exposure import service_intel
    from scanner_tools import device_advisories

    service_intel.invalidate_service_intelligence_cache()
    advisories = [{"advisory_id": "CVE-2026-0001", "product": "nginx", "cpe": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"}]
    briefings = [{"slug": "b1"}]
    base = {
        "status": "available",
        "snapshot_sha256": "a" * 64,
        "advisories": advisories,
        "briefings": briefings,
    }
    calls = {"ver": 1}

    def fake_load(_path, _sha):
        # Mimics device_advisories._labelled returning a fresh shallow copy sharing the same lists.
        copy = dict(base)
        copy["source"] = "external_bundle"
        copy["bundle"] = {"status": "verified", "bundle_version": calls["ver"]}
        return copy

    monkeypatch.setattr(device_advisories, "load_verified_snapshot", fake_load)
    s1, m1 = service_intel.load_service_intelligence()
    s2, m2 = service_intel.load_service_intelligence()
    assert s1 is s2
    assert m1 is m2

    # Bundle version change invalidates and rebuilds cleanly.
    calls["ver"] = 2
    s3, m3 = service_intel.load_service_intelligence()
    assert s3 is not s1
    assert m3 is not m1
    service_intel.invalidate_service_intelligence_cache()


def test_asset_preview_timeout_rolls_back_before_history(monkeypatch):
    from contextlib import asynccontextmanager
    import uuid
    from targets import asset_services, asset_store

    rolled_back = []

    @asynccontextmanager
    async def transaction():
        try:
            yield
        except TimeoutError:
            rolled_back.append(True)
            raise

    async def stalled(conn, owner):
        await asyncio.sleep(5)

    monkeypatch.setattr(asset_services, "asset_service_knowledge", stalled)
    conn = SimpleNamespace(transaction=transaction)
    result = asyncio.run(asset_store._service_preview(conn, uuid.uuid4(), seconds=0.01))
    assert rolled_back == [True]
    assert result["sources_truncated"] and result["warnings"] and not result["services"]
