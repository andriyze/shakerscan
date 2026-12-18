"""PostgreSQL integration tests for PR 2: Target & Subdomain Archival Workflow."""
from __future__ import annotations

import asyncio
import importlib
import json
import os
import sys
import uuid
from unittest.mock import patch
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from fastapi import HTTPException

try:
    from list_contract import Page, SqlParams
    from targets.archive import (
        archive, archive_bulk, assert_target_not_archived, preview_archive_bulk, preview_restore_bulk, restore_bulk,
    )
    from targets.asset_inventory import list_assets, list_assets_v1
    from targets.liveness import LIVENESS_COLUMNS, LIVENESS_JOIN, asset_id_for, public_liveness, store_result
    from target_resolution import store_discovered_targets
    from finding_routes.list_query import FindingFilters, legacy_order, legacy_page
except ModuleNotFoundError:
    from api.list_contract import Page, SqlParams
    from api.targets.archive import (
        archive, archive_bulk, assert_target_not_archived, preview_archive_bulk, preview_restore_bulk, restore_bulk,
    )
    from api.targets.asset_inventory import list_assets, list_assets_v1
    from api.targets.liveness import LIVENESS_COLUMNS, LIVENESS_JOIN, asset_id_for, public_liveness, store_result
    from api.target_resolution import store_discovered_targets
    from api.finding_routes.list_query import FindingFilters, legacy_order, legacy_page


@asynccontextmanager
async def archival_database():
    asyncpg = pytest.importorskip("asyncpg")
    dsn = os.environ.get("TARGET_ASSET_TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("TARGET_ASSET_TEST_DATABASE_URL is not configured")
    admin = await asyncpg.connect(dsn)
    name = "target_archival_" + uuid.uuid4().hex
    pool = None
    try:
        await admin.execute(f'CREATE DATABASE "{name}"')
        pool = await asyncpg.create_pool(dsn, database=name, min_size=1, max_size=4)
        async with pool.acquire() as conn:
            await conn.execute((Path(__file__).resolve().parents[1] / "db/init.sql").read_text())
        api_root = str(Path(__file__).resolve().parents[1] / "api")
        if api_root not in sys.path:
            sys.path.insert(0, api_root)
        retest_contract = importlib.import_module("retest_contract")
        await retest_contract.run_schema_migrations(pool)
        yield pool
    finally:
        if pool is not None:
            await pool.close()
        await admin.execute(f'DROP DATABASE IF EXISTS "{name}"')
        await admin.close()


def test_archival_metadata_liveness_streak_and_rediscovery():
    async def run():
        async with archival_database() as pool:
            await _exercise(pool)

    asyncio.run(run())


async def _exercise(pool):
    async with pool.acquire() as conn:
        t1 = await conn.fetchval(
            "INSERT INTO targets (url, name, root_domain, is_active) "
            "VALUES ('https://dead.archtest.invalid', 'dead', 'archtest.invalid', true) RETURNING id"
        )
        t2 = await conn.fetchval(
            "INSERT INTO targets (url, name, root_domain, is_active) "
            "VALUES ('https://live.archtest.invalid', 'live', 'archtest.invalid', true) RETURNING id"
        )
        a1 = await asset_id_for(conn, t1)
        a2 = await asset_id_for(conn, t2)
        for scheduled in (a1, t1):
            await conn.execute("""INSERT INTO schedules(target_id,frequency,is_active,next_run_at)
                VALUES($1,'daily',true,NOW())""", scheduled)
        # 1. Liveness failure streak tracking (keyed on root asset id as check_asset does).
        # Only automatic probes build the streak: a "Check now" failure leaves it unchanged.
        unreachable = {
            "status": "unreachable", "dns": "resolves", "reachable": False, "live": False,
            "reason": "connection timed out", "addresses": [], "ports": [],
        }

        async def streak_of(asset_id):
            return public_liveness(await conn.fetchrow(
                f"SELECT {LIVENESS_COLUMNS} FROM targets t {LIVENESS_JOIN} WHERE t.id = $1", asset_id,
            ))

        # Unchecked targets are selectable even with the default min_consecutive_failures=3.
        unchecked_preview = await preview_archive_bulk(pool, liveness=["unchecked"], root_domain="archtest.invalid")
        assert {row["id"] for row in unchecked_preview["targets"]} == {str(a1), str(a2)}

        # A manual-only failure leaves consecutive_failures=0 and must not match min_consecutive_failures=1.
        await store_result(conn, a1, unreachable, "manual")
        assert (await streak_of(a1)).get("consecutive_failures", 0) == 0
        manual_only = await preview_archive_bulk(
            pool, liveness=["unreachable"], root_domain="archtest.invalid", min_consecutive_failures=1,
        )
        assert manual_only["would_archive_count"] == 0

        await store_result(conn, a1, unreachable, "schedule")
        lv1 = await streak_of(a1)
        assert lv1["consecutive_failures"] == 1
        assert lv1["unreachable_since"] is not None
        first_since = lv1["unreachable_since"]

        await store_result(conn, a1, unreachable, "manual")
        await store_result(conn, a1, unreachable, "manual")
        assert (await streak_of(a1))["consecutive_failures"] == 1

        await store_result(conn, a1, unreachable, "schedule")
        assert (await streak_of(a1))["consecutive_failures"] == 2
        # Two failed automatic probes are below the default threshold of three.
        early = await preview_archive_bulk(pool, liveness=["unreachable", "no_dns"], root_domain="archtest.invalid")
        assert early["would_archive_count"] == 0
        # The inventory's filtered "archive unreachable" sends the visible ids with the filter: the
        # ids narrow the filter, they do not bypass the consecutive-failure threshold.
        filtered_ids = await preview_archive_bulk(
            pool, target_ids=[a1, a2], liveness=["unreachable", "no_dns"], min_consecutive_failures=3,
        )
        assert filtered_ids["would_archive_count"] == 0
        filtered_ids_low = await preview_archive_bulk(
            pool, target_ids=[a1, a2], liveness=["unreachable", "no_dns"], min_consecutive_failures=2,
        )
        assert [row["id"] for row in filtered_ids_low["targets"]] == [str(a1)]
        # Limit the matching rows, not the input list. The first ID is unchecked.
        limited = await preview_archive_bulk(
            pool, target_ids=[a2, a1], liveness=["unreachable"], min_consecutive_failures=2, limit=1,
        )
        assert [row["id"] for row in limited["targets"]] == [str(a1)]
        for operation in (preview_archive_bulk, archive_bulk):
            with pytest.raises(HTTPException) as empty:
                await operation(pool, target_ids=[], liveness=["unreachable"], min_consecutive_failures=2)
            assert empty.value.status_code == 422
            for invalid_domain in ("", "  ", ".", "..."):
                with pytest.raises(HTTPException) as invalid:
                    await operation(pool, root_domain=invalid_domain, liveness=["unreachable"])
                assert invalid.value.status_code == 422
            outside = await operation(pool, target_ids=[a1], root_domain="other.invalid")
            assert not outside.get("targets", outside.get("target_ids"))
        # Simulate a batch selected before the second target recovered.
        module = importlib.import_module(archive_bulk.__module__)
        with patch.object(module, "_bulk_archive_selection", return_value=([a2], "unreachable")):
            stale = await archive_bulk(pool, liveness=["unreachable"])
        assert stale["archived_count"] == 0
        assert await conn.fetchval("SELECT is_active FROM targets WHERE id=$1", a2)
        # Explicit ids alone stay an explicit selection.
        explicit_only = await preview_archive_bulk(pool, target_ids=[a1])
        assert [row["id"] for row in explicit_only["targets"]] == [str(a1)]

        await store_result(conn, a1, {
            "status": "no_dns", "dns": "no_record", "reachable": False, "live": False,
            "reason": "NXDOMAIN", "addresses": [], "ports": [],
        }, "schedule")
        lv2 = await streak_of(a1)
        assert lv2["consecutive_failures"] == 3
        assert lv2["unreachable_since"] == first_since

        await store_result(conn, a2, {
            "status": "live", "dns": "resolves", "reachable": True, "live": True,
            "reason": None, "addresses": ["203.0.113.10"], "ports": [],
        }, "manual")
        lv_live = public_liveness(await conn.fetchrow(
            f"SELECT {LIVENESS_COLUMNS} FROM targets t {LIVENESS_JOIN} WHERE t.id = $1", a2,
        ))
        assert lv_live.get("consecutive_failures", 0) == 0
        assert lv_live.get("unreachable_since") is None

    # 2. The preview names exactly what the bulk archive then archives, and changes nothing.
    preview = await preview_archive_bulk(pool, liveness=["unreachable", "no_dns"], root_domain="archtest.invalid")
    assert preview["nothing_changed"] is True and preview["would_archive_count"] == 2
    assert [row["id"] for row in preview["targets"]] == [str(a1)]
    assert preview["selected_active_count"] == 1
    assert set(preview["affected_target_ids"]) == {str(a1), str(t1)}
    assert preview["would_pause_schedule_count"] == 2
    assert preview["reason"] == "unreachable"
    async with pool.acquire() as conn:
        assert await conn.fetchval("SELECT is_active FROM targets WHERE id = $1", a1) is True
    # Bulk archive by liveness + root_domain (archives root host + co-archives its web origin)
    bulk_res = await archive_bulk(
        pool, liveness=["unreachable", "no_dns"], root_domain="archtest.invalid",
        note="Cleaned up dead DNS", archived_by="operator",
    )
    assert bulk_res["archived_count"] == 1
    assert bulk_res["targets_archived"] == bulk_res["schedules_paused"] == 2
    assert bulk_res["reason"] == "unreachable"
    assert str(a1) in bulk_res["target_ids"]

    # 3. Verify assert_target_not_archived rejects archived target (both host & origin) and allows active target
    async with pool.acquire() as conn:
        await assert_target_not_archived(conn, t2)
        with pytest.raises(HTTPException) as exc_info:
            await assert_target_not_archived(conn, t1)
        assert exc_info.value.status_code == 409
        assert exc_info.value.detail["error"] == "target_archived"

        # 4. Verify archived_only inventory filter & archive metadata surface
        archived_page = await list_assets(conn, search="archtest.invalid", archived_only=True, limit=20)
        assert [str(row["id"]) for row in archived_page["targets"]] == [str(a1)]
        assert archived_page["targets"][0]["archive"]["reason"] == "unreachable"
        assert archived_page["targets"][0]["archive"]["note"] == "Cleaned up dead DNS"
        assert archived_page["targets"][0]["archive"]["previous_liveness"] == "no_dns"

        archived_v1 = await list_assets_v1(conn, page=Page(limit=20, sort="name"), search="archtest.invalid", archived_only=True)
        assert [str(row["id"]) for row in archived_v1["items"]] == [str(a1)]

        # 5. Subdomain rediscovery must skip archived target without reactivating it
        discovered = await store_discovered_targets(
            conn,
            {"scannable": ["dead.archtest.invalid", "fresh.archtest.invalid"]},
            "archtest.invalid",
            source="subfinder",
        )
        assert discovered["archived_skipped_count"] == 1
        assert "dead.archtest.invalid" in discovered["archived_skipped"]
        assert await conn.fetchval("SELECT is_active FROM targets WHERE id = $1", t1) is False

        # 6. Findings default excludes archived targets; include_archived_targets=True & target_id include them
        await conn.execute(
            "INSERT INTO findings (target_id, fingerprint, title, severity, status, url, tool, source, description) "
            "VALUES ($1, 'fp-arch-1', 'Archived Finding', 'high', 'active', 'https://dead.archtest.invalid/a', 'nuclei', 'dast', 'd'), "
            "($2, 'fp-arch-2', 'Active Finding', 'high', 'active', 'https://live.archtest.invalid/a', 'nuclei', 'dast', 'd')",
            t1, t2,
        )
        async def _query_titles(flt: FindingFilters) -> list[str]:
            p = SqlParams()
            clauses = flt.clauses(p)
            rows, _ = await legacy_page(
                conn, where=clauses, values=p.values, order=legacy_order("severity", "desc"),
                limit=50, offset=0, details=False, project=lambda r: r,
            )
            return [r["title"] for r in rows]

        assert await _query_titles(FindingFilters(root_domain="archtest.invalid", status="active")) == ["Active Finding"]
        assert set(await _query_titles(FindingFilters(root_domain="archtest.invalid", status="active", include_archived_targets=True))) == {"Active Finding", "Archived Finding"}
        assert await _query_titles(FindingFilters(target_id=str(t1), status="active")) == ["Archived Finding"]

    # 7. The restore preview names the archived host and changes nothing; bulk restore
    # reactivates host & co-archived origin and clears metadata_json.archive
    missing = uuid.uuid4()
    preview = await preview_restore_bulk(pool, target_ids=[a1, t2, missing])
    assert preview["nothing_changed"] is True
    assert (preview["would_restore_count"], preview["already_active_count"]) == (2, 1)
    assert [row["id"] for row in preview["targets"]] == [str(a1)] and preview["not_found"] == [str(missing)]
    assert preview["selected_restorable_count"] == 1
    assert set(preview["affected_target_ids"]) == {str(a1), str(t1)}
    async with pool.acquire() as conn:
        replacement = await conn.fetchval(
            """INSERT INTO targets(url, name, discovery_source, is_active)
                VALUES('host://dead.archtest.invalid', 'replacement', 'host', true) RETURNING id""")
    blocked = await preview_restore_bulk(pool, target_ids=[a1])
    assert blocked["conflicting_target_ids"] == [str(a1)]
    assert blocked["would_restore_count"] == blocked["selected_restorable_count"] == 0
    refused = await restore_bulk(pool, target_ids=[a1])
    assert refused["status"] == "failed"
    assert refused["restored_count"] == refused["services_restored"] == 0
    async with pool.acquire() as conn:
        assert await conn.fetchval("SELECT is_active FROM targets WHERE id = $1", a1) is False
        assert await conn.fetchval("SELECT is_active FROM targets WHERE id = $1", t1) is False
        await conn.execute("DELETE FROM targets WHERE id = $1", replacement)
    restore_res = await restore_bulk(pool, target_ids=[a1])
    assert restore_res["restored_count"] == 1
    async with pool.acquire() as conn:
        row = await conn.fetchrow("SELECT is_active, metadata_json FROM targets WHERE id = $1", t1)
        assert row["is_active"] is True
        meta = row["metadata_json"]
        if isinstance(meta, str):
            meta = json.loads(meta)
        assert "archive" not in (meta or {})


def test_an_upsert_on_an_archived_origin_spawns_no_active_host():
    """POST /targets and manual findings upsert ``SET url = targets.url`` on an archived origin: it
    keeps its retired host, and no active host appears for the archived asset. A new origin, even
    one stored archived, still gets its host (as the asset conversion gives every origin one)."""
    async def run():
        async with archival_database() as pool:
            async with pool.acquire() as conn:
                app = await conn.fetchval(
                    "INSERT INTO targets (url, name, root_domain) "
                    "VALUES ('https://shop.zombie.invalid', 'shop', 'zombie.invalid') RETURNING id")
                host = await asset_id_for(conn, app)
            await archive(pool, host, reason="decommissioned")
            async with pool.acquire() as conn:
                hosts = "SELECT count(*) FROM targets WHERE discovery_source = 'host' AND is_active AND url LIKE $1"
                assert await conn.fetchval(hosts, "host://shop.zombie.invalid%") == 0
                await conn.execute(
                    "INSERT INTO targets (url, name) VALUES ('https://shop.zombie.invalid', 'shop') "
                    "ON CONFLICT (tenant_id, canonical_key) DO UPDATE SET url = targets.url")
                assert await conn.fetchval(hosts, "host://shop.zombie.invalid%") == 0
                assert await conn.fetchval("SELECT asset_owner_id FROM targets WHERE id = $1", app) == host
                stored = await conn.fetchval(
                    "INSERT INTO targets (url, name, is_active) "
                    "VALUES ('https://old.zombie.invalid', 'old', false) RETURNING id")
                assert await conn.fetchval("SELECT asset_owner_id FROM targets WHERE id = $1", stored) is not None

    asyncio.run(run())


def test_default_candidate_reads_and_dashboard_numbers_leave_out_archived_targets():
    """2.20.3 added these filters with tests that only looked for text in the SQL. This runs them:
    open leads of an archived web target and of an archived host (device plane) leave the default
    candidate list, an explicit target scope still reads them, and the dashboard's numbers equal
    its view with archived targets, their scans and linked service rows present."""
    import importlib

    try:
        candidates = importlib.import_module("investigation_routes.list_query")
        dashboard = importlib.import_module("operations.dashboard_data")
    except ModuleNotFoundError:
        candidates = importlib.import_module("api.investigation_routes.list_query")
        dashboard = importlib.import_module("api.operations.dashboard_data")

    async def titles(conn, **scope):
        params = SqlParams()
        where = candidates.candidate_filters(
            plane=None, target_id=scope.get("target_id"), device_target_id=scope.get("device_target_id"),
            status=None, params=params)
        sql = "SELECT c.title FROM investigation_candidates c"
        if where:
            sql += " WHERE " + " AND ".join(where)
        return sorted(r["title"] for r in await conn.fetch(sql, *params.values))

    async def scenario():
        async with archival_database() as pool, pool.acquire() as conn:
            ids = {}
            for name in ("live", "gone"):
                ids[name] = await conn.fetchval(
                    "INSERT INTO targets(url,name,root_domain,is_active) VALUES($1,$2,'leads.test',true) RETURNING id",
                    f"https://{name}.leads.test", name)
            hosts = {name: await conn.fetchval("SELECT asset_owner_id FROM targets WHERE id=$1", ids[name])
                     for name in ids}
            assert all(hosts.values()), "each web origin is a linked service of a host asset"
            for name in ids:
                await conn.execute(
                    """INSERT INTO investigation_candidates(plane,family,title,claim,fingerprint,target_id)
                       VALUES('web','idor',$1,'claim',$1,$2)""", f"web lead on {name}", ids[name])
                await conn.execute(
                    """INSERT INTO investigation_candidates(plane,family,title,claim,fingerprint,device_target_id)
                       VALUES('device','default_credentials',$1,'claim',$1,$2)""", f"device lead on {name}", hosts[name])
                await conn.execute(
                    """INSERT INTO scans(target_id,target_url,status,score,completed_at)
                       VALUES($1,$2,'completed',$3,NOW())""",
                    ids[name], f"https://{name}.leads.test", 90 if name == "live" else 10)
            everything = ["device lead on gone", "device lead on live", "web lead on gone", "web lead on live"]
            assert await titles(conn) == everything

            await archive(pool, ids["gone"], reason="decommissioned")
            assert await conn.fetchval("SELECT is_active FROM targets WHERE id=$1", hosts["gone"]) is False
            assert await titles(conn) == ["device lead on live", "web lead on live"]
            # Asking for the archived target by id still reads its leads.
            assert await titles(conn, target_id=ids["gone"]) == ["web lead on gone"]
            assert await titles(conn, device_target_id=hosts["gone"]) == ["device lead on gone"]

            counts = await dashboard.load_dashboard_counts(conn)
            metrics = await dashboard.dashboard_metrics(conn, counts)
            assert metrics["total_targets"] == 1, "one active asset: the host, not its web service too"
            assert float(metrics["avg_score"]) == 90.0, "the archived target's scan is not averaged"
            view = dict(await conn.fetchrow("SELECT total_targets, avg_score FROM dashboard_metrics"))
            assert (int(view["total_targets"]), float(view["avg_score"])) == (1, 90.0)
    asyncio.run(scenario())
