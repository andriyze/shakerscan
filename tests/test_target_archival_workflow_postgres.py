"""PostgreSQL integration tests for PR 2: Target & Subdomain Archival Workflow."""
from __future__ import annotations

import asyncio
import importlib
import json
import os
import sys
import uuid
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
