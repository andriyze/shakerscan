"""Retention indexes and the baseline FK against real PostgreSQL.

TARGET_ASSET_TEST_DATABASE_URL addresses a disposable server: each test creates and drops its
own database.
"""

from __future__ import annotations

import asyncio
import contextlib
import importlib
import os
from pathlib import Path
import sys
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT / "scanner", ROOT / "api"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

DSN = os.environ.get("TARGET_ASSET_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DSN, reason="TARGET_ASSET_TEST_DATABASE_URL is not configured")


@contextlib.asynccontextmanager
async def _database():
    asyncpg = pytest.importorskip("asyncpg")
    admin = await asyncpg.connect(DSN)
    name = "retention_idx_" + uuid.uuid4().hex
    pools = []
    try:
        await admin.execute(f'CREATE DATABASE "{name}"')

        async def pool():
            created = await asyncpg.create_pool(DSN, database=name, min_size=1, max_size=3)
            pools.append(created)
            return created

        first = await pool()
        async with first.acquire() as conn:
            await conn.execute((ROOT / "db" / "init.sql").read_text())
        yield pool
    finally:
        for created in pools:
            await created.close()
        await admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        await admin.close()


async def _index_validity(conn, names):
    return {
        name: await conn.fetchval(
            "SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass($1)", name)
        for name in names
    }


def test_startup_leaves_the_indexes_to_a_concurrent_builder_that_rebuilds_an_invalid_one():
    module = importlib.import_module("retest_contract")
    names = [name for name, _table, _definition in module.RETENTION_SCALE_INDEXES]

    async def run():
        async with _database() as pool:
            api_pool, worker_pool = await pool(), await pool()
            # The API and a worker start together.
            await asyncio.gather(
                module.run_schema_migrations(api_pool),
                module.run_schema_migrations(worker_pool),
            )
            async with api_pool.acquire() as conn:
                assert set((await _index_validity(conn, names)).values()) == {None}
            # Two builders at once: one builds, the other yields; neither fails.
            results = await asyncio.gather(
                module.ensure_retention_indexes(api_pool, retry_delays=()),
                module.ensure_retention_indexes(worker_pool, retry_delays=()),
            )
            assert sorted(results[0] + results[1]) == sorted(names)
            async with api_pool.acquire() as conn:
                assert set((await _index_validity(conn, names)).values()) == {True}
                # What a CREATE INDEX CONCURRENTLY interrupted by a restart leaves behind.
                await conn.execute(
                    "UPDATE pg_index SET indisvalid = false WHERE indexrelid = to_regclass($1)",
                    names[0])
            assert await module.ensure_retention_indexes(api_pool, retry_delays=()) == [names[0]]
            async with api_pool.acquire() as conn:
                assert set((await _index_validity(conn, names)).values()) == {True}

    asyncio.run(run())


def test_an_upgraded_baseline_fk_becomes_set_null_and_validated():
    module = importlib.import_module("retest_contract")

    async def run():
        async with _database() as pool:
            api_pool, worker_pool = await pool(), await pool()
            await module.run_schema_migrations(api_pool)
            async with api_pool.acquire() as conn:
                # The constraint as an older release created it.
                await conn.execute(
                    """ALTER TABLE scans DROP CONSTRAINT scans_baseline_scan_id_fkey,
                       ADD CONSTRAINT scans_baseline_scan_id_fkey
                           FOREIGN KEY (baseline_scan_id) REFERENCES scans(id)""")
            await asyncio.gather(
                module.run_schema_migrations(api_pool),
                module.run_schema_migrations(worker_pool),
            )
            async with api_pool.acquire() as conn:
                row = await conn.fetchrow(
                    """SELECT pg_get_constraintdef(oid) AS definition, convalidated
                       FROM pg_constraint WHERE conname = 'scans_baseline_scan_id_fkey'""")
                assert row["definition"].endswith("ON DELETE SET NULL")
                assert row["convalidated"] is True

    asyncio.run(run())
