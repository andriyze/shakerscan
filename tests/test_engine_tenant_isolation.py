"""Engine multi-tenant isolation tests: middleware, caches, and PostgreSQL RLS."""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
import uuid

from fastapi import FastAPI, Request
import httpx
import pytest

from api import tenant_context, tenant_schema
from api.operations.dashboard_data import KeyedSingleFlightCache, SingleFlightCache
from api.request_guards import detached_statements, statement_timeout_pool_options


def _test_app() -> FastAPI:
    app = FastAPI()
    app.add_middleware(tenant_context.TenantContextMiddleware)

    @app.get("/whoami")
    async def whoami(request: Request):
        return {
            "active": tenant_context.active_tenant_id(),
            "scope": request.scope.get(tenant_context.SCOPE_KEY),
            "raw_header_seen": "x-shakerscan-internal-tenant" in request.headers,
        }

    return app


def test_middleware_ignores_tenant_header_by_default_and_strips_it(monkeypatch):
    monkeypatch.delenv(tenant_context.TRUST_ENV, raising=False)
    app = _test_app()

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            r = await client.get("/whoami", headers={"X-ShakerScan-Internal-Tenant": "tnt_1111111111111111"})
            assert r.status_code == 200
            assert r.json() == {"active": "default", "scope": "default", "raw_header_seen": False}

    asyncio.run(run())


def test_middleware_validates_and_binds_tenant_when_trusted(monkeypatch):
    monkeypatch.setenv(tenant_context.TRUST_ENV, "true")
    app = _test_app()

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            ok = await client.get("/whoami", headers={"X-ShakerScan-Internal-Tenant": "tnt_abcdef0123456789"})
            assert ok.status_code == 200
            assert ok.json() == {
                "active": "tnt_abcdef0123456789",
                "scope": "tnt_abcdef0123456789",
                "raw_header_seen": False,
            }

            prj = await client.get("/whoami", headers={"X-ShakerScan-Internal-Tenant": "prj_0123456789abcdef"})
            assert prj.status_code == 200
            assert prj.json()["active"] == "prj_0123456789abcdef"

            absent = await client.get("/whoami")
            assert absent.status_code == 200 and absent.json()["active"] == "default"

            for bad in ("../etc", "tnt_short", "admin", "tnt_GGGGGGGGGGGGGGGG", "tnt_1111111111111111; DROP"):
                res = await client.get("/whoami", headers={"X-ShakerScan-Internal-Tenant": bad})
                assert res.status_code == 400, bad

    asyncio.run(run())


def test_single_flight_caches_isolate_tenants():
    single = SingleFlightCache(ttl=lambda: 60.0)
    keyed = KeyedSingleFlightCache(ttl=lambda: 60.0)

    async def run():
        with tenant_context.tenant_scope("tnt_1111111111111111"):
            assert await single.get(lambda: asyncio.sleep(0, result="acme-data")) == "acme-data"
            assert await keyed.get("summary", lambda: asyncio.sleep(0, result="acme-k")) == "acme-k"
        with tenant_context.tenant_scope("tnt_2222222222222222"):
            assert await single.get(lambda: asyncio.sleep(0, result="beta-data")) == "beta-data"
            assert await keyed.get("summary", lambda: asyncio.sleep(0, result="beta-k")) == "beta-k"
        # Default tenant remains separate from both.
        assert await single.get(lambda: asyncio.sleep(0, result="default-data")) == "default-data"
        with tenant_context.tenant_scope("tnt_1111111111111111"):
            assert await single.get(lambda: asyncio.sleep(0, result="stale")) == "acme-data"
            assert await keyed.get("summary", lambda: asyncio.sleep(0, result="stale")) == "acme-k"

    asyncio.run(run())


def test_detached_statements_clears_tenant_scope():
    with tenant_context.tenant_scope("tnt_1111111111111111"):
        assert tenant_context.active_tenant_id() == "tnt_1111111111111111"
        with detached_statements():
            assert tenant_context.active_tenant_id() == "default"
            assert tenant_context.rls_tenant_for_acquire() is None
        assert tenant_context.active_tenant_id() == "tnt_1111111111111111"


def test_postgres_rls_same_url_and_worker_propagation(monkeypatch):
    dsn = os.environ.get("TENANT_TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("PostgreSQL test database URL not configured")
    monkeypatch.setenv("SHAKERSCAN_TRUST_TENANT_HEADER", "true")
    asyncpg = pytest.importorskip("asyncpg")
    from api.retest_contract import run_schema_migrations
    from tests.disposable_postgres import require_disposable_database

    dsn = require_disposable_database(dsn, "shakerscan_tenant_test")

    root = Path(__file__).resolve().parents[1]
    init_sql = (root / "db" / "init.sql").read_text(encoding="utf-8")

    async def run():
        pool = await asyncpg.create_pool(dsn, min_size=1, max_size=4, **statement_timeout_pool_options(30_000))
        try:
            async with pool.acquire() as conn:
                assert await conn.fetchval("SELECT current_database()") == "shakerscan_tenant_test"
                await conn.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
                await conn.execute(init_sql)
            await run_schema_migrations(pool)

            t_acme = "tnt_1111111111111111"
            t_beta = "tnt_2222222222222222"

            await tenant_schema.ensure_tenant_schema(pool)  # restart must be idempotent
            for tenant in (t_acme, t_beta):
                with tenant_context.tenant_scope(tenant):
                    async with pool.acquire() as conn:
                        await conn.execute("""INSERT INTO public_api_idempotency
                            (method,path,key_sha256,request_sha256)
                            VALUES ('POST','/test',repeat('a',64),repeat('b',64))""")
                        assert await conn.fetchval("SELECT count(*) FROM public_api_idempotency") == 1

            # 1. Both tenants independently create the EXACT SAME URL!
            with tenant_context.tenant_scope(t_acme):
                async with pool.acquire() as conn:
                    acme_id = await conn.fetchval(
                        "INSERT INTO targets (url, name, root_domain) VALUES ($1, $2, $3) RETURNING id",
                        "https://shared-app.example.com", "Acme App", "example.com",
                    )
            with tenant_context.tenant_scope(t_beta):
                async with pool.acquire() as conn:
                    beta_id = await conn.fetchval(
                        "INSERT INTO targets (url, name, root_domain) VALUES ($1, $2, $3) RETURNING id",
                        "https://shared-app.example.com", "Beta App", "example.com",
                    )
            assert acme_id != beta_id

            # 2. Each tenant sees ONLY its own target + auto-created host asset!
            with tenant_context.tenant_scope(t_acme):
                async with pool.acquire() as conn:
                    rows = await conn.fetch("SELECT id, url, name FROM targets ORDER BY url")
                    assert all(r["id"] != beta_id for r in rows)
                    assert any(r["id"] == acme_id and r["name"] == "Acme App" for r in rows)
            with tenant_context.tenant_scope(t_beta):
                async with pool.acquire() as conn:
                    rows = await conn.fetch("SELECT id, url, name FROM targets ORDER BY url")
                    assert all(r["id"] != acme_id for r in rows)
                    assert any(r["id"] == beta_id and r["name"] == "Beta App" for r in rows)

            # 3. Unscoped background worker inserts scan & finding for Acme -> BEFORE INSERT trigger
            #    automatically propagates tenant_id = t_acme!
            async with pool.acquire() as conn:
                scan_id = await conn.fetchval(
                    "INSERT INTO scans (target_id, target_url, status) VALUES ($1, $2, 'completed') RETURNING id",
                    acme_id, "https://shared-app.example.com",
                )
                finding_id = await conn.fetchval(
                    """INSERT INTO findings (target_id, scan_id, title, severity, status, fingerprint)
                       VALUES ($1, $2, 'Acme SQLi', 'critical', 'active', 'fp-acme-1') RETURNING id""",
                    acme_id, scan_id,
                )
                assert await conn.fetchval("SELECT tenant_id FROM scans WHERE id=$1", scan_id) == t_acme
                assert await conn.fetchval("SELECT tenant_id FROM findings WHERE id=$1", finding_id) == t_acme

            # 4. Acme sees its scan & finding; Beta sees ZERO scans and ZERO findings!
            with tenant_context.tenant_scope(t_acme):
                async with pool.acquire() as conn:
                    assert await conn.fetchval("SELECT count(*) FROM scans") == 1
                    assert await conn.fetchval("SELECT count(*) FROM findings") == 1
            with tenant_context.tenant_scope(t_beta):
                async with pool.acquire() as conn:
                    assert await conn.fetchval("SELECT count(*) FROM scans") == 0
                    assert await conn.fetchval("SELECT count(*) FROM findings") == 0
                    # Cross-tenant write referencing Acme's target_id must be rejected by RLS!
                    with pytest.raises(asyncpg.InsufficientPrivilegeError):
                        await conn.execute(
                            "INSERT INTO scans (target_id, target_url, status) VALUES ($1, $2, 'queued')",
                            acme_id, "https://shared-app.example.com",
                        )

            # 5. Unified device_targets view enforces security_invoker RLS too!
            with tenant_context.tenant_scope(t_acme):
                async with pool.acquire() as conn:
                    await conn.execute(
                        "INSERT INTO device_targets (name, primary_locator) VALUES ('Acme FW', '10.10.0.1')"
                    )
                    assert await conn.fetchval("SELECT count(*) FROM device_targets") == 1
            with tenant_context.tenant_scope(t_beta):
                async with pool.acquire() as conn:
                    assert await conn.fetchval("SELECT count(*) FROM device_targets") == 0
                    # Beta can independently add the exact same IP 10.10.0.1!
                    await conn.execute(
                        "INSERT INTO device_targets (name, primary_locator) VALUES ('Beta FW', '10.10.0.1')"
                    )
                    names = [r["name"] for r in await conn.fetch("SELECT name FROM device_targets")]
                    assert names == ["Beta FW"]
        finally:
            await pool.close()

    asyncio.run(run())


def test_fresh_schema_table_ownership_is_explicit():
    import re
    sql = (Path(__file__).resolve().parents[1] / "db/init.sql").read_text()
    tables = set(re.findall(r"(?im)^CREATE TABLE (?:IF NOT EXISTS )?(\w+)", sql))
    installation = {
        "app_schema_migrations", "policy_profiles", "model_intake_trust_anchors",
        "nodes", "fleet_node_events", "broker_job_leases", "broker_job_results",
        "node_join_tokens", "node_credentials", "intel_bundle_high_water",
    }
    assert "targets" in tables
    assert not tables - installation - set(tenant_schema.ALL_TENANT_TABLES)
    assert not installation.intersection(tenant_schema.ALL_TENANT_TABLES)


def test_standalone_restart_after_early_tenant_schema(monkeypatch):
    dsn = os.environ.get("TENANT_TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("PostgreSQL test database URL not configured")
    asyncpg = pytest.importorskip("asyncpg")
    from api.retest_contract import run_schema_migrations
    from tests.disposable_postgres import require_disposable_database

    dsn = require_disposable_database(dsn, "shakerscan_tenant_test")
    monkeypatch.delenv("SHAKERSCAN_TRUST_TENANT_HEADER", raising=False)

    async def run():
        async with asyncpg.create_pool(dsn, min_size=1, max_size=4) as pool:
            assert await pool.fetchval("SELECT current_database()") == "shakerscan_tenant_test"
            await pool.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
            await pool.execute((Path(__file__).resolve().parents[1] / "db/init.sql").read_text())
            await run_schema_migrations(pool)
            async with pool.acquire() as conn:
                # Early 2.24 applied both changes even without tenant routing.
                await tenant_schema._upgrade_scan_summary_tenant_pk(conn)
                await tenant_schema._upgrade_root_unique_constraints(conn, drop_legacy_global=True)
            await run_schema_migrations(pool)
            await pool.execute("""
                INSERT INTO targets(url) VALUES ('https://example.invalid')
                ON CONFLICT (canonical_key) DO UPDATE SET url=targets.url
            """)
            await pool.execute("INSERT INTO scans(target_url,status) VALUES ('https://example.invalid','pending')")
            assert await pool.fetchval("SELECT summary_compact()") >= 1
            assert await pool.fetchval("SELECT count(*) FROM scan_summary_deltas") == 0
            # Rollback reinstalls the pre-tenant compactor. Both conflict
            # targets must still exist, even with tenant-scoped primary keys.
            from api.targets.scale_summary import SUMMARY_SCHEMA_SQL
            await pool.execute(SUMMARY_SCHEMA_SQL)
            await pool.execute("INSERT INTO scans(target_url,status) VALUES ('https://example.invalid','pending')")
            assert await pool.fetchval("SELECT summary_compact()") >= 1
            monkeypatch.setenv("SHAKERSCAN_TRUST_TENANT_HEADER", "true")
            await tenant_schema.ensure_tenant_schema(pool)
            for name in ("idx_scan_summary_counts_standalone", "idx_finding_summary_counts_standalone"):
                assert not await pool.fetchval("SELECT to_regclass($1)", name)

    asyncio.run(run())
