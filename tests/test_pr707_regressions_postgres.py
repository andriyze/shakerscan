"""Real PostgreSQL execution tests for every PR #707 regression fix."""
from __future__ import annotations

import asyncio
import importlib
import json
import os
import sys
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest


@asynccontextmanager
async def regression_database():
    asyncpg = pytest.importorskip("asyncpg")
    dsn = os.environ.get("TARGET_ASSET_TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("TARGET_ASSET_TEST_DATABASE_URL is not configured")
    admin = await asyncpg.connect(dsn)
    name = "pr707_reg_" + uuid.uuid4().hex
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


def test_pr707_sql_fixes_on_real_postgres():
    async def run():
        async with regression_database() as pool:
            await _verify_schedule_health(pool)
            await _verify_hunt_list_context_pack(pool)
            await _verify_refuter_columns_and_plan(pool)
            await _verify_targets_active_findings_zero(pool)
            await _verify_candidate_search_escape(pool)

    asyncio.run(run())


async def _verify_schedule_health(pool):
    sched_router = importlib.import_module("schedules.router")
    now = datetime.now(timezone.utc)
    async with pool.acquire() as conn:
        tid = await conn.fetchval(
            "INSERT INTO targets (url, name, root_domain) VALUES ('https://sched.reg.invalid', 'sched', 'reg.invalid') RETURNING id"
        )
        sid = await conn.fetchval(
            "INSERT INTO schedules (target_id, name, frequency, scan_type, is_active) "
            "VALUES ($1, 'daily', 'daily', 'quick', true) RETURNING id",
            tid,
        )
        # Insert 3 recent failed scans so health status becomes 'attention'
        for offset in (30, 20, 10):
            await conn.execute(
                "INSERT INTO scans (target_id, target_url, scan_type, status, error_message, created_at) "
                "VALUES ($1, 'https://sched.reg.invalid', 'quick', 'failed', 'timeout', $2)",
                tid, now - timedelta(minutes=offset),
            )
        schedule_rows = await conn.fetch("SELECT * FROM schedules WHERE id = $1", sid)
        schedules = [sched_router.row_to_dict(r) for r in schedule_rows]
        health = await sched_router._schedule_health_map_for_schedules(conn, schedules)
        assert str(sid) in health, "Schedule health must NOT fail silently when failed scans exist"
        assert health[str(sid)]["status"] in {"attention", "warning"}

        # A newer completed scan must mark the schedule recovered
        await conn.execute(
            "INSERT INTO scans (target_id, target_url, scan_type, status, created_at) "
            "VALUES ($1, 'https://sched.reg.invalid', 'quick', 'completed', $2)",
            tid, now - timedelta(minutes=1),
        )
        recovered = await sched_router._schedule_health_map_for_schedules(conn, schedules)
        assert str(sid) not in recovered


async def _verify_hunt_list_context_pack(pool):
    run_service_mod = importlib.import_module("hunt.run_service")
    async with pool.acquire() as conn:
        tid = await conn.fetchval(
            "INSERT INTO targets (url, name, root_domain) VALUES ('https://hunt.reg.invalid', 'hunt', 'reg.invalid') RETURNING id"
        )
        context_pack = {
            "credential_refs": {"ssh_credential_profile_id": str(uuid.uuid4())},
            "target_skill": {"revision": 1, "notes": None, "summary": "keep null keys"},
            "skills": {"bound": ["web-sqli"]},
            "hunt_start_contract": {
                "policy_adjustments": ["enabled_active"],
                "credential_refs": {"ssh_credential_profile_id": str(uuid.uuid4())},
                "huge_blob": "x" * 1000,
            },
        }
        hid = await conn.fetchval(
            """
            INSERT INTO hunt_runs (
                target_kind, target_id, objective, status, budget_profile,
                policy_json, budget_json, budget_used_json, context_pack
            ) VALUES (
                'network', $1, 'Verify SSH creds in list', 'active', 'balanced',
                '{"active_testing": true, "credential_access": true}'::jsonb,
                '{"max_http_requests": 100, "max_ssh_commands": 10}'::jsonb,
                '{}'::jsonb,
                $2::jsonb
            ) RETURNING id
            """,
            tid, json.dumps(context_pack),
        )
    svc = run_service_mod.HuntRunService(lambda: pool)
    listed = await svc.list(limit=10)
    match = [h for h in listed["hunts"] if h.get("hunt_id") == str(hid)]
    assert len(match) == 1
    assert {"max_hosts", "max_tcp_ports"} <= set(match[0].get("budget_amendable_dimensions") or []), (
        f"SSH dimensions dropped from list_hunts: {match[0]}"
    )
    assert "notes" in match[0]["target_skill"] and match[0]["target_skill"]["notes"] is None


async def _verify_refuter_columns_and_plan(pool):
    arsenal_router = importlib.import_module("arsenal_routes.router")
    arsenal_router._deps.setdefault("_redact_agent_payload", lambda: (lambda v: v))
    async with pool.acquire() as conn:
        tid = await conn.fetchval(
            "INSERT INTO targets (url, name, root_domain) VALUES ('https://ref.reg.invalid', 'ref', 'reg.invalid') RETURNING id"
        )
        await conn.execute(
            """
            INSERT INTO findings (
                target_id, fingerprint, title, severity, status, cwe, url, tool, source,
                description, request, response
            ) VALUES (
                $1, 'fp-ref-1', 'SQLi candidate', 'high', 'active', 'CWE-89',
                'https://ref.reg.invalid/q', 'nuclei', 'dast',
                'desc', 'GET /q?id=1 HTTP/1.1\r\nHost: ref.reg.invalid\r\n\r\n', 'HTTP/1.1 200 OK...'
            )
            """,
            tid,
        )
        rows = await arsenal_router._refuter_window_findings(conn, 10)
        match = [dict(r) for r in rows if r["fingerprint"] == "fp-ref-1"]
        assert len(match) == 1
        assert match[0]["cwe"] == "CWE-89"
        assert match[0]["request"].startswith("GET /q?id=1")
        assert "response" not in match[0]
        plan = arsenal_router._refuter_automation_plan_for_finding(
            match[0], {}, trigger_type="high_severity_unverified", reasons=["unverified"],
        )
        assert plan["minimal_reproducer"]["available"] is True
        assert plan["minimal_reproducer"]["has_request"] is True


async def _verify_targets_active_findings_zero(pool):
    async with pool.acquire() as conn:
        tid = await conn.fetchval(
            "INSERT INTO targets (url, name, root_domain) VALUES ('https://resolved.reg.invalid', 'res', 'reg.invalid') RETURNING id"
        )
        await conn.execute(
            """
            INSERT INTO findings (target_id, fingerprint, title, severity, status, url, tool, source, description)
            VALUES ($1, 'fp-res-1', 'Resolved issue', 'medium', 'resolved', 'https://resolved.reg.invalid/', 'nuclei', 'dast', 'd')
            """,
            tid,
        )
        active = await conn.fetchval(
            """
            SELECT COALESCE((SELECT sum(s.n)::bigint FROM (
                SELECT n FROM finding_summary_counts WHERE target_id = $1 AND status = 'active'
                UNION ALL
                SELECT n FROM finding_summary_deltas WHERE target_id = $1 AND status = 'active'
            ) s), 0)
            """,
            tid,
        )
        assert active == 0, f"Expected 0 (not NULL) for target with only resolved findings, got {active!r}"


async def _verify_candidate_search_escape(pool):
    list_query = importlib.import_module("investigation_routes.list_query")
    list_contract = importlib.import_module("list_contract")
    async with pool.acquire() as conn:
        tid = await conn.fetchval(
            "INSERT INTO targets (url, name, root_domain) VALUES ('https://cand.reg.invalid', 'cand', 'reg.invalid') RETURNING id"
        )
        await conn.execute(
            """
            INSERT INTO investigation_candidates (
                plane, target_id, fingerprint, family, title, claim, status, canonical_locus
            ) VALUES
            ('web', $1, 'cand-fp-1', 'sqli', '100%_literal_match', 'claim1', 'new', '{}'::jsonb),
            ('web', $1, 'cand-fp-2', 'sqli', '100XAliteralXmatch', 'claim2', 'new', '{}'::jsonb)
            """,
            tid,
        )
        params = list_contract.SqlParams()
        where = list_query.candidate_filters(
            plane="web", target_id=tid, device_target_id=None, status=None,
            params=params, search="100%_",
        )
        rows, total = await list_query.legacy_candidates(
            conn, where=where, params=params, limit=10, offset=0,
        )
        assert total == 1
        assert [r["title"] for r in rows] == ["100%_literal_match"]
