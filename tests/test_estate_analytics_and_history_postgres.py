"""Real PostgreSQL 18 integration tests for PR 3: Estate Priority Analytics & Unified Asset History."""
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
async def analytics_database():
    asyncpg = pytest.importorskip("asyncpg")
    dsn = os.environ.get("TARGET_ASSET_TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("TARGET_ASSET_TEST_DATABASE_URL is not configured")
    admin = await asyncpg.connect(dsn)
    name = "analytics_test_" + uuid.uuid4().hex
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


def test_estate_analytics_and_unified_asset_history_on_real_postgres():
    async def run():
        async with analytics_database() as pool:
            analytics_mod = importlib.import_module("operations.analytics")
            asset_store = importlib.import_module("targets.asset_store")
            liveness_mod = importlib.import_module("targets.liveness")
            list_query = importlib.import_module("finding_routes.list_query")
            list_contract = importlib.import_module("list_contract")
            now = datetime.now(timezone.utc)

            async with pool.acquire() as conn:
                t_prod = await conn.fetchval(
                    "INSERT INTO targets (url, name, root_domain, is_active, total_scans, last_scanned_at, metadata_json) "
                    "VALUES ('https://app.prod.invalid', 'Prod App', 'prod.invalid', true, 2, $1, '{\"cohort\":\"production\"}'::jsonb) RETURNING id",
                    now - timedelta(hours=2),
                )
                t_dead = await conn.fetchval(
                    "INSERT INTO targets (url, name, root_domain, is_active, total_scans, metadata_json) "
                    "VALUES ('https://dead.prod.invalid', 'Dead Sub', 'prod.invalid', true, 0, '{\"cohort\":\"production\"}'::jsonb) RETURNING id",
                )
                t_arch = await conn.fetchval(
                    "INSERT INTO targets (url, name, root_domain, is_active, total_scans, metadata_json) "
                    "VALUES ('https://old.prod.invalid', 'Archived Sub', 'prod.invalid', true, 1, '{\"cohort\":\"production\"}'::jsonb) RETURNING id",
                )
                archive_mod = importlib.import_module("targets.archive")
                await archive_mod.archive(pool, t_arch, reason="decommissioned")
                t_lab = await conn.fetchval(
                    "INSERT INTO targets (url, name, root_domain, is_active, total_scans, metadata_json) "
                    "VALUES ('https://lab.test.invalid', 'Lab', 'test.invalid', true, 1, '{\"cohort\":\"lab\"}'::jsonb) RETURNING id",
                )
                a_dead = await liveness_mod.asset_id_for(conn, t_dead)
                await liveness_mod.store_result(conn, a_dead, {
                    "status": "unreachable", "dns": "resolves", "reachable": False, "live": False,
                    "reason": "timeout", "addresses": [], "ports": [],
                }, "manual")

                # Completed scan with observed risk grade C and canonical adequate assurance (72 >= 70)
                await conn.execute(
                    """
                    INSERT INTO scans (target_id, target_url, scan_type, run_kind, status, score, grade,
                                       assurance_score, findings_count, created_at, completed_at, result)
                    VALUES ($1, 'https://app.prod.invalid', 'scan', 'web_dast', 'completed', 68, 'C',
                            72, 2, $2, $2, '{"result":{"risk_assessment_state":"observed","application_observed":true}}'::jsonb)
                    """,
                    t_prod, now - timedelta(hours=2),
                )
                # Not-examined scan must NOT inflate observed A grades
                await conn.execute(
                    """
                    INSERT INTO scans (target_id, target_url, scan_type, run_kind, status, score, grade,
                                       assurance_score, findings_count, created_at, completed_at, result)
                    VALUES ($1, 'https://dead.prod.invalid', 'scan', 'web_dast', 'completed', 100, 'A',
                            0, 0, $2, $2, '{"result":{"risk_assessment_state":"not_examined","application_observed":false}}'::jsonb)
                    """,
                    t_dead, now - timedelta(hours=1),
                )
                # Completed Hunt + awaiting_planner Hunt with a pending permission request on t_prod
                hid = await conn.fetchval(
                    """
                    INSERT INTO hunt_runs (target_kind, target_id, objective, status, budget_profile,
                                           policy_json, budget_json, budget_used_json, context_pack, created_at, completed_at)
                    VALUES ('web', $1, 'Verify prod authz', 'completed', 'balanced',
                            '{"active_testing":true}'::jsonb, '{"max_http_requests":100}'::jsonb,
                            '{}'::jsonb, '{}'::jsonb, $2, $2)
                    RETURNING id
                    """,
                    t_prod, now - timedelta(hours=1),
                )
                hid_live = await conn.fetchval(
                    """
                    INSERT INTO hunt_runs (target_kind, target_id, objective, status, budget_profile,
                                           policy_json, budget_json, budget_used_json, context_pack, created_at)
                    VALUES ('web', $1, 'Active planner check', 'awaiting_planner', 'balanced',
                            '{"active_testing":true}'::jsonb, '{"max_http_requests":100}'::jsonb,
                            '{}'::jsonb, '{}'::jsonb, $2)
                    RETURNING id
                    """,
                    t_prod, now - timedelta(minutes=20),
                )
                await conn.execute(
                    """
                    INSERT INTO hunt_permission_requests (
                        hunt_run_id, kind, reason_code, subject_json, subject_digest, status, expires_at
                    )
                    VALUES ($1, 'budget.raise', 'budget_exhausted', '{}'::jsonb, $2, 'pending', $3)
                    """,
                    hid_live, "a" * 64, now + timedelta(hours=1),
                )
                proof_contracts = importlib.import_module("proof_contracts")
                canonical_proof = json.dumps({
                    "proof_contract_v2": {
                        "schema_version": "proof-contract/v2",
                        "contract_id": next(iter(proof_contracts.CANONICAL_PROOF_CONTRACTS)),
                        "contract_version": "1",
                        "reexecution": {"required": True, "performed": True, "verifier_build": "test"},
                        "verdict": "verified",
                        "promotable": True,
                        "predicate": {"satisfied": True, "missing": []},
                    },
                    "proof_state": "verified",
                    "triage": {"verified": True},
                })
                # Verified high finding (from Hunt) + deterministic-retest-verified medium + archived critical + lab critical
                await conn.execute(
                    """
                    INSERT INTO findings (target_id, hunt_run_id, fingerprint, title, severity, status, url, tool, source,
                                          description, last_verification_verdict, evidence, resurfaced_count, first_seen_at, last_seen_at)
                    VALUES
                    ($1, $2, 'fp-p1', 'SQL Injection in /api/orders', 'high', 'active', 'https://app.prod.invalid/api/orders',
                     'sqlmap', 'deep_hunt', 'd', 'exploited', $6::jsonb, 1, $5, $5),
                    ($1, NULL, 'fp-p2', 'Missing CSP Header', 'medium', 'active', 'https://app.prod.invalid/',
                     'nuclei', 'dast', 'd', 'exploited', '{}'::jsonb, 0, $5, $5),
                    ($3, NULL, 'fp-arch', 'Archived Critical', 'critical', 'active', 'https://old.prod.invalid/',
                     'nuclei', 'dast', 'd', 'exploited', $6::jsonb, 0, $5, $5),
                    ($4, NULL, 'fp-lab', 'Lab Critical', 'critical', 'active', 'https://lab.test.invalid/',
                     'nuclei', 'dast', 'd', 'exploited', $6::jsonb, 0, $5, $5)
                    """,
                    t_prod, hid, t_arch, t_lab, now - timedelta(minutes=30), canonical_proof,
                )
                f_retest_id = await conn.fetchval("SELECT id FROM findings WHERE fingerprint = 'fp-p2'")
                await conn.execute(
                    """
                    INSERT INTO finding_verifications (
                        finding_id, target_id, status, verdict, verification_mode, finding_type, target_url, created_at
                    )
                    VALUES ($1, $2, 'completed', 'exploited', 'deterministic', 'header', 'https://app.prod.invalid/', $3)
                    """,
                    f_retest_id, t_prod, now - timedelta(minutes=15),
                )

                summary = await analytics_mod.build_estate_analytics(conn, cohort="operational", window_days=30)
                # Archived and lab findings MUST be excluded from operational analytics
                top_titles = [f["title"] for f in summary["top_priority_findings"]]
                assert top_titles == ["SQL Injection in /api/orders", "Missing CSP Header"]
                assert summary["top_priority_findings"][0]["proof_state"] == "verified"
                assert summary["top_priority_findings"][0]["exposure_class"] == "public"
                assert summary["top_priority_findings"][0]["resurfaced_count"] == 1
                assert summary["systemic_issues"][0]["title"] == "SQL Injection in /api/orders"
                assert summary["posture_distribution"]["risk_grades"]["C"] == 1
                assert summary["posture_distribution"]["risk_grades"]["A"] == 0  # not_examined excluded!
                assert summary["posture_distribution"]["not_examined_count"] == 1
                assert summary["posture_distribution"]["assurance_bands"]["adequate"] == 1
                assert summary["posture_distribution"]["unreachable_count"] == 1
                assert summary["hunts_summary"]["active_count"] == 1
                assert summary["hunts_summary"]["awaiting_permission_count"] == 1
                assert summary["hunts_summary"]["completed_window_count"] == 1
                assert summary["hunts_summary"]["verified_by_hunt_count"] == 1
                assert summary["coverage_matrix"]["total_targets"] == 3
                assert summary["coverage_matrix"]["total_active_assets"] == 2
                assert summary["coverage_matrix"]["total_active_targets"] == 2
                assert summary["coverage_matrix"]["assessed_targets"] == 1
                assert summary["coverage_matrix"]["coverage_pct"] == 50.0
                assert summary["coverage_matrix"]["scan_and_hunt"] == 1
                assert summary["coverage_matrix"]["archived_count"] == 1
                assert len(summary["trend"]) >= 30

                # Lab cohort must NOT see operational archived target count
                lab_summary = await analytics_mod.build_estate_analytics(conn, cohort="lab", window_days=30)
                assert lab_summary["coverage_matrix"]["archived_count"] == 0

                # Dashboard finding totals MUST exclude archived targets' findings
                dashboard_data = importlib.import_module("operations.dashboard_data")
                dash_counts = await dashboard_data.load_dashboard_counts(conn)
                assert dash_counts.active_findings() == 3  # 2 prod + 1 lab; archived critical excluded!
                assert dash_counts.active_findings("critical") == 1  # only lab, not archived!

                # KeyedSingleFlightCache caches per key without cross-cohort bleed
                keyed_cache = dashboard_data.KeyedSingleFlightCache(ttl=lambda: 30.0)
                c1 = await keyed_cache.get("operational:30", lambda: asyncio.sleep(0, result={"cohort": "operational"}))
                c2 = await keyed_cache.get("lab:30", lambda: asyncio.sleep(0, result={"cohort": "lab"}))
                assert c1["cohort"] == "operational" and c2["cohort"] == "lab"

                # Verify Findings priority sort + cohort filter
                p = list_contract.SqlParams()
                clauses = list_query.FindingFilters(status="active", cohort="operational").clauses(p)
                rows, total = await list_query.legacy_page(
                    conn, where=clauses, values=p.values,
                    order=list_query.legacy_order("priority", "desc"),
                    limit=20, offset=0, details=False, project=lambda r: r,
                )
                assert total == 2
                assert [r["title"] for r in rows] == ["SQL Injection in /api/orders", "Missing CSP Header"]

                # Verify unified asset history kind='all' combines scans, hunts, and findings
                unified = await asset_store.asset_history(conn, t_prod, kind="all", limit=20)
                assert unified["kind"] == "all"
                assert unified["total"] == 5  # 1 scan + 2 hunts + 2 findings
                kinds = {item["record_kind"] for item in unified["items"]}
                assert kinds == {"scans", "hunts", "findings"}
                # Deterministic retest verification MUST show proof_state='verified' in asset history
                # and never overload risk_assessment_state with Hunt stop_reason or finding verdict
                retest_hist = next(i for i in unified["items"] if i["title"] == "Missing CSP Header")
                assert retest_hist["proof_state"] == "verified"
                assert retest_hist["risk_assessment_state"] is None
                assert retest_hist["last_verification_verdict"] == "exploited"
                hunt_hist_all = next(i for i in unified["items"] if i["record_kind"] == "hunts" and i["id"] == hid)
                assert hunt_hist_all["risk_assessment_state"] is None
                assert "stop_reason" in hunt_hist_all

                # Cancelled/failed Hunts on an otherwise un-hunted target must NOT count as "hunted" coverage
                await conn.execute(
                    """
                    INSERT INTO hunt_runs (target_id, target_kind, objective, status, budget_profile,
                                           policy_json, budget_json, budget_used_json, context_pack, created_at, completed_at)
                    VALUES ($1, 'web', 'Cancelled hunt', 'cancelled', 'balanced',
                            '{}'::jsonb, '{}'::jsonb, '{}'::jsonb, '{}'::jsonb, $2, $2)
                    """,
                    t_dead, now - timedelta(minutes=10),
                )
                after_cancel = await analytics_mod.build_estate_analytics(conn, cohort="operational", window_days=30)
                assert after_cancel["coverage_matrix"]["scan_and_hunt"] == 1
                assert after_cancel["coverage_matrix"]["hunt_only"] == 0

                # _open_candidates excludes archived targets by default and respects cohort filter
                findings_router = importlib.import_module("finding_routes.router")
                await conn.execute(
                    """
                    INSERT INTO investigation_candidates (
                        target_id, plane, family, canonical_locus, fingerprint, title, claim, claimed_severity,
                        status, first_seen_at, last_seen_at
                    ) VALUES
                        ($1, 'web', 'sqli', '{"route":"/prod"}'::jsonb, 'fp-prod', 'Prod candidate', 'claim', 'high', 'new', $4, $4),
                        ($2, 'web', 'sqli', '{"route":"/dead"}'::jsonb, 'fp-dead', 'Archived candidate', 'claim', 'critical', 'new', $4, $4),
                        ($3, 'web', 'sqli', '{"route":"/lab"}'::jsonb, 'fp-lab', 'Lab candidate', 'claim', 'high', 'new', $4, $4)
                    """,
                    t_prod, t_arch, t_lab, now,
                )
                cands_op, cands_op_total = await findings_router._open_candidates(
                    conn, hunt_id=None, severities=None, target_id=None, root_domain=None,
                    search=None, seen_within_days=None, include_archived_targets=False, cohort="operational",
                )
                assert cands_op_total == 1
                assert [c["title"] for c in cands_op] == ["Prod candidate"]
                cands_all_arch, cands_all_arch_total = await findings_router._open_candidates(
                    conn, hunt_id=None, severities=None, target_id=None, root_domain=None,
                    search=None, seen_within_days=None, include_archived_targets=True, cohort="all",
                )
                assert cands_all_arch_total == 3

                hunts_hist = await asset_store.asset_history(conn, t_prod, kind="hunts", limit=20)
                assert hunts_hist["total"] == 2
                completed_hunt_hist = next(i for i in hunts_hist["items"] if i["id"] == hid)
                assert completed_hunt_hist["objective"] == "Verify prod authz"
                assert completed_hunt_hist["findings_count"] == 1

                # An internal asm_recon scan with grade A must NOT overwrite the application grade C
                await conn.execute(
                    """
                    INSERT INTO scans (target_id, target_url, scan_type, run_kind, scan_role, status, score, grade,
                                       assurance_score, findings_count, created_at, completed_at, result)
                    VALUES ($1, 'https://app.prod.invalid', 'scan', 'web_dast', 'asm_recon', 'completed', 100, 'A',
                            10, 0, $2, $2, '{"result":{"risk_assessment_state":"observed","application_observed":true}}'::jsonb)
                    """,
                    t_prod, now - timedelta(minutes=5),
                )
                # A regression is counted on the day it resurfaced, not on every later day a Scan
                # re-observes the finding: this one came back 20 days ago and was seen again today.
                resurfaced_day = now - timedelta(days=20)
                await conn.execute(
                    """
                    INSERT INTO findings (target_id, fingerprint, title, severity, status, source, tool,
                                          resurfaced_count, first_seen_at, last_seen_at, last_resurfaced_at, evidence)
                    VALUES ($1, 'fp-old-resurfaced', 'Old Resurfaced Bug', 'medium', 'active', 'scan', 'nuclei',
                            2, $2, $3, $4, '{}'::jsonb)
                    """,
                    t_prod, now - timedelta(days=45), now, resurfaced_day,
                )
                # Reopening a resolved finding stamps the day it came back (trigger on resurfaced_count).
                await conn.execute("UPDATE findings SET status = 'resolved', resolved_at = $1 WHERE fingerprint = 'fp-p1'",
                                   now - timedelta(minutes=20))
                await conn.execute(
                    "UPDATE findings SET status = 'active', resolved_at = NULL, last_seen_at = NOW(), "
                    "resurfaced_count = resurfaced_count + 1 WHERE fingerprint = 'fp-p1'"
                )
                # A later re-observation that does not reopen it leaves the stamp alone.
                stamped = await conn.fetchval("SELECT last_resurfaced_at FROM findings WHERE fingerprint = 'fp-p1'")
                assert stamped is not None
                await conn.execute("UPDATE findings SET last_seen_at = NOW(), resurfaced_count = resurfaced_count "
                                   "WHERE fingerprint = 'fp-p1'")
                assert await conn.fetchval(
                    "SELECT last_resurfaced_at FROM findings WHERE fingerprint = 'fp-p1'") == stamped
                after_asm_and_regress = await analytics_mod.build_estate_analytics(conn, cohort="operational", window_days=30)
                assert after_asm_and_regress["posture_distribution"]["risk_grades"]["C"] == 1
                assert after_asm_and_regress["posture_distribution"]["risk_grades"]["A"] == 0
                regressed_by_day = {pt["date"]: pt["regressed"] for pt in after_asm_and_regress["trend"]}
                assert regressed_by_day[resurfaced_day.strftime("%Y-%m-%d")] == 1
                assert regressed_by_day[stamped.astimezone(timezone.utc).strftime("%Y-%m-%d")] == 1
                assert sum(regressed_by_day.values()) == 2

                # Re-archiving an already-archived target preserves its original archive metadata
                archive_mod = importlib.import_module("targets.archive")
                first_arch = await archive_mod.archive(pool, t_dead, reason="unreachable", note="first")
                second_arch = await archive_mod.archive(pool, t_dead)
                assert second_arch["already_archived"] is True
                assert second_arch["archive"]["at"] == first_arch["archive"]["at"]
                assert second_arch["archive"]["reason"] == "unreachable"

                # archive_bulk honors min_consecutive_failures
                t_one_fail = await conn.fetchval(
                    "INSERT INTO targets (url, name, root_domain, is_active) "
                    "VALUES ('https://flaky.prod.invalid', 'Flaky', 'prod.invalid', true) RETURNING id",
                )
                a_flaky = await liveness_mod.asset_id_for(conn, t_one_fail)
                await liveness_mod.store_result(conn, a_flaky, {
                    "status": "unreachable", "dns": "resolves", "reachable": False, "live": False,
                    "reason": "timeout", "addresses": [], "ports": [],
                }, "schedule")
                skipped_bulk = await archive_mod.archive_bulk(
                    pool, liveness=["unreachable"], root_domain="prod.invalid", min_consecutive_failures=2,
                )
                assert skipped_bulk["archived_count"] == 0
                await liveness_mod.store_result(conn, a_flaky, {
                    "status": "unreachable", "dns": "resolves", "reachable": False, "live": False,
                    "reason": "timeout", "addresses": [], "ports": [],
                }, "schedule")
                done_bulk = await archive_mod.archive_bulk(
                    pool, liveness=["unreachable"], root_domain="prod.invalid", min_consecutive_failures=2,
                )
                assert done_bulk["archived_count"] == 1

                # Just before the first displayed UTC day still falls inside a rolling
                # 30 x 24 hour window. It must not inflate the chart's Hunt total.
                before_chart = now.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=29, seconds=1)
                await conn.execute(
                    """INSERT INTO hunt_runs (target_id, target_kind, objective, status, budget_profile,
                                             policy_json, budget_json, budget_used_json, context_pack, created_at, completed_at)
                       VALUES ($1, 'web', 'Previous day', 'completed', 'balanced',
                               '{}', '{}', '{}', '{}', $2, $2)""",
                    t_prod, before_chart,
                )
                chart = await analytics_mod.build_estate_analytics(conn, cohort="operational", window_days=30)
                assert chart["hunts_summary"]["completed_window_count"] == sum(
                    point["hunts_completed"] for point in chart["trend"]
                )

    asyncio.run(run())


class _RecordingConnection:
    """Passes every call through to an asyncpg connection and keeps the SQL text it ran."""

    def __init__(self, conn):
        self._conn = conn
        self.statements: list[str] = []

    def __getattr__(self, name):
        attr = getattr(self._conn, name)
        if name not in {"fetch", "fetchrow", "fetchval", "execute"}:
            return attr

        async def recorded(query, *args, **kwargs):
            self.statements.append(str(query))
            return await attr(query, *args, **kwargs)

        return recorded


def test_estate_analytics_projects_proof_on_bounded_rows_and_keeps_the_priority_order():
    """The proof projection never orders or filters every active finding (it did, and took seconds on
    a 200k-finding estate): verified rows come from the proof candidates, the rest from the plain
    priority order, and systemic issues group on a byte-compared title key. The result is unchanged."""
    async def run():
        async with analytics_database() as pool:
            analytics_mod = importlib.import_module("operations.analytics")
            list_query = importlib.import_module("finding_routes.list_query")
            now = datetime.now(timezone.utc)
            proof = json.dumps({"proof_of_exploitation": True, "proof_type": "response"})
            async with pool.acquire() as conn:
                targets = [
                    await conn.fetchval(
                        "INSERT INTO targets (url, name, root_domain, is_active, total_scans, metadata_json) "
                        "VALUES ($1, $2, 'order.invalid', true, 1, '{\"cohort\":\"production\"}'::jsonb) RETURNING id",
                        f"https://app{index}.order.invalid", f"App {index}",
                    )
                    for index in range(2)
                ]
                severities = ["critical", "high", "medium", "low", "info"]
                expected_rest = []
                for index in range(20):
                    severity = severities[index % 5]
                    seen = now - timedelta(minutes=index)
                    await conn.execute(
                        "INSERT INTO findings (target_id, fingerprint, title, severity, url, status, evidence, last_seen_at) "
                        "VALUES ($1, $2, $3, $4, 'https://app.order.invalid/x', 'active', '{}'::jsonb, $5)",
                        targets[index % 2], f"plain-{index}",
                        " Shared Title " if index % 2 else "shared title", severity, seen,
                    )
                    expected_rest.append((5 - index % 5, -index, f"plain-{index}"))
                # Two proven rows, the low one must still come first.
                for name, severity in (("proven-low", "low"), ("proven-high", "high")):
                    await conn.execute(
                        "INSERT INTO findings (target_id, fingerprint, title, severity, url, status, evidence, last_seen_at) "
                        "VALUES ($1, $2, 'Proven Issue', $3, 'https://app.order.invalid/p', 'active', $4::jsonb, $5)",
                        targets[0], name, severity, proof, now - timedelta(hours=1),
                    )
                fingerprints = dict(await conn.fetch("SELECT id::text, fingerprint FROM findings"))

                recorder = _RecordingConnection(conn)
                summary = await analytics_mod.build_estate_analytics(recorder, cohort="operational", window_days=30)

            top = summary["top_priority_findings"]
            assert [fingerprints[item["id"]] for item in top[:2]] == ["proven-high", "proven-low"]
            assert [item["proof_state"] for item in top[:2]] == ["verified", "verified"]
            assert all(item["proof_state"] != "verified" for item in top[2:])
            assert [fingerprints[item["id"]] for item in top[2:]] == [
                name for _rank, _age, name in sorted(expected_rest, reverse=True)
            ][:10]

            issues = {issue["title_key"]: issue for issue in summary["systemic_issues"]}
            shared = issues["shared title"]
            assert (shared["finding_count"], shared["affected_targets"], shared["verified_count"]) == (20, 2, 0)
            assert shared["severity"] == "critical"
            assert sorted(shared["sample_targets"]) == ["https://app0.order.invalid", "https://app1.order.invalid"]
            proven = issues["proven issue"]
            assert (proven["finding_count"], proven["affected_targets"], proven["verified_count"]) == (2, 1, 2)
            assert summary["systemic_issues"][0]["title_key"] == "proven issue"

            verified_sql = list_query.VERIFIED_FILTER_SQL
            joined = "\n".join(recorder.statements)
            assert f"({verified_sql}) DESC" not in joined  # no sort keyed on every row's proof
            assert f"FILTER (WHERE {verified_sql})" not in joined  # no projection inside the grouping
            assert "GROUP BY lower(btrim(f.title))\n" not in joined  # no linguistic sort of every title

    asyncio.run(run())


def test_estate_posture_grades_an_asset_by_its_worst_member_app_and_any_stale_app():
    """Two web apps on one host are one asset: an F on one app is not hidden by a newer A on the
    other, and one stale app makes the asset stale even when its sibling was scanned today."""
    async def run():
        async with analytics_database() as pool:
            analytics_mod = importlib.import_module("operations.analytics")
            now = datetime.now(timezone.utc)
            observed = '{"result":{"risk_assessment_state":"observed","application_observed":true}}'
            async with pool.acquire() as conn:
                app_a = await conn.fetchval(
                    "INSERT INTO targets (url, name, root_domain, is_active, total_scans, last_scanned_at, metadata_json) "
                    "VALUES ('https://shop.grade.invalid', 'A', 'grade.invalid', true, 1, $1, "
                    "'{\"cohort\":\"production\"}'::jsonb) RETURNING id", now - timedelta(days=40),
                )
                app_b = await conn.fetchval(
                    "INSERT INTO targets (url, name, root_domain, is_active, total_scans, last_scanned_at, metadata_json) "
                    "VALUES ('https://shop.grade.invalid:8443', 'B', 'grade.invalid', true, 1, $1, "
                    "'{\"cohort\":\"production\"}'::jsonb) RETURNING id", now - timedelta(hours=1),
                )
                owners = await conn.fetch("SELECT DISTINCT asset_owner_id FROM targets WHERE id = ANY($1::uuid[])",
                                          [app_a, app_b])
                assert len(owners) == 1 and owners[0]["asset_owner_id"] is not None
                for target, grade, url, at in ((app_a, "F", "https://shop.grade.invalid", now - timedelta(days=40)),
                                               (app_b, "A", "https://shop.grade.invalid:8443", now - timedelta(hours=1))):
                    await conn.execute(
                        "INSERT INTO scans (target_id, target_url, scan_type, run_kind, status, score, grade, "
                        "assurance_score, findings_count, created_at, completed_at, result) "
                        "VALUES ($1, $2, 'scan', 'web_dast', 'completed', 50, $3, 80, 0, $4, $4, $5::jsonb)",
                        target, url, grade, at, observed,
                    )
                summary = await analytics_mod.build_estate_analytics(conn, cohort="operational", window_days=30)
                grades = summary["posture_distribution"]["risk_grades"]
                assert grades["F"] == 1
                assert grades["A"] == 0
                assert summary["coverage_matrix"]["total_active_assets"] == 1
                assert summary["coverage_matrix"]["stale"] == 1

    asyncio.run(run())
