"""The estate's examined percentage needs settled target traffic, not a Hunt row."""
from __future__ import annotations

import asyncio
import importlib
import json

from tests.test_estate_analytics_and_history_postgres import analytics_database


def test_estate_coverage_requires_an_executed_hunt_action():
    async def run():
        async with analytics_database() as pool:
            analytics = importlib.import_module("operations.analytics")
            async with pool.acquire() as conn:
                target = await conn.fetchval(
                    "INSERT INTO targets(url) VALUES ('https://untested.example.invalid') RETURNING id")
                hunt = await conn.fetchval("""INSERT INTO hunt_runs
                    (target_kind,target_id,objective,status,budget_profile,
                     policy_json,budget_json,budget_used_json,context_pack)
                    VALUES ('web',$1,'Examine target','active','balanced','{}','{}','{}','{}')
                    RETURNING id""", target)

                async def check(examined):
                    result = await analytics.build_estate_analytics(conn, cohort="all", window_days=14)
                    coverage = result["coverage_matrix"]
                    assert coverage["assessed_targets"] == int(examined)
                    assert coverage["coverage_pct"] == (100.0 if examined else 0.0)
                    assert coverage["hunt_only"] == 1  # Run history is independent of examination.

                await check(False)  # A started Hunt with no actions has examined nothing.
                action = await conn.fetchval("""INSERT INTO hunt_actions
                    (hunt_run_id,capability_name,status,result_summary)
                    VALUES ($1,'http.request','reserved','{}') RETURNING id""", hunt)
                cases = [
                    ("running", {"budget_consumed": {"http_requests": 1}}, False),
                    ("completed", {}, False),
                    ("completed", {"budget_consumed": {"agent_actions": 1}}, False),
                    ("completed", {"status": "queued", "budget_consumed": {"http_requests": 1}}, False),
                    ("completed", {"queued": {}, "budget_consumed": {"http_requests": 1}}, False),
                    ("completed", {"queued_scan": "scan-id", "budget_consumed": {"http_requests": 1}}, False),
                    ("completed", {"receipt_observations": [{"status": "QUEUED"}],
                                   "budget_consumed": {"http_requests": 1}}, False),
                    ("completed", {"budget_consumed": {"http_requests": "1"}}, False),
                    ("completed", {"budget_consumed": {"http_requests": True}}, False),
                    ("completed", {"budget_consumed": {"http_requests": 0.5}}, False),
                    ("completed", {"budget_accounting": {"actual": {"http_requests": 0}},
                                   "budget_consumed": {"http_requests": 1}}, False),
                    ("completed", {"budget_consumed": [{"http_requests": 1}]}, False),
                    ("completed", {"budget_consumed": {"http_requests": 1}}, True),
                    ("partial", {"budget_accounting": {"actual": {"tcp_ports_attempted": 1}}}, True),
                    ("blocked", {"budget_consumed": {"http_requests": 1}}, False),
                ]
                for status, summary, examined in cases:
                    await conn.execute("UPDATE hunt_actions SET status=$2,result_summary=$3::jsonb WHERE id=$1",
                                       action, status, json.dumps(summary))
                    await check(examined)

    asyncio.run(run())
