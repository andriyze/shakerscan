"""Local regression cases for ASM lease ownership, rate decisions and evidence."""
import asyncio
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch
from uuid import uuid4

from api.asm_inventory import DEFAULT_LEASE_TTL_SECONDS, keep_test_batch_leased, normalize_path
from api.scan.asm_batch_helpers import (
    maybe_fail_unadmittable_canonical_batch,
    mark_inventory_gap,
    record_canonical_v2_asm_evidence,
)


def test_running_batch_refreshes_immediately_and_beyond_the_first_lease_window():
    endpoint_id, scan_id = uuid4(), uuid4()
    now, expires = 0, 2  # Queue time already consumed nearly all the initial lease.
    updates = []

    async def refresh(_query, ids, owner, ttl, running_scan_id):
        nonlocal expires
        updates.append((now, ids, owner, running_scan_id))
        if now >= expires or now >= 1.5 * DEFAULT_LEASE_TTL_SECONDS:
            return "UPDATE 0"
        expires = now + int(ttl)
        return "UPDATE 1"

    async def advance(seconds):
        nonlocal now
        now += seconds
        assert now <= 2 * DEFAULT_LEASE_TTL_SECONDS

    pool = SimpleNamespace(acquire=lambda: nullcontext(SimpleNamespace(execute=refresh)))
    with patch("api.asm_inventory.asyncio.sleep", advance):
        asyncio.run(keep_test_batch_leased(
            pool, [endpoint_id], lease_owner="original", scan_id=str(scan_id),
        ))
    assert updates[0][0] == 0
    assert updates[-1][0] >= 1.5 * DEFAULT_LEASE_TTL_SECONDS
    assert all(row[1:] == ([endpoint_id], "original", scan_id) for row in updates)


def test_inventory_loss_qualifies_the_report_without_discarding_other_evidence():
    report = {
        "scan_metadata": {"grade_reliable": True, "scan_id": "first"},
        "coverage": {"status": "complete", "reasons": ["other"]},
        "findings": [{"title": "preserve"}],
    }
    mark_inventory_gap(report, reason="asm_lease_lost", lost_leases=1)
    assert report["coverage"] == {
        "status": "partial", "reasons": ["other", "asm_lease_lost"],
        "grade_reliability": {"reliable": False, "reasons": ["asm_lease_lost"]},
    }
    assert report["scan_metadata"] == {
        "partial": True, "grade_reliable": False, "asm_lost_leases": 1, "scan_id": "first",
        "status": "partial", "grade_reliability_reasons": ["asm_lease_lost"],
    }
    assert report["findings"] == [{"title": "preserve"}]


def test_partial_lease_loss_never_appends_stale_evidence_or_credits_other_routes():
    claimed = [{"id": key, "path": "/" + key, "method": "GET"} for key in ("a", "b", "c")]
    candidates = [
        {"candidate_id": row["id"], "method": "GET", "canonical_path": row["path"], "family_hints": ["xss"]}
        for row in claimed
    ]
    observations = [
        {"kind": "candidate_attempt", "attempt_id": "att-" + row["id"], "candidate_id": row["id"],
         "status": "success", "family": "xss", "budget_consumed": {"http_requests": 1}}
        for row in claimed
    ]
    conn = SimpleNamespace(transaction=nullcontext, fetch=AsyncMock(side_effect=[
        [{"kind": "candidate", "content_json": {"entries": candidates}}],
        [{"action_id": "verify.1", "observations_json": observations}],
    ]))
    inventory = SimpleNamespace(
        normalize_path=normalize_path,
        mark_tested=AsyncMock(side_effect=lambda conn, ids, **kwargs: int(ids != ["b"])),
        mark_partial=AsyncMock(return_value=1),
        record_endpoint_attempts=AsyncMock(return_value=1),
    )
    counts = asyncio.run(record_canonical_v2_asm_evidence(
        conn, inventory, claimed=claimed, findings=[{"method": "GET", "url": "https://example.test/a"}],
        result={"target": "https://example.test"}, scan_id=str(uuid4()), parent_id=None,
        campaign_id=None, worker_id="w1", auth_state="anonymous", check_family="xss",
        started_at=None, completed_at=None, lease_owner="first",
    ))
    assert counts == (2, 1)
    assert [(call.args[1], call.kwargs["verdict"]) for call in inventory.mark_tested.await_args_list] == [
        (["a"], "findings"), (["b"], "clean"), (["c"], "clean"),
    ]
    attempts = inventory.record_endpoint_attempts.await_args_list
    assert [(c.args[1], c.kwargs["scanner_telemetry_json"]["findings_count"]) for c in attempts] == [
        (["a"], 1), (["c"], 0),
    ]


def test_rate_cap_does_not_overwrite_cancellation_or_reject_unlimited_admission():
    conn = SimpleNamespace(transaction=nullcontext, execute=AsyncMock(return_value="UPDATE 0"))
    pool = SimpleNamespace(acquire=lambda: nullcontext(conn))
    redis = Mock()
    inventory = SimpleNamespace(release_leased_test_batch=AsyncMock(), finish_campaign=AsyncMock())
    ledger = Mock()
    ids = [uuid4(), uuid4()]

    def handle(rate):
        return asyncio.run(maybe_fail_unadmittable_canonical_batch(
            pool, redis, inventory, ledger, canonical_claim_ids=ids, endpoint_ids=ids,
            rate=rate, rate_entry="reservation", scan_id=str(uuid4()), job_id="job",
            campaign_id=str(uuid4()), finish_campaign_on_complete=True, completed_at=None,
        ))

    assert not handle({"cap": 1, "granted": 2, "limited": False})
    conn.execute.assert_not_awaited()
    ledger.measure.assert_not_called()
    assert handle({"cap": 1, "granted": 0, "limited": True, "unadmittable": True})
    ledger.measure.assert_called_once_with("reservation", 0)
    inventory.release_leased_test_batch.assert_awaited_once_with(
        conn, ids, lease_owner="job", reason="plan_exceeds_domain_cap",
    )
    inventory.finish_campaign.assert_not_awaited()
    redis.hset.assert_not_called()
