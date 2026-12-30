"""Local regression cases for ASM lease ownership, rate decisions and evidence."""
import asyncio
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

from api.asm_inventory import normalize_path
from api.scan.asm_batch_helpers import (
    maybe_fail_unadmittable_canonical_batch,
    record_canonical_v2_asm_evidence,
)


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
