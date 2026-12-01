"""Unit tests for Hunt intelligence upgrades (traffic_body, http_batch, skill manifests)."""
from __future__ import annotations

import asyncio
import uuid

import pytest


def test_target_traffic_body_masks_sensitive_headers_and_redacts_excerpt() -> None:
    from api.hunt.traffic_search import TrafficQueryError, target_traffic_body

    tx_id = str(uuid.uuid4())
    target_id = str(uuid.uuid4())
    hunt_id = str(uuid.uuid4())

    class FakeConn:
        async def fetchrow(self, sql, *args):
            assert "$1" in sql and "$2" in sql and "$3" in sql
            assert "sh.content AS response_headers" in sql
            assert "sb.content AS response_body" in sql
            assert str(args[0]) == tx_id and str(args[1]) == target_id and str(args[2]) == hunt_id
            return {
                "id": uuid.UUID(tx_id),
                "plane": "hunt",
                "hunt_run_id": uuid.UUID(hunt_id),
                "capability_name": "http.request",
                "metadata_json": None,
                "method": "GET",
                "search_url": "https://app.example.test/api/profile",
                "status_code": 200,
                "response_body_sha256": None,
                "response_body_bytes": 42,
                "truncated": False,
                "response_headers": {
                    "Content-Type": "application/json",
                    "Set-Cookie": "session=supersecret123; HttpOnly",
                    "Authorization": "Bearer eyJ.secret.token",
                },
                "response_headers_storage_uri": "inline:evidence_objects",
                "response_headers_content_sha256": None,
                "response_headers_size_bytes": 100,
                "response_body": '{"user":"alice","role":"member"}',
                "response_body_storage_uri": "inline:evidence_objects",
                "response_body_content_sha256": None,
                "response_body_size_bytes": 42,
            }

        async def fetch(self, sql, *args):
            return []

        async def fetchval(self, sql, *args):
            return None

    res = asyncio.run(target_traffic_body(FakeConn(), target_id, filters={"transaction_id": tx_id},
                                          current_hunt_id=hunt_id))
    assert res["count"] == 1
    row = res["rows"][0]
    assert row["redacted"] is True
    assert row["response_headers"]["Content-Type"] == "application/json"
    # The archive export's shared mask, not a value of the header.
    assert "supersecret123" not in row["response_headers"]["Set-Cookie"]
    assert "eyJ.secret.token" not in row["response_headers"]["Authorization"]
    assert row["response_headers"]["Set-Cookie"] == row["response_headers"]["Authorization"] == "***"
    assert "alice" in row["response_body_excerpt"]

    with pytest.raises(TrafficQueryError, match="UUID"):
        asyncio.run(target_traffic_body(FakeConn(), target_id, filters={"transaction_id": "bad"},
                                        current_hunt_id=hunt_id))


def test_execute_http_batch_differential_and_concurrent_burst() -> None:
    from api.capabilities.http_batch import HttpBatchInputError, execute_http_batch

    # State-changing method blocked when allow_state_changing=False
    with pytest.raises(HttpBatchInputError, match="allow_state_changing_http"):
        asyncio.run(execute_http_batch(
            "https://app.example.test",
            [{"method": "POST", "path": "/api/transfer", "json_body": {"amount": 10}}],
            target=object(),
            allow_state_changing=False,
        ))

    # Concurrent differential replay across principals
    started: set[str] = set()
    both_started = asyncio.Event()

    async def fake_send(base_url, args, *, target, trusted_headers, cookies, principal_slot, timeout_seconds):
        started.add(principal_slot)
        if len(started) == 2:
            both_started.set()
        await asyncio.wait_for(both_started.wait(), timeout=2.0)
        if principal_slot == "primary":
            return {
                "ok": True,
                "response": {
                    "status": 200,
                    "body_bytes": 32,
                    "body_sha256": "a" * 64,
                    "body_sample": '{"owner":"alice","secret":"MARKER_A"}',
                    "headers": {"Content-Type": "application/json"},
                },
            }
        return {
            "ok": True,
            "response": {
                "status": 403,
                "body_bytes": 16,
                "body_sha256": "b" * 64,
                "body_sample": '{"error":"denied"}',
                "headers": {"Content-Type": "application/json"},
            },
        }

    result = asyncio.run(execute_http_batch(
        "https://app.example.test",
        [
            {"label": "owner", "method": "GET", "path": "/api/orders/1", "as_principal": "primary"},
            {"label": "other", "method": "GET", "path": "/api/orders/1", "as_principal": "secondary"},
        ],
        target=object(),
        concurrent=True,
        markers=["MARKER_A"],
        executor=fake_send,
    ))
    assert result["ok"] is True
    assert result["concurrent"] is True
    assert result["total_requests"] == 2
    assert result["unique_status_codes"] == [200, 403]
    assert result["any_diff_from_first"] is True
    assert result["entries"][0]["matched_markers"] == ["MARKER_A"]
    assert result["entries"][0]["differs_from_first"] is False
    assert result["entries"][1]["differs_from_first"] is True
