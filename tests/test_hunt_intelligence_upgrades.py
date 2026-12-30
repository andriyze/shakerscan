"""Unit tests for Hunt intelligence upgrades (traffic_body, skill manifests)."""
from __future__ import annotations

import asyncio
import json
import uuid

import httpx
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


def test_http_batch_archives_bound_transactions_without_publishing_redirect_values(monkeypatch) -> None:
    from api.capabilities import http, http_batch
    from api.runtime.models import TargetBinding

    origin = "https://app.example.test"
    target = TargetBinding(target_id="test", target_kind="web", canonical_host="app.example.test",
                           allowed_addresses=("192.0.2.1",), allowed_origins=(origin,))
    archived = []

    async def redirect(self, request, **kwargs):
        return httpx.Response(302, request=request, headers={"Location": "/next?token=private-location"})

    monkeypatch.setattr(httpx.AsyncClient, "send", redirect)
    monkeypatch.setattr(http.agent_tools.traffic_attribution, "is_stealth", lambda environ=None: False)
    monkeypatch.setattr(http.origin_pace, "origin_of", lambda url: None)
    result = asyncio.run(http_batch.execute_concurrent_http_batch(
        origin, {"request": {"method": "GET", "path": "/start?q=private-query"}, "count": 2},
        target=target, policy={"active_testing": True}, transaction_recorder=archived.append))
    assert result["status"] == "success"
    assert result["budget_consumed"]["http_requests"] == len(archived) == 2
    assert all(row["remote_ip"] == "192.0.2.1" and row["url"] == origin + "/start?q=private-query"
               and row["response_headers"]["location"] == "/next?token=private-location" for row in archived)
    assert result["observation"]["status_counts"] == {"302": 2}
    assert "private-location" not in json.dumps(result)
    assert "private-query" not in json.dumps(result)
