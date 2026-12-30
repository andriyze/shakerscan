"""Regression tests for Phase 1 Hunt ergonomics and MCP schema trimming."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import uuid

import pytest

from api.hunt.traffic_search import (
    TrafficQueryError,
    target_traffic,
    target_traffic_body,
)
from api.runtime.capability_registry import CAPABILITY_REGISTRY
from api.runtime.hunt_http_contract import validate_http_request_input


HUNT = uuid.UUID("44444444-4444-4444-8444-444444444444")
TARGET = "66666666-6666-4666-8666-666666666666"
TX1 = uuid.UUID("77777777-7777-4777-8777-777777777771")
TX2 = uuid.UUID("77777777-7777-4777-8777-777777777772")


def test_target_traffic_cursor_pagination():
    class _Conn:
        def __init__(self) -> None:
            self.queries: list[tuple[str, tuple]] = []

        async def fetch(self, sql, *args):
            self.queries.append((sql, args))
            t1 = datetime(2026, 12, 4, 12, 0, 2, tzinfo=timezone.utc)
            t2 = datetime(2026, 12, 4, 12, 0, 1, tzinfo=timezone.utc)
            return [
                {
                    "id": TX1, "plane": "hunt", "scan_id": None, "hunt_run_id": HUNT,
                    "hunt_action_id": None, "capability_name": "http.request",
                    "principal_slot": "anonymous", "method": "GET",
                    "search_url": "https://app.example.test/a", "status_code": 200,
                    "response_body_bytes": 10, "elapsed_ms": 5, "errored": False,
                    "truncated": False, "at": t1,
                },
                {
                    "id": TX2, "plane": "hunt", "scan_id": None, "hunt_run_id": HUNT,
                    "hunt_action_id": None, "capability_name": "http.request",
                    "principal_slot": "anonymous", "method": "GET",
                    "search_url": "https://app.example.test/b", "status_code": 200,
                    "response_body_bytes": 10, "elapsed_ms": 5, "errored": False,
                    "truncated": False, "at": t2,
                },
            ]

    conn = _Conn()
    page1 = asyncio.run(target_traffic(conn, TARGET, limit=1, current_hunt_id=str(HUNT)))
    assert page1["count"] == 1
    assert page1["has_more"] is True
    assert isinstance(page1["next_cursor"], str) and page1["next_cursor"]

    asyncio.run(target_traffic(conn, TARGET, limit=1, cursor=page1["next_cursor"], current_hunt_id=str(HUNT)))
    sql2, args2 = conn.queries[-1]
    assert "(COALESCE(t.started_at, t.created_at), t.id) <" in sql2
    assert TX1 in args2

    with pytest.raises(TrafficQueryError, match="invalid traffic cursor"):
        asyncio.run(target_traffic(conn, TARGET, cursor="!!!not-valid!!!"))


def test_target_traffic_body_offset_paging_and_redacted_request():
    body_text = "A" * 100 + "B" * 50

    class _Conn:
        async def fetchrow(self, sql, *args):
            return {
                "id": TX1, "plane": "hunt", "hunt_run_id": HUNT,
                "capability_name": "http.request", "method": "POST",
                "search_url": "https://app.example.test/graphql", "status_code": 200,
                "metadata_json": None, "response_body_sha256": None,
                "response_body_bytes": len(body_text), "truncated": False,
                "request_headers": json.dumps({"Authorization": "Bearer supersecret", "X-Test": "1"}),
                "request_headers_storage_uri": "inline:evidence_objects",
                "request_headers_content_sha256": None, "request_headers_size_bytes": 50,
                "request_body": json.dumps('{"query":"{ me }","password":"leak"}'),
                "request_body_storage_uri": "inline:evidence_objects",
                "request_body_content_sha256": None, "request_body_size_bytes": 40,
                "response_headers": json.dumps({"Content-Type": "text/plain"}),
                "response_headers_storage_uri": "inline:evidence_objects",
                "response_headers_content_sha256": None, "response_headers_size_bytes": 32,
                "response_body": json.dumps(body_text),
                "response_body_storage_uri": "inline:evidence_objects",
                "response_body_content_sha256": None, "response_body_size_bytes": len(body_text),
            }

        async def fetch(self, sql, *args):
            return []

        async def fetchval(self, sql, *args):
            return None

    page1 = asyncio.run(
        target_traffic_body(
            _Conn(), TARGET,
            filters={"transaction_id": str(TX1), "offset": 0, "limit_chars": 100},
            current_hunt_id=str(HUNT),
        )
    )["rows"][0]
    assert page1["response_body_excerpt"] == "A" * 100
    assert page1["response_body_offset"] == 0
    assert page1["response_body_total_chars"] == 150
    assert page1["next_offset"] == 100
    assert page1["truncated"] is True
    assert "supersecret" not in json.dumps(page1["request_headers"])
    assert page1["request_headers"].get("X-Test") == "1"
    assert "leak" not in page1["request_body_excerpt"]

    page2 = asyncio.run(
        target_traffic_body(
            _Conn(), TARGET,
            filters={"transaction_id": str(TX1), "offset": 100, "limit_chars": 100},
            current_hunt_id=str(HUNT),
        )
    )["rows"][0]
    assert page2["response_body_excerpt"] == "B" * 50
    assert page2["next_offset"] is None
    assert page2["truncated"] is False


def test_http_request_accepts_json_arrays_only_on_writes_and_rejects_malformed_bodies():
    payload = {
        "method": "POST",
        "path": "/graphql",
        "json_body": [{"query": "{ __typename }"}],
    }
    validate_http_request_input(payload)
    assert CAPABILITY_REGISTRY.validate_input("http.request", payload) == payload
    assert CAPABILITY_REGISTRY.validate_hunt_input("http.request", payload) == payload

    for invalid, message in (
        ({**payload, "method": "GET"}, "write method"),
        ({**payload, "json_body": "nope"}, "json_body must be a JSON object or array"),
        ({**payload, "json_body": [float("nan")]}, "finite JSON"),
        ({"method": "POST", "path": "/submit", "form_body": ["a"]}, "form_body must be an object"),
    ):
        with pytest.raises(ValueError, match=message):
            validate_http_request_input(invalid)
        with pytest.raises(ValueError):
            CAPABILITY_REGISTRY.validate_hunt_input("http.request", invalid)
