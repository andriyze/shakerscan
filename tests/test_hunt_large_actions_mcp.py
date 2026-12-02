"""Hunts with large action histories stay below the MCP 2 MB response cap.

Regression tests for 2.16 A4: a Hunt whose full ``GET /hunts/{id}`` payload exceeds
``MAX_RESPONSE_BYTES`` (e.g., 1,261+ background sweep actions = >2 MB) must still allow
``shakerscan_hunt_capability``, ``shakerscan_hunt_get`` (compact, capability, and view=full),
and skill lifecycle tools to succeed by omitting actions on summary reads and paging actions
when ``view=full`` is requested.
"""

from __future__ import annotations

import importlib.util
import io
import json
import sys
import urllib.parse
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("shakerscan_mcp_large_hunt", ROOT / "scripts" / "shakerscan_mcp.py")
mcp = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = mcp
SPEC.loader.exec_module(mcp)

HUNT = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _large_actions(count: int = 350) -> list[dict]:
    """Produce actions whose serialized JSON exceeds a 64 KB test cap (modeling >2 MB at 1,261+)."""
    actions = [
        {
            "action_id": f"act-{i:04d}",
            "capability_name": "http.request",
            "status": "completed",
            "receipt_id": f"rec-{i:04d}",
            "result": {"ok": True, "observation_count": 1, "detail": "x" * 240},
        }
        for i in range(count - 1)
    ]
    actions.append({
        "action_id": f"act-{count - 1:04d}",
        "capability_name": "sqli.verify",
        "status": "running",
        "receipt_id": None,
        "result": {},
    })
    return actions


class _LargeHuntOpener:
    """Simulates GET /hunts/{id} supporting include_actions and actions_limit/actions_offset."""

    def __init__(self, actions: list[dict]) -> None:
        self.actions = actions
        self.seen: list[tuple[str, str]] = []

    def _base_record(self) -> dict:
        return {
            "hunt_id": HUNT,
            "target_id": "t-1",
            "target_kind": "web",
            "status": "active",
            "budget_profile": "balanced",
            "objective": "find flaws",
            "capabilities": [{
                "name": "http.request",
                "risk_tier": "read_only",
                "input_schema": {
                    "type": "object",
                    "required": ["method", "path"],
                    "properties": {
                        "method": {"type": "string", "enum": ["GET", "POST"]},
                        "path": {"type": "string"},
                    },
                    "additionalProperties": False,
                },
                "budget_cost": {"http_requests": 1, "tool_wall_seconds": 5},
            }],
            "skills": [],
            "skill_activity": [],
            "outcome_summary": {
                "total_capability_calls": len(self.actions),
                "capability_calls": len(self.actions) - 1,
                "candidate_ids": [],
            },
        }

    def _hunt_payload(self, query: dict[str, list[str]]) -> dict:
        record = self._base_record()
        include_actions = (query.get("include_actions", ["true"])[0]).lower() != "false"
        raw_limit = query.get("actions_limit", [None])[0]
        raw_offset = int(query.get("actions_offset", ["0"])[0])
        if raw_limit is not None:
            limit = int(raw_limit)
            page = self.actions[raw_offset:raw_offset + limit]
            record.update({
                "actions": page,
                "actions_total": len(self.actions),
                "actions_offset": raw_offset,
                "actions_limit": limit,
                "actions_has_more": raw_offset + len(page) < len(self.actions),
                "actions_omitted": len(page) < len(self.actions),
            })
        elif not include_actions:
            record.update({
                "actions": [],
                "actions_omitted": True,
                "actions_total": len(self.actions),
                "recent_actions": self.actions[-5:],
                "in_flight_actions": [a for a in self.actions if a["status"] == "running"],
            })
        else:
            record["actions"] = self.actions
        return record

    def open(self, request, timeout):
        parsed = urllib.parse.urlsplit(request.full_url)
        raw_path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        self.seen.append((request.get_method(), raw_path))
        query = urllib.parse.parse_qs(parsed.query)
        if request.get_method() == "GET" and parsed.path == f"/hunts/{HUNT}":
            return _Response(json.dumps(self._hunt_payload(query)).encode("utf-8"))
        if request.get_method() == "POST" and parsed.path == f"/hunts/{HUNT}/capabilities/http.request":
            return _Response(json.dumps({
                "hunt_id": HUNT,
                "capability": "http.request",
                "action_id": "act-new",
                "status": "completed",
                "action_result": {"status": "success", "observations": []},
            }).encode("utf-8"))
        if parsed.path.startswith(f"/hunts/{HUNT}/skills/"):
            return _Response(json.dumps(self._hunt_payload(query)).encode("utf-8"))
        raise AssertionError(f"unexpected request: {request.get_method()} {raw_path}")


def _client(actions: list[dict], *, max_response_bytes: int = 64_000) -> tuple[mcp.ArsenalClient, _LargeHuntOpener]:
    opener = _LargeHuntOpener(actions)
    # Verify the full Hunt truly exceeds the cap so the test proves the regression is fixed.
    full_size = len(json.dumps(opener._hunt_payload({})).encode("utf-8"))
    assert full_size > max_response_bytes
    client = mcp.ArsenalClient(
        "http://127.0.0.1:8080",
        max_response_bytes=max_response_bytes,
        poll_seconds=0.01,
    )
    client.opener = opener
    return client, opener


def test_capability_call_succeeds_when_full_hunt_exceeds_mcp_response_cap() -> None:
    client, opener = _client(_large_actions())
    result = client.call_tool("shakerscan_hunt_capability", {
        "hunt_id": HUNT,
        "capability_name": "http.request",
        "input": {"method": "GET", "path": "/health"},
        "idempotency_key": "large-hunt-cap-1",
    })
    assert result["structuredContent"]["action_id"] == "act-new"
    assert ("GET", f"/hunts/{HUNT}?include_actions=false") in opener.seen
    assert ("GET", f"/hunts/{HUNT}") not in opener.seen


def test_compact_hunt_get_succeeds_and_keeps_counts_recent_and_in_flight_actions() -> None:
    actions = _large_actions(350)
    client, opener = _client(actions)
    result = client.call_tool("shakerscan_hunt_get", {"hunt_id": HUNT})
    compact = result["structuredContent"]
    assert compact["counts"]["actions"] == 350
    assert [a["action_id"] for a in compact["recent_actions"]] == [
        "act-0345", "act-0346", "act-0347", "act-0348", "act-0349",
    ]
    assert [a["action_id"] for a in compact["in_flight_actions"]] == ["act-0349"]
    assert "350" in compact["mcp_view"]["reduced"]["actions"]
    assert "actions_omitted" not in compact and "actions_total" not in compact
    assert opener.seen == [("GET", f"/hunts/{HUNT}?include_actions=false")]


def test_hunt_get_capability_contract_succeeds_on_large_hunt() -> None:
    client, opener = _client(_large_actions())
    result = client.call_tool("shakerscan_hunt_get", {"hunt_id": HUNT, "capability": "http.request"})
    assert result["structuredContent"]["capability"]["name"] == "http.request"
    assert opener.seen == [("GET", f"/hunts/{HUNT}?include_actions=false")]


def test_full_view_hunt_get_falls_back_to_paged_actions_when_full_body_exceeds_cap() -> None:
    client, opener = _client(_large_actions(250), max_response_bytes=45_000)
    result = client.call_tool("shakerscan_hunt_get", {"hunt_id": HUNT, "view": "full", "page": 1})
    assert result["structuredContent"]["mcp_view"]["pages"] > 1
    assert ("GET", f"/hunts/{HUNT}") in opener.seen
    assert ("GET", f"/hunts/{HUNT}?include_actions=false") in opener.seen
    assert ("GET", f"/hunts/{HUNT}?actions_limit=100&actions_offset=0") in opener.seen
    assert ("GET", f"/hunts/{HUNT}?actions_limit=100&actions_offset=100") in opener.seen
    assert ("GET", f"/hunts/{HUNT}?actions_limit=100&actions_offset=200") in opener.seen


def test_skill_lifecycle_tools_omit_actions_in_compact_mode() -> None:
    client, opener = _client(_large_actions())
    bind = client.call_tool("shakerscan_hunt_skill_bind", {"hunt_id": HUNT, "skill_id": "web.recon"})
    assert bind["structuredContent"]["counts"]["actions"] == 350
    assert ("POST", f"/hunts/{HUNT}/skills/web.recon/bind?include_actions=false") in opener.seen

    usage = client.call_tool(
        "shakerscan_hunt_skill_usage",
        {"hunt_id": HUNT, "skill_id": "web.recon", "state": "deferred"},
    )
    assert usage["structuredContent"]["counts"]["actions"] == 350
    assert ("POST", f"/hunts/{HUNT}/skills/web.recon/usage?include_actions=false") in opener.seen
