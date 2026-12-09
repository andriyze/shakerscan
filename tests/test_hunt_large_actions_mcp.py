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


def test_full_view_of_a_large_hunt_answers_one_page_of_actions_with_a_cursor() -> None:
    client, opener = _client(_large_actions(250), max_response_bytes=45_000)
    first = client.call_tool("shakerscan_hunt_get", {"hunt_id": HUNT, "view": "full"})["structuredContent"]
    # One page of actions per call: the adapter never assembles the whole history.
    assert opener.seen == [
        ("GET", f"/hunts/{HUNT}"),
        ("GET", f"/hunts/{HUNT}?actions_limit=100&actions_offset=0"),
    ]
    cursor = first["mcp_actions_page"]
    assert cursor["actions_offset"] == 0
    assert cursor["actions_returned"] == 100
    assert cursor["actions_total"] == 250
    assert cursor["has_more"] is True
    assert cursor["next_actions_offset"] == 100
    assert "actions_offset=100" in cursor["note"]

    opener.seen.clear()
    second = client.call_tool("shakerscan_hunt_get", {
        "hunt_id": HUNT, "view": "full", "actions_offset": cursor["next_actions_offset"],
    })["structuredContent"]
    assert opener.seen == [("GET", f"/hunts/{HUNT}?actions_limit=100&actions_offset=100")]
    assert second["mcp_actions_page"]["next_actions_offset"] == 200

    opener.seen.clear()
    last = client.call_tool("shakerscan_hunt_get", {
        "hunt_id": HUNT, "view": "full", "actions_offset": 200,
    })["structuredContent"]
    assert opener.seen == [("GET", f"/hunts/{HUNT}?actions_limit=100&actions_offset=200")]
    assert last["mcp_actions_page"]["actions_returned"] == 50
    assert last["mcp_actions_page"]["has_more"] is False
    assert last["mcp_actions_page"]["next_actions_offset"] is None


def test_full_view_page_of_actions_stays_whole_and_readable_in_parts() -> None:
    client, _opener = _client(_large_actions(250), max_response_bytes=45_000)
    record = client.call_tool("shakerscan_hunt_get", {
        "hunt_id": HUNT, "view": "full", "actions_offset": 0,
    })["structuredContent"]
    # Larger than one answer page, so it is served in parts; the cursor is on every part.
    assert record["mcp_view"]["pages"] > 1
    assert record["mcp_actions_page"]["next_actions_offset"] == 100
    paths = {part["path"] for part in record["parts"]}
    assert "actions[0]" in paths
    second_part = client.call_tool("shakerscan_hunt_get", {
        "hunt_id": HUNT, "view": "full", "actions_offset": 0, "page": 2,
    })["structuredContent"]
    assert second_part["mcp_view"]["page"] == 2
    assert second_part["mcp_actions_page"]["actions_offset"] == 0


def test_full_view_halves_the_action_page_when_one_page_is_still_too_large() -> None:
    actions = _large_actions(250)
    for item in actions:
        item["result"]["detail"] = "x" * 900
    client, opener = _client(actions, max_response_bytes=80_000)
    record = client.call_tool("shakerscan_hunt_get", {"hunt_id": HUNT, "view": "full"})["structuredContent"]
    assert ("GET", f"/hunts/{HUNT}?actions_limit=100&actions_offset=0") in opener.seen
    assert opener.seen[-1] == ("GET", f"/hunts/{HUNT}?actions_limit=50&actions_offset=0")
    assert record["mcp_actions_page"]["next_actions_offset"] == 50


def test_full_view_of_a_small_hunt_is_still_the_whole_record() -> None:
    opener = _LargeHuntOpener(_large_actions(3))
    client = mcp.ArsenalClient("http://127.0.0.1:8080", poll_seconds=0.01)
    client.opener = opener
    record = client.call_tool("shakerscan_hunt_get", {"hunt_id": HUNT, "view": "full"})["structuredContent"]
    assert opener.seen == [("GET", f"/hunts/{HUNT}")]
    assert len(record["actions"]) == 3
    assert "mcp_actions_page" not in record


def test_actions_offset_is_documented_and_applies_to_the_full_view_only() -> None:
    tool = next(item for item in client_tools() if item["name"] == "shakerscan_hunt_get")
    schema = tool["inputSchema"]["properties"]["actions_offset"]
    assert schema["type"] == "integer" and schema["minimum"] == 0
    assert "next_actions_offset" in schema["description"]
    assert "actions_offset" in tool["description"]
    client, _opener = _client(_large_actions())
    with pytest.raises(mcp.MCPError, match="actions_offset applies to view=full only"):
        client.call_tool("shakerscan_hunt_get", {"hunt_id": HUNT, "actions_offset": 100})


class _EngineContracts(mcp.ArsenalClient):
    """The engine's own catalog and Hunt start contract, served without a network (unit fixture)."""

    def request_json(self, method, path, payload=None):
        sys.path.insert(0, str(ROOT))
        from api.command_arsenal import describe_commands
        from api.hunt.start_contract import hunt_start_public_contract

        if path.startswith("/arsenal/commands"):
            return json.loads(json.dumps(describe_commands(), default=str))
        if path.startswith("/hunts/contract"):
            return json.loads(json.dumps(hunt_start_public_contract(), default=str))
        raise AssertionError(path)

    def serves_route(self, method, path):
        return True


def client_tools() -> list[dict]:
    return _EngineContracts("http://127.0.0.1:8080").list_tools()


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


def test_full_view_paged_read_reports_capped_credential_and_secret_uses() -> None:
    actions = _large_actions(250)
    client, opener = _client(actions, max_response_bytes=45_000)
    orig = opener._hunt_payload

    def _with_uses(query: dict[str, list[str]]) -> dict:
        payload = orig(query)
        bounded = ("actions_limit" in query) or (query.get("include_actions", ["true"])[0].lower() == "false")
        use_count = 50 if bounded else 2000
        payload["credential_uses"] = [{"credential_profile_id": f"cred-{i}", "action_id": f"a-{i}"} for i in range(use_count)]
        payload["credential_uses_truncated"] = bounded
        payload["discovered_secret_uses"] = []
        payload["discovered_secret_uses_truncated"] = False
        return payload

    opener._hunt_payload = _with_uses  # type: ignore[method-assign]
    # Unbounded uses alone exceed the 45 KB cap; bounding uses on paged reads lets paging succeed.
    assert len(json.dumps(opener._hunt_payload({})).encode("utf-8")) > 45_000
    record = client.call_tool("shakerscan_hunt_get", {"hunt_id": HUNT, "view": "full"})["structuredContent"]
    assert record["mcp_actions_page"]["actions_returned"] > 0
    assert record["mcp_actions_page"]["has_more"] is True
    assert "*_truncated" in record["mcp_actions_page"]["note"]


def test_compact_hunt_surfaces_suggested_skills_from_omitted_context_pack() -> None:
    record = {
        "hunt_id": HUNT,
        "capabilities": [{"name": "http.request", "risk_tier": "safe", "input_schema": {"properties": {}}}],
        "skills": [],
        "context_pack": {
            "skills": {
                "suggested": [
                    {
                        "skill_id": "skill.web.advisory-and-cve-seeded-investigation",
                        "title": "38. Advisory, CVE, and Finding-Seeded Investigation",
                        "reason": "Observed signals: advisory, cve",
                        "execution": {"fully_executable": True, "unavailable_capabilities": [], "missing_capabilities": []},
                        "methodology": "SHOULD NOT LEAK",
                    }
                ]
            }
        },
    }
    compact = mcp._compact_hunt(record)
    assert "context_pack" not in compact
    assert len(compact["suggested_skills"]) == 1
    assert compact["suggested_skills"][0]["skill_id"] == "skill.web.advisory-and-cve-seeded-investigation"
    assert "methodology" not in compact["suggested_skills"][0]


def test_status_hunt_preserves_completed_at() -> None:
    record = {
        "hunt_id": HUNT,
        "status": "completed",
        "created_at": "2026-12-08T00:00:00Z",
        "updated_at": "2026-12-08T00:10:00Z",
        "completed_at": "2026-12-08T00:10:00Z",
    }
    status_view = mcp._status_hunt(record)
    assert status_view["completed_at"] == "2026-12-08T00:10:00Z"


def test_bounded_answer_clears_next_cursor_when_slicing_oversized_list() -> None:
    oversized = {
        "rows": [{"id": i, "detail": "x" * 2_000} for i in range(60)],
        "next_cursor": "cursor-page-2",
        "has_more": True,
    }
    bounded = mcp._bounded_answer(oversized, tool="shakerscan_findings")
    assert bounded["mcp_view"]["truncated"] is True
    assert bounded["mcp_view"]["cursor_cleared"] is True
    assert bounded["next_cursor"] is None
    assert len(bounded["rows"]) < 60
