"""Every MCP tool answer fits what an agent host shows whole.

OpenCode cuts a tool's output at 51,200 bytes; a cut answer is a JSON fragment the agent cannot
read or page on. The text the adapter sends (``content[0].text``) must stay under that cut, with
margin, and parse as JSON, whatever the shape of the answer. Unit fixtures: the engine is a
scripted HTTP opener, not a live instance.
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
SPEC = importlib.util.spec_from_file_location("shakerscan_mcp_answer_size", ROOT / "scripts" / "shakerscan_mcp.py")
mcp = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = mcp
SPEC.loader.exec_module(mcp)

HUNT = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
# OpenCode's tool-output cut, in bytes.
AGENT_OUTPUT_CUT = 51_200


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _capabilities(count: int) -> list[dict]:
    return [{
        "name": f"custom.check_{index:03d}",
        "risk_tier": "read_only",
        "description": f"Checks custom behaviour number {index} of the target. " + "w" * 120 + ".",
        "input_schema": {
            "type": "object", "required": ["path"],
            "properties": {"path": {"type": "string", "description": "d" * 60},
                           "mode": {"type": "string", "enum": ["a", "b"]}},
        },
        "budget_cost": {"http_requests": 1},
    } for index in range(count)]


class _HuntOpener:
    def __init__(self, record: dict) -> None:
        self.record = record

    def open(self, request, timeout):
        parsed = urllib.parse.urlsplit(request.full_url)
        if request.get_method() == "GET" and parsed.path == f"/hunts/{HUNT}":
            return _Response(json.dumps(self.record).encode("utf-8"))
        raise AssertionError(f"unexpected request: {request.get_method()} {request.full_url}")


def _sent(result: dict) -> dict:
    """The text the agent receives: under the cut, valid JSON, the same as structuredContent."""
    text = result["content"][0]["text"]
    assert len(text.encode("utf-8")) < AGENT_OUTPUT_CUT, len(text.encode("utf-8"))
    parsed = json.loads(text)
    assert parsed == json.loads(json.dumps(result["structuredContent"], default=str))
    return parsed


def test_the_answer_bound_leaves_margin_under_the_agent_cut():
    assert mcp.MCP_ANSWER_BYTES <= AGENT_OUTPUT_CUT - 2_048


def test_truncation_metadata_is_subject_to_the_answer_bound():
    payload = {f"field {index} " + "x" * 2200: {"value": "y" * 50000} for index in range(40)}
    result = mcp._bounded_answer(payload, tool="fixture")
    assert mcp._size(result) <= mcp.MCP_ANSWER_BYTES
    assert result["mcp_view"]["truncated"] is True


def test_late_row_eviction_clears_the_cursor():
    payload = {"next_cursor": "next-page", "rows": [{"title": "b" * 900} for _ in range(42)]}
    payload.update({f"field {index} " + "x" * 1600: {"value": "y" * 50000} for index in range(10)})
    result = mcp._bounded_answer(payload, tool="fixture")
    assert "rows" in result["mcp_view"]["dropped_to_fit"]
    assert result["next_cursor"] is None
    assert result["mcp_view"]["cursor_cleared"] is True
    assert "rows" not in (result["mcp_view"].get("sliced") or {})
    assert "dropped_to_fit" in result["mcp_view"]["note"]
    assert "next_cursor was cleared" in result["mcp_view"]["note"]


@pytest.mark.parametrize("count", [150, 190, 230, 400])
def test_a_large_compact_hunt_get_is_sent_whole_under_the_cut(count):
    record = {"hunt_id": HUNT, "status": "active", "target_id": "t-1", "objective": "find flaws",
              "capabilities": _capabilities(count), "skills": [], "actions": []}
    client = mcp.ArsenalClient("http://127.0.0.1:8080", poll_seconds=0.01)
    client.opener = _HuntOpener(record)
    answer = _sent(client.call_tool("shakerscan_hunt_get", {"hunt_id": HUNT}))
    assert answer["hunt_id"] == HUNT and answer["capabilities"]
    assert answer["capabilities"][0]["name"] == "custom.check_000"


@pytest.mark.parametrize("shape", ["list", "string", "many_keys", "non_ascii", "under_old_bound"])
def test_bounded_answer_text_stays_under_the_cut(shape):
    if shape == "list":
        payload = {"rows": [{"id": i, "blob": "a" * 500} for i in range(200)], "meta": "m"}
    elif shape == "string":
        payload = {"body": "B" * 200_000, "status": "ok"}
    elif shape == "many_keys":
        payload = {f"field_{i:05d}": "v" * 40 for i in range(4_000)}
    elif shape == "non_ascii":
        payload = {"text": "é中" * 30_000, "items": ["ü" * 300] * 200}
    else:
        # Compact JSON of about 54 KB: under the old 64,000-byte bound, over the agent cut.
        payload = {"rows": [{"id": i, "blob": "c" * 520} for i in range(100)]}
    text = json.dumps(mcp._bounded_answer(payload, tool="shakerscan_test"),
                      sort_keys=True, separators=(",", ":"), default=str)
    assert len(text.encode("utf-8")) < AGENT_OUTPUT_CUT, len(text)
    assert isinstance(json.loads(text), dict)


def test_service_page_keeps_multibyte_rows_within_utf8_budget():
    result = {"kind": "service_intelligence", "rows": [{"id": "abc", "label": "é" * 10000}],
              "count": 1, "has_more": False, "next_cursor": None}
    assert mcp._bounded_answer(mcp._fit_query_rows(result), tool="shakerscan_hunt_query") == result
