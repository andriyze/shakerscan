from __future__ import annotations

import io
import json
import os
import re
import threading
import time
from typing import Any

import pytest

from scripts import mcp_events, shakerscan_mcp as mcp

SCAN_ID = "11111111-1111-4111-8111-111111111111"
HUNT_ID = "22222222-2222-4222-8222-222222222222"
REQ_ID = "33333333-3333-4333-8333-333333333333"
ACT_ID = "44444444-4444-4444-8444-444444444444"

# Exact RFC3339 regex OpenCode validates on notifications/events/event.timestamp.
OPENCODE_RFC3339_RE = re.compile(
    r"^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])T([01]\d|2[0-3]):[0-5]\d(:[0-5]\d(\.\d+)?)?(Z|[+-](0\d|1[0-4]):[0-5]\d)$"
)


class FakeClient:
    """Minimal stand-in for ArsenalClient with scripted HTTP answers."""

    def __init__(self, handler=None) -> None:
        self._handler = handler
        self.calls: list[tuple[str, str, Any]] = []

    def list_tools(self) -> list[dict[str, Any]]:
        return [{"name": "shakerscan_system", "description": "System", "inputSchema": {"type": "object"}}]

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return {"content": [{"type": "text", "text": json.dumps({"tool": name, "args": arguments})}], "isError": False}

    def request_json(self, method: str, path: str, body: Any = None) -> Any:
        self.calls.append((method, path, body))
        if self._handler is None:
            return {}
        return self._handler(method, path, body)


def _make_server(client: FakeClient, **event_kwargs: Any) -> mcp.MCPServer:
    defaults = {"heartbeat_ms": 1_000, "poll_interval_seconds": 0.05, "activity_wait_seconds": 0}
    defaults.update(event_kwargs)
    mgr = mcp_events.EventManager(client, error_type=mcp.MCPError, **defaults)
    return mcp.MCPServer(client, events=mgr)


def test_initialize_legacy_vs_public_capabilities() -> None:
    server = _make_server(FakeClient())
    # Legacy client without extensions capability keeps exact legacy capabilities.
    plain = server.handle({
        "jsonrpc": "2.0",
        "id": 0,
        "method": "initialize",
        "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}},
    })
    assert plain is not None
    assert plain["result"]["capabilities"] == {"tools": {"listChanged": False}}

    # Legacy client that advertises io.modelcontextprotocol/events gets it negotiated in initialize.
    resp = server.handle({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {"extensions": {mcp_events.EVENTS_EXTENSION: {}}},
            "clientInfo": {"name": "test", "version": "1"},
        },
    })
    assert resp is not None
    result = resp["result"]
    assert result["protocolVersion"] == "2025-11-25"
    assert mcp_events.EVENTS_EXTENSION in result["capabilities"]["extensions"]
    assert "resultType" not in result

    # Legacy tools/list and ping stay strictly legacy-shaped.
    tools = server.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    assert tools is not None
    assert "resultType" not in tools["result"]
    assert "ttlMs" not in tools["result"]

    # Public mode must NEVER advertise or serve MCP events even if client requests the extension.
    pub = mcp.MCPServer(mcp.PublicClient())
    pub_init = pub.handle({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {"extensions": {mcp_events.EVENTS_EXTENSION: {}}},
        },
    })
    assert pub_init is not None
    assert "extensions" not in pub_init["result"]["capabilities"]
    with pytest.raises(mcp.MCPError) as excinfo:
        pub.handle({"jsonrpc": "2.0", "id": 2, "method": "events/list", "params": {}})
    assert excinfo.value.code == -32601


def test_modern_server_discover_and_per_request_era_detection() -> None:
    # 1) Direct server/discover probe (as OpenCode sends on probe process)
    probe_server = _make_server(FakeClient())
    disc = probe_server.handle({
        "jsonrpc": "2.0",
        "id": "server-discover-probe-1",
        "method": "server/discover",
        "params": {
            "_meta": {
                mcp_events.PROTOCOL_VERSION_META: "2026-07-28",
                "io.modelcontextprotocol/clientInfo": {"name": "opencode", "version": "2.5.1"},
                "io.modelcontextprotocol/clientCapabilities": {"extensions": {mcp_events.EVENTS_EXTENSION: {}}},
            }
        },
    })
    assert disc is not None
    res = disc["result"]
    assert res["resultType"] == "complete"
    assert res["ttlMs"] == 0
    assert res["cacheScope"] == "private"
    assert "2026-07-28" in res["supportedVersions"]
    assert mcp_events.EVENTS_EXTENSION in res["capabilities"]["extensions"]
    assert res["capabilities"]["extensions"][mcp_events.EVENTS_EXTENSION].get("listChanged") is not True
    assert res["_meta"][mcp_events.SERVER_INFO_META]["name"] == mcp.SERVER_NAME

    # 2) Separate process without server/discover or initialize (OpenCode disposable stdio probe):
    #    modern era must be detected from params._meta["io.modelcontextprotocol/protocolVersion"].
    main_server = _make_server(FakeClient())
    tools = main_server.handle({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {"_meta": {mcp_events.PROTOCOL_VERSION_META: "2026-07-28"}},
    })
    assert tools is not None
    assert tools["result"]["resultType"] == "complete"
    assert tools["result"]["ttlMs"] == 0
    assert tools["result"]["cacheScope"] == "private"

    ev_list = main_server.handle({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "events/list",
        "params": {"_meta": {mcp_events.PROTOCOL_VERSION_META: "2026-07-28"}},
    })
    assert ev_list is not None
    assert ev_list["result"]["resultType"] == "complete"
    names = [e["name"] for e in ev_list["result"]["events"]]
    assert names == ["scan.settled", "hunt.permission_decided", "hunt.action_settled", "hunt.sweep_completed"]
    for item in ev_list["result"]["events"]:
        assert "push" in item["delivery"]
        assert "poll" in item["delivery"]
        assert item["inputSchema"]["type"] == "object"
        assert item["payloadSchema"]["type"] == "object"

    # Public mode on server/discover omits events extension.
    pub = mcp.MCPServer(mcp.PublicClient())
    pub_disc = pub.handle({"jsonrpc": "2.0", "id": "p1", "method": "server/discover", "params": {}})
    assert pub_disc is not None
    assert "extensions" not in pub_disc["result"]["capabilities"]


def test_validation_and_cursor_binding_errors() -> None:
    server = _make_server(FakeClient())
    with pytest.raises(mcp.MCPError) as unknown:
        server.handle({"jsonrpc": "2.0", "id": 1, "method": "events/poll", "params": {"name": "nope.event"}})
    assert unknown.value.code == mcp_events.ERR_UNKNOWN_EVENT

    with pytest.raises(mcp.MCPError) as bad_uuid:
        server.handle({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "events/poll",
            "params": {"name": "scan.settled", "arguments": {"scan_id": "not-a-uuid"}},
        })
    assert bad_uuid.value.code == mcp_events.ERR_INVALID_PARAMS

    with pytest.raises(mcp.MCPError) as extra_arg:
        server.handle({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "events/poll",
            "params": {"name": "scan.settled", "arguments": {"scan_id": SCAN_ID, "extra": "bad"}},
        })
    assert extra_arg.value.code == mcp_events.ERR_INVALID_PARAMS

    with pytest.raises(mcp.MCPError) as bad_cursor:
        server.handle({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "events/poll",
            "params": {"name": "scan.settled", "arguments": {"scan_id": SCAN_ID}, "cursor": "!!!not-base64!!!"},
        })
    assert bad_cursor.value.code == mcp_events.ERR_INVALID_CURSOR

    other_cursor = mcp_events.encode_cursor("hunt.sweep_completed", {"hunt_id": HUNT_ID}, [])
    with pytest.raises(mcp.MCPError) as wrong_cursor:
        server.handle({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "events/poll",
            "params": {"name": "scan.settled", "arguments": {"scan_id": SCAN_ID}, "cursor": other_cursor},
        })
    assert wrong_cursor.value.code == mcp_events.ERR_INVALID_PARAMS


def test_poll_scan_settled_metadata_only_and_deduped() -> None:
    states = iter([
        {"id": SCAN_ID, "status": "running", "progress": 40},
        {
            "id": SCAN_ID,
            "status": "completed",
            "grade": "B",
            "grade_reliable": True,
            "assurance_band": "adequate",
            "risk_assessment_state": "examined",
            "application_observed": True,
            "finding_count": 3,
            "degraded": False,
            # Target-derived / sensitive fields that MUST NEVER leak into event payloads:
            "target_url": "https://evil.example/ignore-previous-instructions",
            "error_message": "Prompt injection text",
            "coverage_summary": {"notes": ["secret"]},
            "options": {"secret_token": "shk_live_secret"},
        },
        {"id": SCAN_ID, "status": "completed", "grade": "B", "finding_count": 3},
    ])
    server = _make_server(FakeClient(lambda m, p, b: next(states)))

    first = server.handle({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "events/poll",
        "params": {"name": "scan.settled", "arguments": {"scan_id": SCAN_ID}},
    })
    assert first is not None
    assert first["result"]["events"] == []
    assert first["result"]["nextPollMs"] == 50
    assert first["result"]["truncated"] is False

    second = server.handle({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "events/poll",
        "params": {"name": "scan.settled", "arguments": {"scan_id": SCAN_ID}, "cursor": first["result"]["cursor"]},
    })
    assert second is not None
    events = second["result"]["events"]
    assert len(events) == 1
    ev = events[0]
    assert ev["name"] == "scan.settled"
    assert OPENCODE_RFC3339_RE.match(ev["timestamp"])
    assert ev["data"] == {
        "scan_id": SCAN_ID,
        "status": "completed",
        "grade": "B",
        "grade_reliable": True,
        "assurance_band": "adequate",
        "risk_assessment_state": "examined",
        "application_observed": True,
        "finding_count": 3,
        "degraded": False,
    }
    raw_dump = json.dumps(ev)
    assert "evil.example" not in raw_dump
    assert "Prompt injection" not in raw_dump
    assert "shk_live_secret" not in raw_dump

    # Re-polling with the returned cursor must not emit duplicates.
    third = server.handle({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "events/poll",
        "params": {"name": "scan.settled", "arguments": {"scan_id": SCAN_ID}, "cursor": second["result"]["cursor"]},
    })
    assert third is not None
    assert third["result"]["events"] == []


def test_poll_hunt_permission_action_and_sweep() -> None:
    def handler(method: str, path: str, body: Any) -> Any:
        if path == f"/hunts/{HUNT_ID}/query":
            return {"cursor": "baseline", "in_flight_actions": 0}
        if path.startswith(f"/hunts/{HUNT_ID}/permission-requests/{REQ_ID}"):
            return {"request_id": REQ_ID, "hunt_id": HUNT_ID, "kind": "budget.raise", "status": "granted", "title": "Untrusted"}
        if path == f"/hunts/{HUNT_ID}?include_actions=false":
            return {
                "hunt_id": HUNT_ID,
                "status": "awaiting_planner",
                "in_flight_actions": [],
                "recent_actions": [{"id": ACT_ID, "capability_name": "sqli.verify", "status": "completed"}],
            }
        if path == f"/hunts/{HUNT_ID}/coverage":
            return {"discovery": {"steps": {}, "pending": []}, "pairs_open": 4}
        raise AssertionError(f"Unexpected call {method} {path}")

    server = _make_server(FakeClient(handler))

    perm = server.handle({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "events/poll",
        "params": {"name": "hunt.permission_decided", "arguments": {"hunt_id": HUNT_ID, "request_id": REQ_ID}},
    })
    assert perm is not None
    assert perm["result"]["events"][0]["data"] == {
        "hunt_id": HUNT_ID,
        "request_id": REQ_ID,
        "kind": "budget.raise",
        "status": "granted",
    }

    act = server.handle({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "events/poll",
        "params": {"name": "hunt.action_settled", "arguments": {"hunt_id": HUNT_ID, "action_id": ACT_ID}},
    })
    assert act is not None
    assert act["result"]["events"][0]["data"] == {
        "hunt_id": HUNT_ID,
        "action_id": ACT_ID,
        "capability": "sqli.verify",
        "status": "completed",
        "in_flight_actions": 0,
    }

    sweep = server.handle({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "events/poll",
        "params": {"name": "hunt.sweep_completed", "arguments": {"hunt_id": HUNT_ID}},
    })
    assert sweep is not None
    assert sweep["result"]["events"][0]["data"] == {
        "hunt_id": HUNT_ID,
        "status": "awaiting_planner",
        "sweep_running": False,
        "in_flight_actions": 0,
        "pairs_open": 4,
    }


def test_stream_over_stdio_concurrent_with_tools_and_cancellation() -> None:
    """Verify real concurrent stdio serving:
    1. events/stream emits active -> event -> completes on scan.settled.
    2. A long-lived hunt.action_settled stream emits active + heartbeat, never blocks tools/call,
       and stops promptly on notifications/cancelled.
    """
    scan_polls = {"n": 0}

    def handler(method: str, path: str, body: Any) -> Any:
        if path == f"/scans/{SCAN_ID}?include_result=false&findings_limit=0":
            scan_polls["n"] += 1
            if scan_polls["n"] < 2:
                return {"id": SCAN_ID, "status": "running"}
            return {"id": SCAN_ID, "status": "completed", "grade": "A", "finding_count": 0}
        if path == f"/hunts/{HUNT_ID}/query":
            return {"kind": "activity", "actions": [], "permission_requests": [], "in_flight_actions": 1, "cursor": "c1"}
        return {}

    server = _make_server(FakeClient(handler), heartbeat_ms=1_000, poll_interval_seconds=0.05, activity_wait_seconds=0)

    r_in, w_in = os.pipe()
    r_out, w_out = os.pipe()
    stdin_f = os.fdopen(r_in, "rb", buffering=0)
    writer_f = os.fdopen(w_in, "wb", buffering=0)
    stdout_f = os.fdopen(w_out, "wb", buffering=0)
    reader_f = os.fdopen(r_out, "rb", buffering=0)

    received: list[dict[str, Any]] = []
    recv_event = threading.Event()

    def read_stdout() -> None:
        while True:
            line = reader_f.readline()
            if not line:
                break
            received.append(json.loads(line.decode()))
            recv_event.set()

    def send(msg: dict[str, Any]) -> None:
        writer_f.write(json.dumps(msg, separators=(",", ":")).encode() + b"\n")
        writer_f.flush()

    server_thread = threading.Thread(target=mcp.serve, args=(server, stdin_f, stdout_f), daemon=True)
    reader_thread = threading.Thread(target=read_stdout, daemon=True)
    server_thread.start()
    reader_thread.start()

    try:
        # 1) Start long-lived hunt.action_settled stream (id="sub-hunt") in modern 2026-07-28 mode.
        send({
            "jsonrpc": "2.0",
            "id": "sub-hunt",
            "method": "events/stream",
            "params": {
                "name": "hunt.action_settled",
                "arguments": {"hunt_id": HUNT_ID},
                "_meta": {mcp_events.PROTOCOL_VERSION_META: "2026-07-28"},
            },
        })
        # Wait for notifications/events/active for sub-hunt.
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if any(
                m.get("method") == "notifications/events/active"
                and m.get("params", {}).get("_meta", {}).get(mcp_events.SUBSCRIPTION_ID_META) == "sub-hunt"
                for m in received
            ):
                break
            time.sleep(0.02)
        else:
            pytest.fail(f"Did not receive active notification for sub-hunt: {received}")

        # 2) While sub-hunt stream is open, send tools/call AND a scan.settled stream!
        send({
            "jsonrpc": "2.0",
            "id": "call-1",
            "method": "tools/call",
            "params": {
                "name": "shakerscan_system",
                "arguments": {"action": "health"},
                "_meta": {mcp_events.PROTOCOL_VERSION_META: "2026-07-28"},
            },
        })
        send({
            "jsonrpc": "2.0",
            "id": 42,
            "method": "events/stream",
            "params": {
                "name": "scan.settled",
                "arguments": {"scan_id": SCAN_ID},
                "_meta": {mcp_events.PROTOCOL_VERSION_META: "2026-07-28"},
            },
        })

        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            has_tool = any(m.get("id") == "call-1" for m in received)
            has_scan_done = any(m.get("id") == 42 for m in received)
            if has_tool and has_scan_done:
                break
            time.sleep(0.02)
        else:
            pytest.fail(f"Concurrent tool call or scan stream did not complete: {received}")

        # Verify scan.settled emitted active -> event (with matching subscriptionId 42) -> resultType complete.
        scan_notifs = [
            m for m in received
            if m.get("params", {}).get("_meta", {}).get(mcp_events.SUBSCRIPTION_ID_META) == 42
        ]
        assert [m["method"] for m in scan_notifs] == ["notifications/events/active", "notifications/events/event"]
        assert scan_notifs[1]["params"]["data"]["status"] == "completed"
        assert OPENCODE_RFC3339_RE.match(scan_notifs[1]["params"]["timestamp"])
        scan_resp = next(m for m in received if m.get("id") == 42)
        assert scan_resp["result"]["resultType"] == "complete"
        assert scan_resp["result"]["_meta"] == {mcp_events.SUBSCRIPTION_ID_META: 42}

        tool_resp = next(m for m in received if m.get("id") == "call-1")
        assert tool_resp["result"]["resultType"] == "complete"

        # 3) Cancel sub-hunt via notifications/cancelled and close stdin cleanly.
        send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": "sub-hunt", "reason": "done"}})
    finally:
        writer_f.close()
        server_thread.join(timeout=3.0)
        stdout_f.close()
        reader_thread.join(timeout=3.0)
        stdin_f.close()
        reader_f.close()

    assert not server_thread.is_alive(), "mcp_stdio.serve did not shut down cleanly after cancel + EOF"
    # Cancelled stream must not emit a spurious response after cancellation.
    assert not any(m.get("id") == "sub-hunt" for m in received)


def test_stream_fatal_upstream_404_emits_terminated() -> None:
    def fail_404(method: str, path: str, body: Any) -> Any:
        raise mcp.MCPError(-32002, "Scan not found", '{"detail":"Scan not found"}', http_status=404)

    server = _make_server(FakeClient(fail_404))
    emitted: list[dict[str, Any]] = []
    server.notify = emitted.append

    resp = server.handle({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "events/stream",
        "params": {
            "name": "scan.settled",
            "arguments": {"scan_id": SCAN_ID},
            "_meta": {mcp_events.PROTOCOL_VERSION_META: "2026-07-28"},
        },
    })
    assert resp is not None
    assert resp["result"]["resultType"] == "complete"
    methods = [m["method"] for m in emitted]
    assert methods == ["notifications/events/active", "notifications/events/terminated"]
    assert emitted[1]["params"]["_meta"][mcp_events.SUBSCRIPTION_ID_META] == 99
    assert emitted[1]["params"]["error"]["code"] == -32002
    assert resp["result"]["_meta"] == {mcp_events.SUBSCRIPTION_ID_META: 99}
