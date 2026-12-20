"""Delivery through real Hunt activity, coverage and MCP HTTP error projections."""
import asyncio
import io
import json
import urllib.error
from datetime import datetime, timezone
from uuid import uuid4

import pytest

from api.hunt import activity
from api.hunt.coverage_map import build_coverage, coverage_page
from scripts import mcp_events as events, shakerscan_mcp as mcp

HUNT = str(uuid4())
SCAN = str(uuid4())
ACTION = str(uuid4())
MODERN = {events.PROTOCOL_VERSION_META: events.MODERN_PROTOCOL_VERSION}


class ActivitySource(mcp.ArsenalClient):
    """Exercise the actual baseline, overlap and page cursors with in-memory rows."""

    def __init__(self):
        super().__init__("https://instance.invalid")
        self.actions = []
        self.decisions = []
        self.reads = []

    def settle(self, action_id=ACTION):
        self.actions.append(dict(id=action_id, capability_name="targets.skill.read",
                                 status="completed", at=datetime.now(timezone.utc)))

    async def fetchval(self, sql, *args):
        return datetime.now(timezone.utc) if "clock_timestamp" in sql else 0

    async def fetch(self, sql, *args):
        if "FROM hunt_actions" in sql:
            return [row for row in self.actions if row["at"] > args[-2]][:args[-1]]
        assert "FROM hunt_permission_requests" in sql
        return [row for row in self.decisions if row["settled_at"] > args[-2]][:args[-1]]

    def request_json(self, method, path, body=None):
        self.reads.append((method, path))
        if method == "GET":
            return self.snapshot(path)
        assert path == f"/hunts/{HUNT}/query" and body["kind"] == "activity"
        after, _ = activity.parse_filters(body["filter"])
        return asyncio.run(activity.activity_since(self, {"id": HUNT}, after))


def manager(source):
    return events.EventManager(source, error_type=mcp.MCPError, max_stream_seconds=1,
                               poll_interval_seconds=0.05, activity_wait_seconds=0)


@pytest.mark.parametrize("name,key", [
    ("hunt.action_settled", "action_id"), ("hunt.permission_decided", "request_id")
])
def test_partial_polls_resume_after_last_delivered_occurrence(name, key):
    source = ActivitySource()
    params = dict(name=name, arguments={"hunt_id": HUNT}, maxEvents=1, cursor=None, _meta=MODERN)

    def poll():
        # No process-local state can be needed when an MCP host reconnects.
        response = mcp.MCPServer(source).handle(dict(jsonrpc="2.0", id=1, method="events/poll", params=params))
        result = response["result"]
        assert result["resultType"] == "complete" and result["truncated"] is False
        assert result["nextPollMs"] == 2000
        params["cursor"] = result["cursor"]
        return result

    assert poll()["events"] == []
    ids = [str(uuid4()) for _ in range(3)]
    for item in ids:
        source.settle(item)
        now = datetime.now(timezone.utc)
        source.decisions.append(dict(id=item, status="denied", kind="budget.raise", decided_at=now, settled_at=now))
    for index, item in enumerate(ids):
        result = poll()
        assert [e["data"][key] for e in result["events"]] == [item]
        assert "cursor" not in result["events"][0]
        assert result["hasMore"] == (index < 2)
    assert poll()["events"] == []


def test_stream_resume_mid_page_and_after_active():
    source = ActivitySource()
    params = dict(name="hunt.action_settled", arguments={"hunt_id": HUNT})
    ids = [str(uuid4()) for _ in range(3)]
    emitted = []
    mgr = manager(source)

    def notify(message):
        emitted.append(message)
        if message["method"] == "notifications/events/active":
            for item in ids:
                source.settle(item)
        else:
            assert mgr.cancel("stream")

    assert mgr.stream("stream", params, notify) is None
    active, first = emitted
    assert first["params"]["data"]["action_id"] == ids[0]
    for message, remaining in [(active, ids), (first, ids[1:])]:
        result = manager(source).poll(dict(params, cursor=message["params"]["cursor"]))
        assert [e["data"]["action_id"] for e in result["events"]] == remaining


def test_full_page_and_accumulated_delivery_markers_fit_reusable_cursors():
    source = ActivitySource()
    mgr = manager(source)
    params = dict(name="hunt.action_settled", arguments={"hunt_id": HUNT}, maxEvents=50)
    params["cursor"] = mgr.poll(params)["cursor"]
    for _ in range(activity.MAX_ITEMS):
        source.settle(str(uuid4()))
    page = mgr.poll(params)
    assert len(page["events"]) == 50
    assert page["hasMore"]  # the engine signalled a full upstream page
    assert len(page["cursor"]) <= events.MAX_CURSOR_CHARS
    drained = mgr.poll(dict(params, cursor=page["cursor"]))
    assert drained["events"] == [] and not drained["hasMore"]
    # Even an upstream cursor at its own cap fits with a full set of markers.
    markers = [events._marker(str(uuid4())) for _ in range(events.MAX_SEEN_IDS)]
    upstream = "a" * activity.MAX_CURSOR_CHARS
    cursor = events.encode_cursor(params["name"], params["arguments"], markers, activity_cursor=upstream)
    assert events.decode_cursor(cursor, params["name"], params["arguments"], mcp.MCPError) == (markers, upstream)


@pytest.mark.parametrize("limit", [True, 0, -1, 1.5])
def test_bad_poll_caps_fail_before_any_reads(limit):
    source = ActivitySource()
    with pytest.raises(mcp.MCPError) as exc:
        manager(source).poll(dict(name="hunt.action_settled", arguments={"hunt_id": HUNT}, maxEvents=limit))
    assert exc.value.code == -32602 and not source.reads


@pytest.mark.parametrize("already_settled", [False, True])
def test_single_action_snapshot_has_no_blind_spot_or_recent_five_limit(already_settled):
    source = ActivitySource()
    if already_settled:
        source.settle()

    def snapshot(path):
        if "include_actions=false" in path:
            if already_settled:
                return {"recent_actions": [{"id": str(uuid4())} for _ in range(5)], "actions_total": 51}
            # The response was assembled while running, then the action settled.
            source.settle()
            return {"recent_actions": [{"id": ACTION, "status": "running"}]}
        if "actions_offset=0" in path:
            if "actions_limit=100" in path:
                raise mcp.MCPError(-32003, "response exceeded the MCP response cap")
            assert "actions_limit=50" in path
            return {"actions": [{"id": str(uuid4())} for _ in range(50)]}
        assert "actions_offset=50" in path
        return {"actions": source.actions}

    source.snapshot = snapshot
    params = dict(name="hunt.action_settled", arguments={"hunt_id": HUNT, "action_id": ACTION})
    first = manager(source).poll(params)
    assert source.reads[0][0] == "POST"
    second = manager(source).poll(dict(params, cursor=first["cursor"]))
    assert [e["data"]["action_id"] for e in first["events"] + second["events"]] == [ACTION]
    sent = []
    manager(source).stream(1, dict(params, cursor=second["cursor"]), sent.append)
    assert [message["method"] for message in sent] == ["notifications/events/active"]


def test_sweep_uses_engine_pending_state_and_waits_for_actions():
    source = ActivitySource()
    record = {"target_kind": "web", "status": "awaiting_planner", "in_flight_actions": []}
    discovery = {"running": True, "sweep": "running"}

    def snapshot(path):
        if path.endswith("/coverage"):
            return coverage_page(build_coverage(actions=[], endpoints=[], discovery=discovery))
        return record

    source.snapshot = snapshot
    params = dict(name="hunt.sweep_completed", arguments={"hunt_id": HUNT})
    mgr = manager(source)
    assert mgr.poll(params)["events"] == []
    discovery["sweep"] = "following"
    record["in_flight_actions"] = [{"id": ACTION}]
    assert mgr.poll(params)["events"] == []
    record["in_flight_actions"] = []
    assert mgr.poll(params)["events"][0]["data"]["sweep_running"] is False


class HTTPFixture:
    def __init__(self, handler):
        self.paths = []
        self.handler = handler

    def open(self, request, timeout):
        self.paths.append(request.selector)
        response = self.handler(request.selector)
        if isinstance(response, int):
            raise urllib.error.HTTPError(request.full_url, response, "upstream", {},
                                         io.BytesIO(b'{"detail":"private upstream text"}'))
        return io.BytesIO(json.dumps(response).encode())


def http_client(handler):
    client = mcp.ArsenalClient("https://instance.invalid")
    client.opener = HTTPFixture(handler)
    return client


@pytest.mark.parametrize("status", [400, 401, 403, 404, 410, 422])
def test_real_http_refusals_terminate_once_without_upstream_text(status):
    client = http_client(lambda path: status)
    sent = []
    result = manager(client).stream(42, dict(name="scan.settled", arguments={"scan_id": SCAN}), sent.append)
    assert len(client.opener.paths) == 1
    assert sent[-1]["method"] == "notifications/events/terminated"
    assert str(status) in sent[-1]["params"]["error"]["message"]
    assert "private upstream text" not in json.dumps(sent)
    assert result["_meta"] == {events.SUBSCRIPTION_ID_META: 42}


def test_large_scan_uses_bounded_detail_and_transient_errors_recover():
    def handler(path):
        if len(client.opener.paths) == 1:
            return 429
        if path != f"/scans/{SCAN}?include_result=false&findings_limit=0":
            return {"status": "completed", "result": "x" * mcp.MAX_RESPONSE_BYTES}
        return {"status": "completed", "result": None, "findings_count": 601}

    client = http_client(handler)
    sent = []
    manager(client).stream(1, dict(name="scan.settled", arguments={"scan_id": SCAN}), sent.append)
    assert len(client.opener.paths) == 2
    assert sent[-1]["params"]["data"]["finding_count"] == 601


@pytest.mark.parametrize("kind", ["network", "device", None])
def test_non_web_sweep_without_coverage(kind):
    def handler(path):
        if path.endswith("/coverage"):
            return 409
        return {"status": "active", "in_flight_actions": [], "target_kind": kind}

    client = http_client(handler)
    result = manager(client).poll(dict(name="hunt.sweep_completed", arguments={"hunt_id": HUNT}))
    assert result["events"][0]["data"]["pairs_open"] is None
    assert len(client.opener.paths) == (1 if kind else 2)


@pytest.mark.parametrize("status", [404, 409])
def test_missing_web_coverage_is_not_sweep_completion(status):
    client = http_client(lambda path: status if path.endswith("/coverage") else {
        "target_kind": "web", "status": "active", "in_flight_actions": [],
    })
    sent = []
    manager(client).stream(1, dict(name="hunt.sweep_completed", arguments={"hunt_id": HUNT}), sent.append)
    assert [message["method"] for message in sent] == [
        "notifications/events/active", "notifications/events/terminated",
    ]


def test_protocol_versions_checked_before_dispatch_without_connection_state():
    client = http_client(lambda path: pytest.fail("unexpected upstream request"))
    server = mcp.MCPServer(client)

    def call(method, meta):
        return server.handle(dict(jsonrpc="2.0", id=1, method=method, params={
            "_meta": meta, "name": "scan.settled", "arguments": {"scan_id": SCAN},
        }))["result"]

    versions = call("server/discover", MODERN)["supportedVersions"]
    assert "resultType" in call("events/list", MODERN)
    assert "resultType" not in call("events/list", {})
    for method in ("server/discover", "events/poll"):
        for unknown in ("2099-01-01", "2026-01-01"):
            with pytest.raises(mcp.MCPError) as exc:
                call(method, {events.PROTOCOL_VERSION_META: unknown})
            assert exc.value.code == -32022
            assert exc.value.data == {"requested": unknown, "supported": versions}
