"""Delivery through real Hunt activity, coverage and MCP HTTP error projections."""
import asyncio
import io
import json
import threading
import urllib.error
from datetime import datetime, timedelta, timezone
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
        self.leads = []
        self.reads = []
        self.clock = None
        self.snapshots = {}

    def settle(self, action_id=ACTION):
        self.actions.append(dict(id=action_id, capability_name="targets.skill.read",
                                 status="completed", at=datetime.now(timezone.utc)))

    async def fetchval(self, sql, *args):
        if "pg_current_snapshot" in sql:
            snapshot = f"3:{len(self.snapshots) + 4}:"
            self.snapshots[snapshot] = [dict(r) for r in self.actions + self.decisions + self.leads]
            return snapshot
        return (self.clock or datetime.now(timezone.utc)) if "clock_timestamp" in sql else 0

    async def fetch(self, sql, *args):
        if "FROM hunt_actions" in sql:
            rows, key = self.actions, "at"
            *args, action_id = args
            if action_id is not None:
                rows = [r for r in rows if str(r["id"]) == str(action_id)]
        elif "FROM hypotheses" in sql:
            rows, key = self.leads, "updated_at"
        else:
            assert "FROM hunt_permission_requests" in sql
            rows, key = self.decisions, "settled_at"
        snapshot, stamp, row_id, limit = args[-4:]
        if snapshot:
            rows = [r for r in rows if r not in self.snapshots[snapshot]]
        def position(row):
            return row[key], str(row["id"])
        return sorted((r for r in rows if position(r) > (stamp, str(row_id))),
                      key=position, reverse="DESC" in sql)[:limit]

    def request_json(self, method, path, body=None):
        self.reads.append((method, path))
        if method == "GET":
            return self.snapshot(path)
        assert path == f"/hunts/{HUNT}/query" and body["kind"] == "activity"
        after, _, action_id = activity.parse_filters(body["filter"])
        return asyncio.run(activity.activity_since(self, {"id": HUNT}, after, action_id=action_id))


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
    ids = sorted(str(uuid4()) for _ in range(3))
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
    ids = sorted(str(uuid4()) for _ in range(3))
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
    assert not page["hasMore"]  # one-row lookahead confirms the page is complete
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


def test_activity_resumes_tied_rows_independently_with_bounded_cursor():
    source = ActivitySource()
    run = {"id": HUNT, "target_id": str(uuid4())}

    def read(cursor=None):
        page = asyncio.run(activity.activity_since(source, run, cursor))
        assert len(page["cursor"]) <= activity.MAX_CURSOR_CHARS
        activity.decode_cursor(page["cursor"])
        return page

    page = read()
    now = datetime.now(timezone.utc)
    source.clock = now + 2 * activity.OVERLAP  # the burst is past the overlap, so pages drain at once
    ids = sorted(str(uuid4()) for _ in range(117))
    for item in ids:
        source.actions.append(dict(id=item, capability_name="http.request", status="completed", at=now))
        source.decisions.append(dict(id=item, status="granted", kind="budget.raise", decided_at=now, settled_at=now))
        source.leads.append(dict(id=item, status="open", version=1, claim_owner=None, updated_at=now))
    source.decisions = source.decisions[:51]
    source.leads = source.leads[:50]
    for start in (0, 50, 100):
        page = read(page["cursor"])
        assert [r["action_id"] for r in page["actions"]] == ids[start:start + 50]
        assert [r["request_id"] for r in page["permission_requests"]] == ids[:51][start:start + 50]
        assert [r["hypothesis_id"] for r in page["leads"]] == ids[:50][start:start + 50]
        assert page["more"] == (start < 100)
        assert page["more_feeds"] == (["actions", "permissions"] if start == 0 else
                                      ["actions"] if start == 50 else [])
    assert not read(page["cursor"])["changed"]
    assert not read(read()["cursor"])["changed"]


@pytest.mark.parametrize("baseline_first", [True, False])
def test_a_late_commit_inside_a_burst_is_still_delivered(baseline_first):
    source = ActivitySource()
    start = source.clock = datetime.now(timezone.utc)

    def read(cursor=None):
        return asyncio.run(activity.activity_since(source, {"id": HUNT}, cursor))

    def row(offset_ms):
        return dict(id=str(uuid4()), capability_name="http.request", status="completed",
                    at=start + timedelta(milliseconds=offset_ms))

    page = read() if baseline_first else None
    burst = [row(10 + index) for index in range(120)]
    source.actions.extend(burst)
    source.clock = start + timedelta(seconds=1)
    page = page or read()
    received = []

    def follow():
        nonlocal page
        page = read(page["cursor"])
        received.extend(item["action_id"] for item in page["actions"])

    for _ in range(3):
        follow()
    late = row(0)  # its transaction began before the burst and commits only now
    source.actions.append(late)
    for tick in range(1, 40):
        source.clock = start + timedelta(seconds=1, milliseconds=250 * tick)
        follow()
    assert late["id"] in received
    if baseline_first:
        assert {item["id"] for item in burst} <= set(received)
    else:
        assert set(received) == {late["id"]}
    assert not page["more"] and not page["changed"]


def test_fresh_subscription_excludes_every_preexisting_page():
    source = ActivitySource()
    source.clock = datetime.now(timezone.utc)
    for _ in range(120):
        source.settle(str(uuid4()))
        source.actions[-1]["at"] = source.clock - timedelta(seconds=1)
    params = dict(name="hunt.action_settled", arguments={"hunt_id": HUNT})
    for tick in (0, 0, 1, 6, 7):
        source.clock += timedelta(seconds=tick)
        result = manager(source).poll(params)
        assert result["events"] == [] and not result["hasMore"]
        params["cursor"] = result["cursor"]


@pytest.mark.parametrize("age", [-1, True, 1.5, "1000", None])
def test_invalid_max_age_is_rejected_before_io(age):
    source = ActivitySource()
    params = dict(name="hunt.action_settled", arguments={"hunt_id": HUNT}, maxAgeMs=age)
    with pytest.raises(mcp.MCPError) as exc:
        manager(source).poll(params)
    assert exc.value.code == -32602 and not source.reads
    with pytest.raises(mcp.MCPError) as exc:
        manager(source).stream("id", params, lambda message: None)
    assert exc.value.code == -32602 and not source.reads


def test_active_hunt_sweep_without_completion_time_survives_resume():
    source = ActivitySource()
    source.snapshot = lambda path: (
        {"discovery": {"pending": False, "running": False}} if path.endswith("/coverage")
        else {"status": "active", "target_kind": "web", "in_flight_actions": [], "completed_at": None}
    )
    args = {"hunt_id": HUNT}
    name = "hunt.sweep_completed"
    params = dict(name=name, arguments=args, cursor=events.encode_cursor(name, args, []), maxAgeMs=60000)
    page = manager(source).poll(params)
    event, = page["events"]
    assert not page["truncated"] and datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00")).tzinfo
    assert not manager(source).poll(dict(params, cursor=page["cursor"]))["events"]
    messages = []
    assert manager(source).stream(1, params, messages.append)
    active, delivered = messages
    assert not active["params"]["truncated"]
    assert delivered["params"]["eventId"] == event["eventId"]


def test_one_sweep_stays_acknowledged_when_hunt_finishes():
    source = ActivitySource()
    record = {"status": "active", "target_kind": "web", "in_flight_actions": []}
    source.snapshot = lambda path: {"discovery": {"pending": False}} if path.endswith("/coverage") else record
    args = {"hunt_id": HUNT}
    name = "hunt.sweep_completed"
    params = dict(name=name, arguments=args, cursor=events.encode_cursor(name, args, []), maxAgeMs=60000)
    first = manager(source).poll(params)
    assert len(first["events"]) == 1
    record.update(status="completed", completed_at=datetime.now(timezone.utc).isoformat())
    legacy = events.encode_cursor(name, args, [events._marker(f"sweep:{HUNT}:active")])
    for cursor in (first["cursor"], legacy):
        resume = dict(params, cursor=cursor)
        assert not manager(source).poll(resume)["events"]
        sent = []
        assert manager(source).stream(1, resume, sent.append)
        assert [m["method"] for m in sent] == ["notifications/events/active"]
    assert manager(source).poll(params)["events"][0]["eventId"] == first["events"][0]["eventId"]


@pytest.mark.parametrize("case", ["expired", "single_action", "legacy_action", "late_commit"])
def test_stream_resume_inside_multipage_overlap(case):
    source = ActivitySource()
    now = source.clock = datetime.now(timezone.utc)
    name = "hunt.action_settled"
    args = {"hunt_id": HUNT}
    baseline = asyncio.run(activity.activity_since(source, {"id": HUNT}, None))
    ids = [str(uuid4()) for _ in range(60)]
    for index, item in enumerate(ids):
        source.settle(item)
        source.actions[-1]["at"] = now - timedelta(seconds=1) + timedelta(milliseconds=index)
    if case in {"single_action", "legacy_action"}:
        args["action_id"] = ids[-1]
    params = dict(name=name, arguments=args, maxAgeMs=2000 if case == "late_commit" else 0,
                  cursor=events.encode_cursor(name, args, [], activity_cursor=baseline["cursor"]))
    original = source.request_json
    pages = []
    rejected = []

    def read(*a, **kw):
        if case == "legacy_action" and "action_id" in a[2]["filter"]:
            rejected.append(True)
            raise mcp.MCPError(-32003, "Unsupported activity filters: action_id", http_status=422)
        # The first 50 rows remain inside the overlap for two reads. The
        # second page can be empty even though the ledger still has more.
        if len(pages) >= 2:
            source.clock = now + activity.OVERLAP
        page = original(*a, **kw)
        pages.append((len(page["actions"]), page["more"]))
        return dict(page, hunt_finished=not page["more"])

    source.request_json = read
    sent = []

    def receive(message):
        sent.append(message)
        if case == "late_commit" and message["method"].endswith("/active"):
            source.settle(ACTION)
            source.actions[-1]["at"] = now - timedelta(seconds=3)

    manager(source).stream(1, params, receive)
    assert pages[0] == ((1, False) if case == "single_action" else (activity.MAX_ITEMS, True))
    assert len(rejected) == int(case == "legacy_action")
    active = [m["params"] for m in sent if m["method"].endswith("/active")]
    delivered = [m["params"]["data"]["action_id"] for m in sent if m["method"].endswith("/event")]
    assert len(active) == 1 and active[0]["truncated"] == (case != "late_commit")
    if case == "late_commit":
        assert sorted(delivered) == sorted([*ids, ACTION])
    else:
        if case != "single_action":
            assert (0, True) in pages
        assert not delivered
        assert not manager(source).poll(dict(params, cursor=active[0]["cursor"]))["events"]


@pytest.mark.parametrize("count", [50, 51, 60])
def test_filtered_stream_does_not_age_out_live_settlement_behind_other_actions(count):
    source = ActivitySource()
    now = source.clock = datetime.now(timezone.utc)
    source.snapshot = lambda path: {"in_flight_actions": [{"id": ACTION, "status": "running"}]}
    mgr = manager(source)
    params = dict(name="hunt.action_settled", arguments={"hunt_id": HUNT, "action_id": ACTION})
    params.update(cursor=mgr.poll(params)["cursor"], maxAgeMs=250)
    for _ in range(count):
        source.settle(str(uuid4()))
    original = source.request_json
    reads = []

    def read(*args, **kwargs):
        report = original(*args, **kwargs)
        reads.append(report)
        if len(reads) == 1:
            # The settlement transaction started before resume and commits after the first read.
            source.settle()
            source.actions[-1]["at"] = now - timedelta(seconds=1)
        return report

    source.request_json = read
    sent = []
    assert mgr.stream(1, params, sent.append)
    assert [m["method"].split("/")[-1] for m in sent] == ["active", "event"]
    assert not sent[0]["params"]["truncated"]
    assert sent[1]["params"]["data"]["action_id"] == ACTION
    assert not mgr.poll(dict(params, cursor=sent[1]["params"]["cursor"]))["events"]


@pytest.mark.parametrize("decisions", [True, False])
def test_unrelated_backlog_does_not_age_out_a_live_commit(decisions):
    source = ActivitySource()
    now = source.clock = datetime.now(timezone.utc)
    mgr = manager(source)
    name = "hunt.permission_decided" if decisions else "hunt.action_settled"
    params = dict(name=name, arguments={"hunt_id": HUNT}, maxAgeMs=0)
    params["cursor"] = mgr.poll(params)["cursor"]

    def commit(permission, item):
        if permission:
            source.decisions.append(dict(id=item, status="denied", kind="budget.raise",
                                         decided_at=now, settled_at=now))
        else:
            source.settle(item)
            source.actions[-1]["at"] = now

    for _ in range(activity.MAX_ITEMS + 10):
        commit(not decisions, str(uuid4()))
    original = source.request_json
    reads = []

    def read(*a, **kw):
        page = original(*a, **kw)
        reads.append(page["more"])
        if len(reads) == 1:
            # The transaction began before resume and commits after the first read.
            commit(decisions, ACTION)
        return page

    source.request_json = read
    sent = []

    def receive(message):
        sent.append(message)
        if message["method"].endswith("/event"):
            mgr.cancel(1)

    mgr.stream(1, params, receive)
    assert reads == [True, True]
    active, event = sent
    assert active["method"].endswith("/active") and not active["params"]["truncated"]
    assert event["params"]["data"]["request_id" if decisions else "action_id"] == ACTION


def test_stream_age_limit_ends_before_live_late_commit():
    source = ActivitySource()
    source.clock = datetime.now(timezone.utc)
    mgr = manager(source)
    params = dict(name="hunt.action_settled", arguments={"hunt_id": HUNT}, maxAgeMs=0)
    params["cursor"] = mgr.poll(params)["cursor"]
    messages = []

    def receive(message):
        messages.append(message)
        if len(messages) == 1:
            source.settle()
            source.actions[-1]["at"] = source.clock - timedelta(milliseconds=1)
        else:
            mgr.cancel(1)

    mgr.stream(1, params, receive)
    active, delivered = messages
    assert not active["params"]["truncated"]
    assert delivered["method"] == "notifications/events/event"
    assert delivered["params"]["data"]["action_id"] == ACTION


def test_snapshot_includes_commit_before_clock_without_later_replay():
    class CommittingSource(ActivitySource):
        async def fetchval(self, sql, *args):
            if "pg_current_snapshot" in sql:
                self.clock += timedelta(milliseconds=20)
                self.settle()
                self.actions[-1]["at"] = self.clock
            return await super().fetchval(sql, *args)

    source = CommittingSource()
    start = datetime.now(timezone.utc)
    cursor = None
    for offset in (0, 100, 5010, 5015, 5025, 5030):
        source.clock = start + timedelta(milliseconds=offset)
        page = asyncio.run(activity.activity_since(source, {"id": HUNT}, cursor))
        assert not page["changed"]
        cursor = page["cursor"]


@pytest.mark.parametrize("stale_count", [1, 60, 110])
def test_replay_gap_precedes_recent_events_and_keeps_their_original_times(stale_count):
    source = ActivitySource()
    now = datetime.now(timezone.utc)
    source.clock = now - timedelta(days=2)
    params = dict(name="hunt.action_settled", arguments={"hunt_id": HUNT}, maxAgeMs=60000)
    params["cursor"] = manager(source).poll(params)["cursor"]
    recent = now - timedelta(seconds=3)
    for stamp in [source.clock + timedelta(seconds=1)] * stale_count + [recent]:
        source.settle(str(uuid4()))
        source.actions[-1]["at"] = stamp
    source.clock = now
    gap = manager(source).poll(params)
    assert gap["truncated"] and gap["events"] == [] and gap["hasMore"]
    assert gap["cursor"] != params["cursor"]
    for _ in range(stale_count // activity.MAX_ITEMS):
        gap = manager(source).poll(dict(params, cursor=gap["cursor"]))
        assert gap["truncated"] and gap["events"] == [] and gap["hasMore"]
    page = manager(source).poll(dict(params, cursor=gap["cursor"]))
    event, = page["events"]
    assert not page["truncated"] and event["data"]["action_id"] == source.actions[-1]["id"]
    assert datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00")) == recent
    assert not manager(source).poll(dict(params, cursor=page["cursor"]))["events"]
    messages = []
    mgr = manager(source)

    def receive(message):
        messages.append(message)
        if message["method"] == "notifications/events/event":
            mgr.cancel("id")

    mgr.stream("id", params, receive)
    active, delivered = messages
    assert active["params"]["truncated"] and active["params"]["cursor"] == gap["cursor"]
    assert delivered["params"]["eventId"] == event["eventId"]
    assert delivered["params"]["timestamp"] == event["timestamp"]


def test_waiting_for_a_poll_does_not_block_stdio_ping():
    started, release, pong = threading.Event(), threading.Event(), threading.Event()
    source = ActivitySource()

    def slow(*args):
        started.set()
        release.wait(5)
        return {"status": "running"}

    class Output(io.BytesIO):
        def write(self, data):
            if json.loads(data)["id"] == 2:
                pong.set()
            return super().write(data)

    source.request_json = slow
    requests = [dict(id=1, method="events/poll", params=dict(name="scan.settled", arguments={"scan_id": SCAN})),
                dict(id=2, method="ping")]
    stdin = io.BytesIO(b"".join((json.dumps(dict(jsonrpc="2.0", **r)) + "\n").encode() for r in requests))
    out = Output()
    thread = threading.Thread(target=mcp.serve, args=(mcp.MCPServer(source), stdin, out))
    thread.start()
    try:
        assert started.wait(2) and pong.wait(2)
    finally:
        release.set()
        thread.join(5)
    assert [json.loads(line)["id"] for line in out.getvalue().splitlines()] == [2, 1]


@pytest.mark.parametrize("state", [
    dict(hunt_status="completed"),  # an engine without hunt_finished
    dict(hunt_status="completed", hunt_finished=True),
    dict(hunt_status="budget_exhausted", hunt_finished=True),
])
@pytest.mark.parametrize("name", ["hunt.action_settled", "hunt.permission_decided"])
def test_terminal_stream_drains_then_stops(name, state):
    source = ActivitySource()
    pages = iter([{"more": True}, {"more": False}])

    def request(*args):
        return dict(next(pages), **state, cursor="c2", in_flight_actions=0,
                    actions=[dict(action_id=str(uuid4()), capability="http.request", status="completed")],
                    permission_requests=[dict(request_id=str(uuid4()), kind="budget.raise", status="denied")])

    source.request_json = request
    arguments = {"hunt_id": HUNT}
    cursor = events.encode_cursor(name, arguments, [], activity_cursor="c1")
    messages = []
    manager(source).stream("id", dict(name=name, arguments=arguments, cursor=cursor), messages.append)
    assert [m["method"].split("/")[-1] for m in messages] == ["active", "event", "event"]


def test_stream_stays_open_on_an_exhausted_hunt_that_can_resume():
    source = ActivitySource()
    source.request_json = lambda *args: dict(more=False, cursor="c2", hunt_status="budget_exhausted",
                                             hunt_finished=False, in_flight_actions=0)
    arguments = {"hunt_id": HUNT}
    cursor = events.encode_cursor("hunt.action_settled", arguments, [], activity_cursor="c1")
    _, done = manager(source)._read("hunt.action_settled", arguments, cursor, limit=50, wait_seconds=0)
    assert not done


@pytest.mark.parametrize("grade,expected", [("A", "A"), ("B*", "B*"), ("F*", "F*"), ("B**", None), ("other", None)])
def test_scan_event_uses_grade_alphabet(grade, expected):
    result = events._scan_settled_payload(SCAN, dict(status="completed", grade=grade))
    assert result["grade"] == expected
