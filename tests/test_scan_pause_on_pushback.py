"""A target that holds the Scan off pauses its queued and running tool actions, and the tools'
own record of their answers counts as friction.

Unit tests: in-memory TargetBackoff, the in-memory orchestrator fixtures of
test_scan_wave_concurrency, and the worker's scanner supervisor with a fake process and a fake
pinned tunnel (no database, no network, no tools are run).
"""
from __future__ import annotations

import asyncio
import json
import signal

import pytest

from api.runtime import target_friction
from api.runtime.target_backoff import TargetBackoff, ToolPause, observe_tool_answers
from api.scan.action_plan import ScanAction
from api.scan.orchestrator import ScanOrchestrator, TargetLanes
from tests.test_scan_wave_concurrency import _Backend, _Executor, _action, _plan

HOST = "shop.pushback.example.test"
ORIGIN = f"http://{HOST}:80"


class _Clock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


@pytest.fixture(autouse=True)
def _fresh_registry():
    target_friction.clear()
    yield
    target_friction.clear()


@pytest.fixture
def clock(monkeypatch) -> _Clock:
    fake = _Clock()
    monkeypatch.setattr(target_friction, "_clock", fake)
    return fake


def _answer(backoff: TargetBackoff, status: int, target: str = "/", headers=None):
    return backoff.observe(ORIGIN, status, headers or {}, {"method": "GET", "target": target})


def _after(parent: ScanAction, *items: ScanAction) -> list[ScanAction]:
    fields = (
        "action_id", "stage", "ordinal", "capability_name", "capability_args",
        "target_binding_digest", "input_binding_digest", "requested_budget", "placement",
        "required", "supporting", "output_schema", "admission_status", "reason_code",
    )
    return [
        ScanAction(**{name: getattr(item, name) for name in fields}, dependencies=(parent.action_id,))
        for item in items
    ]


# -- the hold itself -----------------------------------------------------------------------------


def test_a_429_and_a_ban_hold_the_host_for_as_long_as_the_target_asked(clock):
    backoff = TargetBackoff(_Clock())
    assert target_friction.held_seconds([HOST]) == 0.0
    assert _answer(backoff, 429, headers={b"retry-after": b"30"}) == "throttled"
    assert target_friction.held_seconds([HOST]) == pytest.approx(30.0)
    clock.now += 20
    assert target_friction.held_seconds([ORIGIN]) == pytest.approx(10.0)
    clock.now += 10
    assert target_friction.held_seconds([HOST]) == 0.0
    _answer(backoff, 200, "/served")
    _answer(backoff, 403, "/served")
    assert _answer(backoff, 403, "/served") == "banned"
    assert target_friction.held_seconds([HOST]) == pytest.approx(30.0)
    assert target_friction.held_seconds(["other.example.test"]) == 0.0


def test_silence_refusals_and_finished_answers_set_no_hold(clock):
    """Unanswered requests and ordinary 403s are not the target asking for less traffic, and a
    finished attempt's 429 may be long over: none of them holds the Scan off."""
    backoff = TargetBackoff(_Clock())
    for _ in range(10):
        backoff.observe_silence(ORIGIN)
    for path in ("/admin", "/a?id='", "/b?q=<script>"):
        assert _answer(backoff, 403, path) is None
    assert target_friction.held_seconds([HOST]) == 0.0
    assert observe_tool_answers(ORIGIN, [{"status_code": 429}]) == "throttled"
    assert target_friction.held_seconds([HOST]) == 0.0


# -- queued actions wait out the hold --------------------------------------------------------------


class _Recording(_Executor):
    """Records when (on the friction clock) each action started; the crawl hears a 429."""

    def __init__(self, clock: _Clock, backoff: TargetBackoff) -> None:
        super().__init__()
        self.clock = clock
        self.backoff = backoff
        self.started: dict[str, float] = {}

    async def execute(self, action, lease, heartbeat):
        self.started[action.action_id] = self.clock.now
        if action.action_id == "discover.web_crawl":
            _answer(self.backoff, 429, headers={b"retry-after": b"30"})
        return await super().execute(action, lease, heartbeat)


@pytest.mark.parametrize("workers", [8, 1])
def test_queued_actions_start_only_once_the_target_stops_holding_the_scan_off(clock, workers):
    crawl = _action("discover.web_crawl", 0, binary="katana", stage="discover_surface")
    offline = _action("report.offline", 1, network_reachability=False, stage="verify_candidates")
    later = _after(
        crawl,
        offline,
        _action("active.templates.r01", 2, binary="nuclei", stage="deterministic_active"),
        _action("verify.xss.r01", 3, binary="dalfox", stage="verify_candidates"),
        _action("baseline.headers", 4, binary="httpx"),
    )
    plan = _plan(crawl, *later)
    executor = _Recording(clock, TargetBackoff(_Clock()))
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)
        clock.now += seconds
        await asyncio.sleep(0)

    lanes = TargetLanes(
        target_friction.scan_probe([HOST]), hold=target_friction.scan_hold([HOST]), sleep=fake_sleep,
    )

    async def scenario():
        result = await ScanOrchestrator(
            backend=_Backend(plan), executor=executor, max_workers=workers,
            max_concurrency=workers, target_lanes=lanes,
        ).run(plan)
        assert set(result.status_matrix.values()) == {"success"}

    asyncio.run(scenario())
    hold_ends = 1000.0 + 30.0
    for action_id in ("active.templates.r01", "verify.xss.r01", "baseline.headers"):
        assert executor.started[action_id] >= hold_ends, action_id
    # An action that sends nothing to the target does not wait.
    if workers > 1:
        assert executor.started["report.offline"] < hold_ends
    assert lanes.held_waits >= 1
    assert sum(slept) >= 30.0
    if workers > 1:
        # The 429 is friction too: the lanes run one action at a time from here on.
        assert lanes.serialized_reason("a" * 64) == "throttled"


def test_without_a_hold_nothing_waits_and_normal_targets_stay_parallel(clock):
    plan = _plan(*(
        _action(name, index, binary=binary, stage=stage)
        for index, (name, binary, stage) in enumerate((
            ("active.templates.r01", "nuclei", "deterministic_active"),
            ("verify.xss.r01", "dalfox", "verify_candidates"),
            ("verify.sqli.r01", "sqlmap", "verify_candidates"),
            ("verify.exposure.r01", None, "verify_candidates"),
        ))
    ))
    executor = _Executor()

    async def never_sleep(_seconds: float) -> None:
        raise AssertionError("nothing holds this target")

    lanes = TargetLanes(
        target_friction.scan_probe([HOST]), hold=target_friction.scan_hold([HOST]), sleep=never_sleep,
    )

    async def scenario():
        await ScanOrchestrator(
            backend=_Backend(plan), executor=executor, max_workers=8, max_concurrency=8,
            target_lanes=lanes,
        ).run(plan)

    asyncio.run(scenario())
    assert lanes.held_waits == 0
    assert lanes.serialized_reason("a" * 64) is None
    assert executor.tracker["peak"] == 4


def test_a_queued_action_never_waits_past_the_scans_time_limit(clock):
    """A 240 s hold with the Scan's limit 30 s away: the action waits 30 s at most, then starts
    and is settled as cut off by the limit."""
    target_friction.note(ORIGIN, "banned", hold_seconds=240)
    action = _action("active.templates.r01", 0, binary="nuclei", stage="deterministic_active")

    class _Deadline:
        at = clock.now + 30.0

        def remaining_seconds(self) -> float:
            return self.at - clock.now

    async def fake_sleep(seconds: float) -> None:
        clock.now += seconds

    lanes = TargetLanes(
        hold=target_friction.scan_hold([HOST]), sleep=fake_sleep, time_limit=_Deadline(),
    )
    waited = asyncio.run(lanes.wait_out_hold(action))
    assert waited == pytest.approx(30.0)
    assert target_friction.held_seconds([HOST]) > 0  # the hold itself outlasts the limit


def test_a_cancelled_scan_stops_waiting_for_the_hold(clock):
    target_friction.note(ORIGIN, "banned", hold_seconds=300)
    action = _action("active.templates.r01", 0, binary="nuclei", stage="deterministic_active")
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)
        clock.now += seconds

    calls = {"n": 0}

    async def stop() -> bool:
        calls["n"] += 1
        return calls["n"] > 2

    lanes = TargetLanes(hold=target_friction.scan_hold([HOST]), sleep=fake_sleep)
    waited = asyncio.run(lanes.wait_out_hold(action, stop=stop))
    assert waited == pytest.approx(10.0)
    assert len(slept) == 2


# -- running tools are paused ----------------------------------------------------------------------


def test_tool_pause_stops_the_tool_for_the_hold_and_resumes_it_after():
    clock = _Clock(0.0)
    held = {"left": 0.0}
    calls: list[str] = []
    pause = ToolPause(lambda: held["left"], pause=lambda: calls.append("stop"),
                      resume=lambda: calls.append("continue"), clock=clock, max_pause_seconds=100)
    assert pause.poll() is False
    held["left"] = 30.0
    assert pause.poll() is True
    clock.now = 10.0
    assert pause.poll() is True  # stopped once, not again
    assert calls == ["stop"]
    held["left"] = 0.0
    clock.now = 30.0
    assert pause.poll() is False
    assert calls == ["stop", "continue"]
    assert pause.paused_seconds == pytest.approx(30.0)
    # A hold that outlasts the bound resumes the tool at the bound, and it is not paused again.
    held["left"] = 500.0
    assert pause.poll() is True
    clock.now = 100.0
    assert pause.poll() is False
    assert pause.paused_seconds == pytest.approx(100.0)
    assert pause.poll() is False
    assert calls == ["stop", "continue", "stop", "continue"]
    pause.release()
    assert calls[-1] == "continue" and len(calls) == 4


class _PinnedProxy:
    def __init__(self, **kwargs):
        self.paced_origin = f"http://{kwargs.get('hostname')}:{kwargs.get('port')}"
        self.limit_exceeded = asyncio.Event()
        self.connection_attempts = 0
        self.connections_opened = 0
        self.connections_rejected = 0
        self.upstream_connection_attempts = 0
        self.address_attempts = {}
        self.address_connections = {}
        self.bytes_to_target = 0
        self.bytes_from_target = 0

    @property
    def proxy_url(self):
        return "socks5://127.0.0.1:41000"

    async def start(self):
        return self

    async def close(self):
        return None


class _Redis:
    def exists(self, _key):
        return False


class _Tool:
    """A tool process that sends one request every 50 ms while it runs (not while stopped)."""

    pid = 4242

    def __init__(self, stdout: bytes, requests: int) -> None:
        self.returncode = None
        self.stopped = False
        self.sent_while_held: list[float] = []
        self.sent = 0
        self._requests = requests
        self._stdout = stdout
        self.stdout = asyncio.StreamReader()
        self.stderr = asyncio.StreamReader()
        self._done = asyncio.Event()
        self._task = asyncio.ensure_future(self._run())

    async def _run(self):
        import worker
        while self.sent < self._requests:
            await asyncio.sleep(0.05)
            if self.returncode is not None:
                break  # killed
            if self.stopped:
                continue
            self.sent += 1
            left = worker.target_friction.held_seconds([HOST])
            if left > 0:
                self.sent_while_held.append(left)
        self.stdout.feed_data(self._stdout)
        self.stdout.feed_eof()
        self.stderr.feed_eof()
        if self.returncode is None:
            self.returncode = 0
        self._done.set()

    async def wait(self):
        await self._done.wait()
        return self.returncode

    def kill(self):
        self.returncode = -9
        self.stopped = False


def _run_tool(monkeypatch, *, tool: str, stdout: bytes, requests: int, timeout_ms: int,
              signals: list[int]) -> tuple[dict, _Tool]:
    import worker

    monkeypatch.setattr(worker, "PinnedSocksProxy", _PinnedProxy)
    monkeypatch.setattr(worker, "get_redis", lambda: _Redis())
    launched: dict[str, _Tool] = {}

    async def _exec(*_cmd, **_kwargs):
        launched["tool"] = _Tool(stdout, requests)
        return launched["tool"]

    def _signal(pid, sig):
        assert pid == _Tool.pid
        signals.append(sig)
        launched["tool"].stopped = sig == signal.SIGSTOP
        return 1

    def _kill_tree(_pid, **_kwargs):
        launched["tool"].kill()
        return 1

    monkeypatch.setattr(worker.asyncio, "create_subprocess_exec", _exec)
    monkeypatch.setattr(worker, "signal_process_tree", _signal)
    monkeypatch.setattr(worker, "kill_process_tree", _kill_tree)
    result = asyncio.run(worker._execute_agent_scanner_process({
        "job_id": f"{tool}-job-1",
        "tool_name": tool,
        "registered_target": f"http://{HOST}",
        "execution_target": f"http://{HOST}/",
        "scanner_options": {},
        "timeout_ms": timeout_ms,
        "pinned_address": "203.0.113.7",
        "authorized_addresses": ["203.0.113.7"],
        "_reserved_budget": {"http_requests": 50, "tool_wall_seconds": 30},
    }))
    return result, launched["tool"]


def test_a_running_tool_is_paused_while_the_target_holds_the_scan_off(monkeypatch):
    """A 429's Retry-After set while the tool runs: the worker stops the tool, which sends
    nothing into the hold, and continues it once the hold ends. The time paused extends the
    tool's deadline and is not its wall time."""
    import worker

    worker.target_friction.clear()
    worker.target_friction.note(f"http://{HOST}:80", "throttled", hold_seconds=1.5)
    signals: list[int] = []
    try:
        result, tool = _run_tool(
            monkeypatch, tool="httpx", stdout=b"", requests=10, timeout_ms=1_200, signals=signals,
        )
    finally:
        worker.target_friction.clear()
    assert signals[:2] == [signal.SIGSTOP, signal.SIGCONT]
    assert tool.sent == 10
    assert tool.sent_while_held == []
    assert result["status"] == "success" and result["timed_out"] is False
    assert result["elapsed_seconds"] <= 2
    pause = result["network_telemetry"]["target_pause"]
    assert pause["pauses"] == 1 and pause["paused_seconds"] >= 1.0


@pytest.mark.parametrize("tool", ["sqlmap", "katana", "katana_headless", "ffuf"])
def test_self_timed_tools_are_never_stopped(tool):
    """sqlmap times each answer; the crawlers and ffuf end on their own clock, which a stopped
    process does not stop. Their requests wait in the tunnel instead."""
    import worker

    worker.target_friction.clear()
    worker.target_friction.note(f"http://{HOST}:80", "throttled", hold_seconds=0.3)
    try:
        assert worker._agent_tool_pause(tool, _Tool.__new__(_Tool), _PinnedProxy(
            hostname=HOST, port=80)) is None
        assert worker._agent_tool_pause("nuclei", _Tool.__new__(_Tool), None) is None
        assert worker._agent_tool_pause("nuclei", _Tool.__new__(_Tool), _PinnedProxy(
            hostname=HOST, port=80)) is not None
    finally:
        worker.target_friction.clear()


# -- the tools' own record of their answers is friction --------------------------------------------


def test_a_429_in_a_tools_own_output_switches_the_scans_lanes(monkeypatch):
    """Over HTTPS the tunnel cannot read a tool's answers; what the tool reported itself does."""
    import worker

    worker.target_friction.clear()
    probe = worker.target_friction.scan_probe([HOST])
    line = json.dumps({"url": f"http://{HOST}/", "status_code": 429}).encode() + b"\n"
    try:
        result, _tool = _run_tool(
            monkeypatch, tool="httpx", stdout=line, requests=1, timeout_ms=5_000, signals=[],
        )
        assert result["status"] == "success"
        assert asyncio.run(probe(None)) == "throttled"
        # Read after the attempt: friction, but no hold.
        assert worker.target_friction.held_seconds([HOST]) == 0.0
    finally:
        worker.target_friction.clear()


def _wire(method: str, path: str, status: int, **extra) -> dict:
    return {"method": method, "url": f"https://{HOST}{path}", "status_code": status, **extra}


def test_a_ban_and_a_retry_after_in_a_wire_log_are_friction():
    since = target_friction.current_sequence()
    served_then_banned = [
        _wire("GET", "/item?id=1", 200),
        _wire("GET", "/item?id=1'", 403),
        _wire("GET", "/item?id=1", 403),
        _wire("GET", "/item?id=1", 403),
    ]
    assert observe_tool_answers(f"https://{HOST}:443", served_then_banned) == "banned"
    assert target_friction.seen_since([HOST], since) == "banned"
    since = target_friction.current_sequence()
    retry_after = [_wire("GET", "/", 503, response_headers={"Retry-After": "20"})]
    assert observe_tool_answers(f"https://{HOST}:443", retry_after) == "throttled"
    assert target_friction.seen_since([HOST], since) == "throttled"


def test_a_finished_attempt_records_its_strongest_friction_once():
    """A ban, then 429s: the record is the ban, written once, not once per answer."""
    since = target_friction.current_sequence()
    answers = [
        _wire("GET", "/item?id=1", 200),
        _wire("GET", "/item?id=1", 403),
        _wire("GET", "/item?id=1", 403),
        *(_wire("GET", "/", 429) for _ in range(500)),
    ]
    assert observe_tool_answers(f"https://{HOST}:443", answers) == "banned"
    assert target_friction.seen_since([HOST], since) == "banned"
    assert target_friction.current_sequence() == since + 1


def test_refusals_of_payloads_and_other_accounts_in_a_wire_log_are_not_friction():
    """A WAF blocking each payload, an ownership check refusing another account, a slow 200:
    the target answered those requests; it did not ask for less traffic."""
    since = target_friction.current_sequence()
    answers = [
        _wire("GET", "/item?id=1", 200),
        *(_wire("GET", f"/item?id=1{payload}", 403) for payload in ("'", "\"", "<script>", "--")),
        _wire("GET", "/account/2", 200, request_headers={"Cookie": "sid=a"}),
        _wire("GET", "/account/2", 403, request_headers={"Cookie": "sid=b"}),
        _wire("GET", "/account/2", 403, request_headers={"Cookie": "sid=c"}),
        _wire("POST", "/login", 403, request_body="user=a"),
        _wire("POST", "/login", 403, request_body="user=b"),
        {"status": 200}, {"status": "403"}, {"status": None}, {"status": "n/a"},
    ]
    assert observe_tool_answers(f"https://{HOST}:443", answers) is None
    assert target_friction.seen_since([HOST], since) is None
