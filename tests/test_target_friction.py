"""The engine's own friction evidence switches a Scan's target lanes from parallel to serial.

Unit tests: in-memory TargetBackoff, a scripted pacing pool and the in-memory orchestrator
fixtures of test_scan_wave_concurrency (no database, no network, no tools).
"""
from __future__ import annotations

import asyncio

import pytest

from api.runtime import target_friction, target_pacing
from api.runtime.models import TargetBinding
from api.runtime.target_backoff import TargetBackoff
from api.scan.action_plan import ScanAction
from api.scan.orchestrator import ScanOrchestrator, TargetLanes
from tests.test_scan_wave_concurrency import _Backend, _Executor, _action, _plan

HOST = "shop.friction.example.test"
ORIGIN = f"http://{HOST}:80"


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture(autouse=True)
def _fresh_registry():
    target_friction.clear()
    yield
    target_friction.clear()


def _answer(backoff: TargetBackoff, status: int, target: str = "/", headers=None):
    return backoff.observe(ORIGIN, status, headers or {}, {"method": "GET", "target": target})


def test_a_429_and_a_waf_ban_are_friction_since_the_scan_began():
    started = target_friction.scan_probe([HOST])
    backoff = TargetBackoff(_Clock())
    assert asyncio.run(started(None)) is None
    assert _answer(backoff, 429) == "throttled"
    assert asyncio.run(started(None)) == "throttled"
    _answer(backoff, 200, "/served")
    _answer(backoff, 403, "/served")
    assert _answer(backoff, 403, "/served") == "banned"
    assert asyncio.run(started(None)) == "banned"
    # A Scan that began after the friction does not inherit it.
    assert asyncio.run(target_friction.scan_probe([HOST])(None)) is None
    # Another host is not this target.
    assert asyncio.run(target_friction.scan_probe(["other.example.test"], since=0)(None)) is None


def test_unanswered_requests_and_ordinary_refusals_are_not_friction():
    """A time-based payload keeping an endpoint busy, or authorization tests' 403s, are not
    the target asking for less traffic."""
    probe = target_friction.scan_probe([HOST])
    backoff = TargetBackoff(_Clock())
    for _ in range(10):
        backoff.observe_silence(ORIGIN)
    for index in range(10):
        _answer(backoff, 403, f"/admin/{index}")
        _answer(backoff, 404, f"/missing/{index}")
        _answer(backoff, 500, f"/error/{index}")
    assert backoff.remaining(ORIGIN) > 0  # the silence hold itself still applies
    assert asyncio.run(probe(None)) is None


def _rows(ok, bad=0, *, status=503):
    return ([{"status_code": 200, "elapsed_ms": 40, "error": None}] * ok
            + [{"status_code": status, "elapsed_ms": 40, "error": None}] * bad)


class _Pool:
    def __init__(self, rows):
        self.rows = rows

    def acquire(self):
        rows = self.rows

        class _Conn:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

            async def fetch(self, _sql, *args):
                return rows

            async def fetchval(self, _sql, *args):
                return None

            async def execute(self, _sql, *args):
                return None

        return _Conn()


def test_a_pacing_slowdown_is_friction_and_a_normal_decision_is_not():
    probe = target_friction.scan_probe([HOST])
    url = f"https://{HOST}/x"
    normal = asyncio.run(target_pacing.pace_attempt(
        _Pool(_rows(20)), "scan", url, wall_seconds=60))
    assert normal.state == "normal" and asyncio.run(probe(None)) is None
    slowed = asyncio.run(target_pacing.pace_attempt(
        _Pool(_rows(10, 10, status=429)), "scan", url, wall_seconds=60))
    assert slowed.state == "slowed"
    assert asyncio.run(probe(None)) == "pacing_slowed"


def test_binding_hosts_cover_the_canonical_host_and_every_origin():
    binding = TargetBinding(
        target_id="t", target_kind="web", canonical_host="App.Example.Test.",
        allowed_origins=("https://app.example.test", "http://api.example.test:8080"),
    )
    assert target_friction.binding_hosts(binding) == ("app.example.test", "api.example.test")
    assert target_friction.host_of("http://[::1]:8080") == "::1"
    assert target_friction.host_of("") is None


def test_the_registry_stays_bounded():
    for index in range(target_friction.MAX_HOSTS + 10):
        target_friction.note(f"http://h{index}.example.test", "throttled")
    assert len(target_friction._seen) == target_friction.MAX_HOSTS
    target_friction.note(ORIGIN, "not-a-kind")
    assert target_friction.seen_since([HOST], 0) is None


def test_a_429_seen_during_discovery_serializes_the_later_active_stage():
    """End to end in one process: the crawler's tunnel hears a 429, so the active and
    verification actions of the next wave run one at a time."""
    crawl = _action("discover.web_crawl", 0, binary="katana", stage="discover_surface")
    later = [
        _action(name, index + 1, binary=binary, stage=stage)
        for index, (name, binary, stage) in enumerate((
            ("active.templates.r01", "nuclei", "deterministic_active"),
            ("verify.xss.r01", "dalfox", "verify_candidates"),
            ("verify.sqli.r01", "sqlmap", "verify_candidates"),
            ("verify.exposure.r01", None, "verify_candidates"),
        ))
    ]
    later = [
        ScanAction(**{**{name: getattr(item, name) for name in (
            "action_id", "stage", "ordinal", "capability_name", "capability_args",
            "target_binding_digest", "input_binding_digest", "requested_budget", "placement",
            "required", "supporting", "output_schema", "admission_status", "reason_code",
        )}, "dependencies": (crawl.action_id,)})
        for item in later
    ]
    plan = _plan(crawl, *later)
    backoff = TargetBackoff(_Clock())

    class _Throttling(_Executor):
        async def execute(self, action, lease, heartbeat):
            if action.action_id == "discover.web_crawl":
                _answer(backoff, 429)
            return await super().execute(action, lease, heartbeat)

    executor = _Throttling()
    lanes = TargetLanes(target_friction.scan_probe([HOST]))

    async def scenario():
        result = await ScanOrchestrator(
            backend=_Backend(plan), executor=executor, max_workers=8, max_concurrency=8,
            target_lanes=lanes,
        ).run(plan)
        assert set(result.status_matrix.values()) == {"success"}

    asyncio.run(scenario())
    assert lanes.serialized_reason("a" * 64) == "throttled"
    assert executor.tracker["peak"] == 1


def test_without_friction_the_same_plan_keeps_its_parallel_wave():
    executor = _Executor()
    plan = _plan(*(
        _action(name, index, binary=binary, stage=stage)
        for index, (name, binary, stage) in enumerate((
            ("active.templates.r01", "nuclei", "deterministic_active"),
            ("verify.xss.r01", "dalfox", "verify_candidates"),
            ("verify.sqli.r01", "sqlmap", "verify_candidates"),
            ("verify.exposure.r01", None, "verify_candidates"),
        ))
    ))
    lanes = TargetLanes(target_friction.scan_probe([HOST]))

    async def scenario():
        await ScanOrchestrator(
            backend=_Backend(plan), executor=executor, max_workers=8, max_concurrency=8,
            target_lanes=lanes,
        ).run(plan)

    asyncio.run(scenario())
    assert lanes.serialized_reason("a" * 64) is None
    assert executor.tracker["peak"] == 4


def test_a_scan_started_right_after_a_record_never_inherits_it():
    """Records are ordered by sequence, not by clock: no tie can hand an earlier Scan's
    friction to the next one."""
    target_friction.note(ORIGIN, "throttled")
    later = target_friction.scan_probe([HOST])
    assert asyncio.run(later(None)) is None
    target_friction.note(ORIGIN, "banned")
    assert asyncio.run(later(None)) == "banned"
    assert target_friction.seen_since([HOST], target_friction.current_sequence()) is None


@pytest.mark.parametrize("address, origin", [
    ("2001:db8::1", "http://[2001:db8::1]:8080"),
    ("::1", "http://[::1]:80"),
    ("2001:db8::1", "http://2001:db8::1:80"),  # an unbracketed tunnel origin
])
def test_ipv6_friction_reaches_a_binding_with_a_bare_ipv6_host(address, origin):
    binding = TargetBinding(target_id="t", target_kind="web", canonical_host=address)
    probe = target_friction.scan_probe(target_friction.binding_hosts(binding))
    target_friction.note(origin, "throttled")
    assert asyncio.run(probe(None)) == "throttled"
    for value in (address, f"[{address}]", origin):
        assert target_friction.host_of(target_friction.host_of(value)) == target_friction.host_of(value)
