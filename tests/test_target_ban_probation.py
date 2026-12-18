"""A WAF ban's hold does not simply run out: one probe decides whether the ban is over.

Unit tests: TargetBackoff with a fake clock and a scripted prober, a virtual-time model of a
target that bans a client after blocked requests, and the pinned tunnel's probe against a local
loopback HTTP listener on an ephemeral port (no other network).
"""
from __future__ import annotations

import asyncio
import heapq
import itertools
import random

import pytest

from api.runtime import target_backoff, target_friction
from api.runtime.target_backoff import (
    BAN_BASE_SECONDS,
    BAN_PROBE_HOLD_SECONDS,
    PROBE_WAIT_SECONDS,
    RECENT_BAN_STREAK,
    TargetBackoff,
)

HOST = "shop.ban.example.test"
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


def _get(backoff: TargetBackoff, status: int, target: str = "/"):
    return backoff.observe(ORIGIN, status, {}, {"method": "GET", "target": target})


def _banned(backoff: TargetBackoff) -> None:
    _get(backoff, 200, "/")
    _get(backoff, 200, "/item?id=1")
    _get(backoff, 403, "/item?id=1")
    assert _get(backoff, 403, "/item?id=1") == "banned"


class _Prober:
    def __init__(self, answers: list[int]) -> None:
        self.answers = list(answers)
        self.targets: list[str] = []

    async def __call__(self, target: str):
        self.targets.append(target)
        return self.answers.pop(0), {}


async def _probe_round(backoff: TargetBackoff) -> float:
    """What a waiter sees once the hold ended: the probe goes out and is answered."""
    left = backoff.remaining(ORIGIN)
    for _ in range(5):
        await asyncio.sleep(0)
    return left


def test_a_ban_that_persists_uses_bounded_probation_holds_until_a_probe_is_served():
    clock = _Clock()
    backoff = TargetBackoff(clock)
    prober = _Prober([403, 403, 403, 403, 200])

    async def scenario():
        backoff.register_prober(ORIGIN, prober)
        _banned(backoff)
        holds = [backoff.remaining(ORIGIN)]
        for _ in range(5):
            clock.now += backoff.remaining(ORIGIN)
            # Nothing is released while the probe is out.
            assert await _probe_round(backoff) == PROBE_WAIT_SECONDS
            holds.append(backoff.remaining(ORIGIN))
        return holds

    holds = asyncio.run(scenario())
    assert holds == [*BAN_PROBE_HOLD_SECONDS, 60.0, 60.0, 0.0]
    # One probe per hold, each a replay of the lightest request the target served.
    assert prober.targets == ["/"] * 5
    assert backoff.probes_sent == 5


def test_a_recovered_ban_learns_its_duration_and_confirms_subsequent_streaks():
    """Repeated 120 s WAF bans learn the 120 s duration instead of escalating into 240-300 s holds,
    and blocked payloads after recovery that do not actually ban cause zero pause."""
    clock = _Clock()
    backoff = TargetBackoff(clock)
    # Ban 1: 30s (403), 60s (403), 120s (200 -> learned 120s).
    # Streak 1 (not actually banned): instant confirm probe returns 200 -> zero hold.
    # Streak 2 (real ban): instant confirm probe returns 403 -> holds learned 120s -> probe 200.
    prober = _Prober([403, 403, 200, 200, 403, 200])

    async def scenario():
        backoff.register_prober(ORIGIN, prober)
        _banned(backoff)
        first_ban_holds = [backoff.remaining(ORIGIN)]
        for _ in range(3):
            clock.now += backoff.remaining(ORIGIN)
            assert await _probe_round(backoff) == PROBE_WAIT_SECONDS
            first_ban_holds.append(backoff.remaining(ORIGIN))
        # Four blocked payloads that did NOT ban: instant probe gets 200 -> zero hold.
        clock.now += 10.0
        for index in range(RECENT_BAN_STREAK):
            _get(backoff, 403, f"/item?id=1'{index}")
        for _ in range(5):
            await asyncio.sleep(0)
        false_alarm_hold = backoff.remaining(ORIGIN)
        # Four 403s during a real ban: instant probe gets 403 -> holds learned 120 s -> probe 200.
        clock.now += 5.0
        for index in range(RECENT_BAN_STREAK):
            _get(backoff, 403, f"/item?id=2'{index}")
        for _ in range(5):
            await asyncio.sleep(0)
        second_ban_hold = backoff.remaining(ORIGIN)
        clock.now += second_ban_hold
        assert await _probe_round(backoff) == PROBE_WAIT_SECONDS
        after_second = backoff.remaining(ORIGIN)
        return first_ban_holds, false_alarm_hold, second_ban_hold, after_second

    first_ban_holds, false_alarm_hold, second_ban_hold, after_second = asyncio.run(scenario())
    assert first_ban_holds == [30.0, 30.0, 60.0, 0.0]
    assert false_alarm_hold == 0.0
    assert second_ban_hold == pytest.approx(120.0)
    assert after_second == 0.0


def test_the_scans_lanes_and_paused_tools_wait_for_the_probe(monkeypatch):
    """target_friction sees the probation as a hold: the lanes and paused tools stay held
    until the probe is served, and not a moment longer."""
    clock = _Clock()
    monkeypatch.setattr(target_friction, "_clock", clock)
    backoff = TargetBackoff(clock)
    monkeypatch.setattr(target_friction, "_hold_sources", [backoff.held_for_host])
    prober = _Prober([403, 200])

    async def scenario():
        backoff.register_prober(ORIGIN, prober)
        _banned(backoff)
        assert target_friction.held_seconds([HOST]) == pytest.approx(BAN_BASE_SECONDS)
        clock.now += BAN_BASE_SECONDS
        # The record ran out, the probation did not: the lanes ask and the probe goes out.
        assert target_friction.held_seconds([HOST]) == PROBE_WAIT_SECONDS
        for _ in range(5):
            await asyncio.sleep(0)
        assert target_friction.held_seconds([HOST]) == pytest.approx(BAN_PROBE_HOLD_SECONDS[1])
        clock.now += BAN_PROBE_HOLD_SECONDS[1]
        assert target_friction.held_seconds([HOST]) == PROBE_WAIT_SECONDS
        for _ in range(5):
            await asyncio.sleep(0)
        assert target_friction.held_seconds([HOST]) == 0.0

    asyncio.run(scenario())


def test_without_a_prober_the_first_answer_after_the_hold_decides():
    clock = _Clock()
    backoff = TargetBackoff(clock)
    _banned(backoff)
    clock.now += BAN_BASE_SECONDS
    assert backoff.remaining(ORIGIN) == 0.0
    assert _get(backoff, 403, "/never-seen") == "banned"
    assert backoff.remaining(ORIGIN) == pytest.approx(60.0)
    clock.now += 60.0
    assert _get(backoff, 200, "/search?q=hat") is None
    assert _get(backoff, 403, "/other") is None  # served since: one refusal is that request's


def test_after_a_ban_a_run_of_refusals_is_the_ban_again_and_interleaved_answers_are_not():
    clock = _Clock()
    backoff = TargetBackoff(clock)
    _banned(backoff)
    clock.now += BAN_BASE_SECONDS
    assert _get(backoff, 200, "/search?q=hat") is None  # served: the ban was over
    for index in range(RECENT_BAN_STREAK - 1):
        assert _get(backoff, 403, f"/item?id=1'{index}") is None
    assert _get(backoff, 404, "/missing") is None
    for index in range(RECENT_BAN_STREAK - 1):
        assert _get(backoff, 403, f"/item?id=2'{index}") is None
    assert _get(backoff, 403, "/item?id=3'") == "banned"
    assert backoff.remaining(ORIGIN) == pytest.approx(60.0)


def test_a_target_never_banned_is_never_judged_by_a_run_of_refusals():
    """A WAF that blocks payloads (or an authorization wall) answers 403 many times in a row:
    without a ban it is that request's answer, and the target keeps its full rate."""
    backoff = TargetBackoff(_Clock())
    _get(backoff, 200, "/")
    for index in range(10 * RECENT_BAN_STREAK):
        assert _get(backoff, 403, f"/item?id=1'{index}") is None
    assert backoff.remaining(ORIGIN) == 0.0


def test_a_429s_retry_after_still_just_runs_out():
    clock = _Clock()
    backoff = TargetBackoff(clock)
    prober = _Prober([])

    async def scenario():
        backoff.register_prober(ORIGIN, prober)
        _get(backoff, 200, "/")
        assert backoff.observe(ORIGIN, 429, {b"retry-after": b"30"}, {"method": "GET", "target": "/"}) == "throttled"
        clock.now += 30
        return await _probe_round(backoff)

    assert asyncio.run(scenario()) == 0.0
    assert prober.targets == []


# -- a target that bans, modelled in virtual time ------------------------------------------------

_PAGES = ("/", "/search?q=hat", "/item?id=1", "/login")


class _BanningTarget:
    """Blocks attack payloads with 403; 30 blocks ban the client for 120 s, and every later
    block bans it again. A ban answers every request with 403."""

    def __init__(self) -> None:
        self.now = 0.0
        self.blocked = 0
        self.banned_until = -1.0
        self.sent = self.while_banned = self.payloads = 0

    def answer(self, target: str, payload: bool) -> int:
        self.sent += 1
        if self.now < self.banned_until:
            self.while_banned += 1
            return 403
        if payload:
            self.payloads += 1
            self.blocked += 1
            if self.blocked >= 30:
                self.banned_until = self.now + 120
            return 403
        return 200 if target in _PAGES else 404


def _simulate(clients: int, seconds: float, *, probe: bool = True) -> _BanningTarget:
    world = _BanningTarget()
    backoff = TargetBackoff(lambda: world.now)
    queue: list = []
    order = itertools.count()

    async def main():
        loop = asyncio.get_running_loop()

        async def sleep(delay: float) -> None:
            future = loop.create_future()
            heapq.heappush(queue, (world.now + max(delay, 1e-6), next(order), future))
            await future

        if probe:
            async def prober(target: str):
                return world.answer(target, False), {}

            backoff.register_prober(ORIGIN, prober)

        async def client(index: int) -> None:
            rnd = random.Random(index)
            for page in _PAGES:
                await backoff.wait(ORIGIN, sleep)
                _get(backoff, world.answer(page, False), page)
                await sleep(0.1)
            for n in itertools.count():
                await backoff.wait(ORIGIN, sleep)
                roll = rnd.random()
                if roll < 0.25:
                    target, payload = rnd.choice(_PAGES), False
                elif roll < 0.65:
                    target, payload = f"/p{index}-{n}", False
                else:
                    target, payload = f"/item?id=1'{index}-{n}", True
                _get(backoff, world.answer(target, payload), target)
                await sleep(0.1)

        tasks = [asyncio.ensure_future(client(index)) for index in range(clients)]
        for _ in range(5):
            await asyncio.sleep(0)
        while queue:
            when, _seq, future = heapq.heappop(queue)
            if when > seconds:
                break
            world.now = when
            future.set_result(None)
            for _ in range(5):
                await asyncio.sleep(0)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    asyncio.run(main())
    return world


@pytest.mark.parametrize("clients", [1, 4])
def test_a_target_that_bans_gets_almost_nothing_while_banned(clients):
    """30 minutes against a target that bans again on every blocked request, one sender (a
    serial Scan) and four in parallel. The previous rules (a 30 s hold, then a ban seen again
    only by two refused replays of other served requests) sent thousands of requests into the
    ban in this model; the probe and the escalating hold send a few dozen."""
    world = _simulate(clients, 1800)
    assert world.while_banned <= 80
    assert world.payloads >= 30  # it still tests the target between bans


def test_the_probe_is_what_keeps_the_scan_out_of_a_ban():
    """The probe and the refusal run are both needed: without a prober the first answer after
    each hold decides, which this model still keeps well below the previous rules."""
    assert _simulate(4, 1800, probe=False).while_banned <= 120


# -- the tunnel's probe ----------------------------------------------------------------------------


def test_the_tunnel_sends_one_anonymous_labelled_get_and_reads_its_status():
    import pinned_socks_proxy

    received: list[bytes] = []

    async def scenario():
        async def handle(reader, writer):
            received.append(await reader.readuntil(b"\r\n\r\n"))
            writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nRetry-After: 7\r\n\r\n")
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            proxy = pinned_socks_proxy.PinnedSocksProxy(
                hostname="shop.ban.example.test", pinned_address="127.0.0.1", port=port, scheme="http",
            )
            origin = proxy.paced_origin
            await proxy.start()
            assert origin in pinned_socks_proxy.BACKOFF._probers
            answer = await proxy.ban_probe("/search?q=hat")
            assert await proxy.ban_probe("/x\r\nInjected: 1") is None
            await proxy.close()
            assert origin not in pinned_socks_proxy.BACKOFF._probers
            return answer, proxy.ban_probes
        finally:
            server.close()
            await server.wait_closed()

    (status, headers), probes = asyncio.run(scenario())
    assert status == 403 and headers[b"retry-after"] == b"7"
    assert probes == 1
    request = received[0].decode("latin-1")
    assert request.startswith("GET /search?q=hat HTTP/1.1\r\n")
    assert "\r\nHost: shop.ban.example.test:" in request
    assert "cookie" not in request.lower() and "authorization" not in request.lower()


def test_an_https_tunnel_registers_no_prober():
    import pinned_socks_proxy

    async def scenario():
        proxy = pinned_socks_proxy.PinnedSocksProxy(
            hostname="shop.ban.example.test", pinned_address="127.0.0.1", port=443, scheme="https",
        )
        await proxy.start()
        try:
            return proxy.paced_origin in pinned_socks_proxy.BACKOFF._probers
        finally:
            await proxy.close()

    assert asyncio.run(scenario()) is False


def test_a_ban_proven_on_root_still_probes_root_on_probation():
    """When `/` is the only anonymous GET served and its own 403 replays prove the ban,
    pruning `replays_refused` from `known_good` must not disable probation probing."""
    clock = _Clock()
    backoff = TargetBackoff(clock)
    prober = _Prober([403, 200])

    async def scenario():
        backoff.register_prober(ORIGIN, prober)
        _get(backoff, 200, "/")
        _get(backoff, 403, "/")
        assert _get(backoff, 403, "/") == "banned"
        clock.now += BAN_BASE_SECONDS
        assert await _probe_round(backoff) == PROBE_WAIT_SECONDS
        assert backoff.remaining(ORIGIN) == pytest.approx(BAN_PROBE_HOLD_SECONDS[1])
        clock.now += BAN_PROBE_HOLD_SECONDS[1]
        assert await _probe_round(backoff) == PROBE_WAIT_SECONDS
        return backoff.remaining(ORIGIN)

    assert asyncio.run(scenario()) == 0.0
    assert prober.targets == ["/", "/"]
    assert backoff.probes_sent == 2


def test_the_shared_backoff_feeds_target_frictions_hold():
    assert target_backoff.BACKOFF.held_for_host in target_friction._hold_sources


def test_stealth_pinned_socks_proxy_keeps_browser_headers_on_detached_ban_probe():
    """ban_probe runs from a detached backoff timer outside bound_run(); stealth mode captured
    at proxy creation must still send a browser UA and zero X-ShakerScan-* headers."""
    import pinned_socks_proxy
    ta = pinned_socks_proxy._traffic_attribution
    assert ta is not None

    received: list[bytes] = []

    async def handle(reader, writer):
        received.append(await reader.readuntil(b"\r\n\r\n"))
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    async def scenario():
        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = int(server.sockets[0].getsockname()[1])
        try:
            with ta.bound_run("hunt", "00000000-0000-0000-0000-000000000123", enabled=False):
                proxy = pinned_socks_proxy.PinnedSocksProxy(
                    hostname="stealth.ban.example.test", pinned_address="127.0.0.1", port=port, scheme="http",
                )
            # Now OUTSIDE bound_run(), simulating a detached backoff probation timer:
            answer = await proxy.ban_probe("/")
            return answer
        finally:
            server.close()
            await server.wait_closed()

    status, _headers = asyncio.run(scenario())
    assert status == 200
    raw = received[0].decode("latin-1")
    assert "x-shakerscan" not in raw.lower()
    assert "Mozilla/5.0 (compatible)" not in raw
    assert "Chrome/131.0.0.0" in raw
    assert "Sec-Fetch-Mode: navigate" in raw
