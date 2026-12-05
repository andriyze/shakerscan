"""Regression tests for Phase 2 unified traffic control (friction Redis sync & pacing baseline cache)."""
from __future__ import annotations

import asyncio

from api.runtime import target_friction, target_pacing


def test_target_friction_shares_live_holds_across_workers_via_redis():
    class _FakeRedis:
        def __init__(self) -> None:
            self.holds: dict[str, tuple[int, str]] = {}

        def eval(self, _script: str, _numkeys: int, key: str, ms_str: str, kind: str) -> int:
            req = int(ms_str)
            cur = self.holds.get(key, (0, ""))[0]
            if cur < req:
                self.holds[key] = (req, kind)
                return req
            return cur

        def pttl(self, key: str) -> int:
            return self.holds.get(key, (-2, ""))[0]

    fake = _FakeRedis()
    target_friction.clear()
    target_friction.clear_shared_redis()
    try:
        target_friction.share_redis(fake)
        # Worker A observes a WAF ban
        target_friction.note("https://fr-waf.example.test:443", "banned", hold_seconds=25.0)
        assert fake.holds["target_friction:hold:fr-waf.example.test"][0] == 25_000

        # Simulate Worker B: clear process-local state while keeping shared Redis
        target_friction.clear()
        held = target_friction.held_seconds(["fr-waf.example.test"])
        assert 24.0 <= held <= 25.0
    finally:
        target_friction.clear()
        target_friction.clear_shared_redis()


def test_target_friction_survives_redis_errors():
    class _BrokenRedis:
        def eval(self, *_args, **_kwargs):
            raise RuntimeError("redis down")

        def pttl(self, *_args, **_kwargs):
            raise RuntimeError("redis down")

    target_friction.clear()
    target_friction.clear_shared_redis()
    try:
        target_friction.share_redis(_BrokenRedis())
        target_friction.note("https://app.example.test", "throttled", hold_seconds=12.0)
        assert target_friction.held_seconds(["app.example.test"]) > 0.0
    finally:
        target_friction.clear()
        target_friction.clear_shared_redis()


def test_target_pacing_caches_baseline_once_full_window_is_observed():
    class _FakeConn:
        def __init__(self) -> None:
            self.fetch_calls = 0
            self.baseline_calls = 0

        async def fetch(self, _sql: str, *_args):
            self.fetch_calls += 1
            return [
                {"status_code": 200, "elapsed_ms": 50.0, "error": None}
                for _ in range(target_pacing.BASELINE_ROWS)
            ]

        async def fetchval(self, _sql: str, *_args):
            self.baseline_calls += 1
            return 50.0

    target_pacing.clear_baseline_cache()
    try:
        conn = _FakeConn()
        d1 = asyncio.run(target_pacing.origin_pacing(conn, "scan-1", "https://app.example.test/a"))
        d2 = asyncio.run(target_pacing.origin_pacing(conn, "scan-1", "https://app.example.test/b"))
        assert d1.state == "normal" and d2.state == "normal"
        assert conn.fetch_calls == 2
        # Baseline SQL ran only once for this (scan_id, origin) once BASELINE_ROWS clean samples existed.
        assert conn.baseline_calls == 1
    finally:
        target_pacing.clear_baseline_cache()
