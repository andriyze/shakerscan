"""Regression tests for Phase 1 runtime & scalability fixes."""
from __future__ import annotations

import threading
import types

from api.runtime import heavy_slots, redis_pool, target_friction
from api.scan.action_authority_guard import ScanAuthorityGuard


def test_get_pooled_redis_reuses_client_and_respects_monkeypatch():
    redis_pool.clear_redis_pools()
    try:
        a = redis_pool.get_pooled_redis(
            "redis://localhost:6379/0", decode_responses=True, socket_timeout=10,
        )
        b = redis_pool.get_pooled_redis(
            "redis://localhost:6379/0", decode_responses=True, socket_timeout=10,
        )
        c = redis_pool.get_pooled_redis(
            "redis://localhost:6379/0", decode_responses=False, socket_timeout=10,
        )
        assert a is b
        assert a is not c
        assert a.connection_pool is b.connection_pool

        calls: list[tuple[str, dict]] = []
        fake_mod = types.SimpleNamespace(
            from_url=lambda url, **kw: (calls.append((url, kw)) or {"fake": url})
        )
        d = redis_pool.get_pooled_redis(
            "redis://localhost:6379/0", decode_responses=True, redis_module=fake_mod,
        )
        assert d == {"fake": "redis://localhost:6379/0"}
        assert len(calls) == 1
    finally:
        redis_pool.clear_redis_pools()


def test_target_friction_is_thread_safe():
    target_friction.clear()
    errors: list[BaseException] = []

    def writer(worker_idx: int) -> None:
        try:
            for i in range(200):
                target_friction.note(
                    f"https://host-{worker_idx}-{i % 25}.example.com",
                    "throttled",
                    hold_seconds=5.0,
                )
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    def reader() -> None:
        try:
            for i in range(200):
                seq = target_friction.current_sequence()
                target_friction.seen_since([f"host-0-{i % 25}.example.com"], max(0, seq - 5))
                target_friction.held_seconds([f"host-1-{i % 25}.example.com"])
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    threads = [
        threading.Thread(target=writer, args=(0,)),
        threading.Thread(target=writer, args=(1,)),
        threading.Thread(target=reader),
        threading.Thread(target=reader),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    target_friction.clear()


def test_heavy_slots_optional_host_id_namespace(monkeypatch):
    class _FakeRedis:
        def __init__(self) -> None:
            self.keys: dict[str, str] = {}

        def set(self, key: str, value: str, *, nx: bool = False, ex: int = 60) -> bool:
            if nx and key in self.keys:
                return False
            self.keys[key] = value
            return True

    monkeypatch.delenv(heavy_slots.HOST_ID_ENV, raising=False)
    r = _FakeRedis()
    slot_default = heavy_slots.HeavyScannerSlot(r, "nuclei", slots=2)
    assert slot_default._try_take(60)
    assert slot_default._key == "heavy_scanner_slot:0"

    monkeypatch.setenv(heavy_slots.HOST_ID_ENV, "node-east-2")
    slot_scoped = heavy_slots.HeavyScannerSlot(r, "nuclei", slots=2)
    assert slot_scoped._try_take(60)
    assert slot_scoped._key == "heavy_scanner_slot:node-east-2:0"


def test_scan_authority_guard_defaults_preserve_live_revocation_sla():
    guard = ScanAuthorityGuard(
        pool=None,
        target_binding=None,
        scope_receipt_id=None,
        approval_receipt_id=None,
    )
    assert guard.poll_seconds == 2.0
    assert guard.unverified_after_seconds == 10.0
