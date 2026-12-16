"""Unit fixture (no database): the ranked request's read deadline is separate from its inline
compute allowance, and a read still running at the read deadline is rolled back and served as
not ranked yet."""
from __future__ import annotations

import asyncio
import contextlib
import uuid

from api.exposure import service_rank


class _Conn:
    def __init__(self) -> None:
        self.rolled_back = 0

    @contextlib.asynccontextmanager
    async def _transaction(self):
        try:
            yield
        except BaseException:
            self.rolled_back += 1
            raise

    def transaction(self):
        return self._transaction()


def _targets(count: int) -> list[dict]:
    return [{"id": str(uuid.uuid4()), "kind": "web"} for _ in range(count)]


def _cached_reader(slow_chunks: set[int], delay: float):
    calls: list[int] = []

    async def read(conn, targets, statements, context, cache, **kwargs):
        index = len(calls)
        calls.append(index)
        if index in slow_chunks:
            await asyncio.sleep(delay)
        chunk = service_rank._Chunk(targets=targets, ids={}, scan_meta={}, device_rows={}, hunt_meta={},
                                    finding_rows={}, tokens={})
        chunk.fresh = {id(t): {"id": t["id"], "severity_counts": {}} for t in targets}
        return chunk

    return read, calls


def _warmer(monkeypatch, **kwargs):
    warmer = service_rank.RankWarmer(service_rank.RankCache(100), **kwargs)
    ensured: list[tuple] = []
    monkeypatch.setattr(warmer, "ensure", lambda *args, **kw: ensured.append(args))
    return warmer, ensured


def _rank(warmer, conn, targets):
    return asyncio.run(service_rank.rank_or_schedule(
        conn, None, targets, None, ("scope",), {}, None, {}, warmer=warmer))


def test_cached_chunks_are_read_after_the_inline_allowance_is_spent(monkeypatch):
    # Reading 3 chunks of cached summaries takes longer than the whole inline allowance; the
    # cached summaries are still served, none as "not ranked yet".
    read, calls = _cached_reader({0, 1, 2}, 0.05)
    monkeypatch.setattr(service_rank, "_read_chunk", read)
    warmer, ensured = _warmer(monkeypatch, inline_seconds=0.01, read_seconds=10)
    targets = _targets(service_rank.RANK_CHUNK * 2 + 10)
    summaries = _rank(warmer, _Conn(), targets)
    assert len(calls) == 3
    assert [s["id"] for s in summaries] == [t["id"] for t in targets]
    assert not ensured


def test_a_read_running_at_the_read_deadline_is_rolled_back_and_left_unranked(monkeypatch):
    read, calls = _cached_reader({1}, 5)
    monkeypatch.setattr(service_rank, "_read_chunk", read)
    warmer, ensured = _warmer(monkeypatch, read_seconds=0.2)
    conn = _Conn()
    targets = _targets(service_rank.RANK_CHUNK * 3)
    summaries = _rank(warmer, conn, targets)
    first = service_rank.RANK_CHUNK
    assert [s["id"] for s in summaries[:first]] == [t["id"] for t in targets[:first]]
    assert summaries[first:] == [None] * (len(targets) - first)
    assert len(calls) == 2 and conn.rolled_back == 1
    assert len(ensured) == 1


def test_deadline_fallback_keeps_validated_prefix(monkeypatch):
    targets = _targets(service_rank.RANK_CHUNK + 1)
    read, _ = _cached_reader({1}, 5)
    monkeypatch.setattr(service_rank, "_read_chunk", read)
    warmer, ensured = _warmer(monkeypatch, read_seconds=0.2)
    context = service_rank._context({}, {}, None, None)
    key = service_rank._scope_base_signature(("scope",), context, targets)
    old = [{"id": t["id"], "severity_counts": {"low": 1}} for t in targets]
    warmer._publish_stale(key, old)
    result = _rank(warmer, _Conn(), targets)
    assert result[-1] == old[-1]
    assert all(row["severity_counts"] == {} for row in result[:-1])
    assert len(ensured) == 1


def test_known_cache_miss_is_not_a_read_timeout(monkeypatch):
    targets = _targets(service_rank.RANK_CHUNK + 1)
    warmer, ensured = _warmer(monkeypatch, inline_targets=0)
    context = service_rank._context({}, {}, None, None)
    key = service_rank._scope_base_signature(("scope",), context, targets)
    warmer._publish_stale(key, [{"severity_counts": {"low": 1}} for _ in targets])

    async def miss(conn, rows, *args, **kwargs):
        return service_rank._Chunk(targets=rows, ids={}, scan_meta={}, device_rows={}, hunt_meta={},
                                   finding_rows={}, tokens={}, misses=rows.copy())

    monkeypatch.setattr(service_rank, "_read_chunk", miss)
    assert _rank(warmer, _Conn(), targets) == [None] * len(targets)
    assert len(ensured) == 1


def test_background_pass_publishes_only_a_stable_scope(monkeypatch):
    targets = _targets(service_rank.RANK_CHUNK + 1)
    read, calls = _cached_reader(set(), 0)
    monkeypatch.setattr(service_rank, "_read_chunk", read)

    class Connection(_Conn):
        revision = 1

        def transaction(self, **kwargs):
            return self._transaction()

        async def execute(self, statement):
            assert statement == "SET LOCAL jit = off"

        async def fetchrow(self, sql):
            return {"t_max": self.revision}

        @contextlib.asynccontextmanager
        async def acquire(self):
            yield self

    async def sources(conn):
        return {}

    async def rows(conn):
        return targets

    monkeypatch.setattr(service_rank, "load_intel_sources", sources)
    conn = Connection()
    warmer = service_rank.RankWarmer(service_rank.RankCache(1000))

    async def warm():
        await warmer.ensure(conn, (("scope",), None, None), rows, {}, None)

    asyncio.run(warm())
    assert len(calls) == 2
    result = _rank(warmer, conn, targets)
    assert [item["id"] for item in result] == [t["id"] for t in targets]
    assert len(calls) == 2
    conn.revision += 1
    _rank(warmer, conn, targets)
    assert len(calls) == 4

    async def changing(*args, **kwargs):
        conn.revision += 1
        return await read(*args, **kwargs)

    monkeypatch.setattr(service_rank, "_read_chunk", changing)
    warmer._scope_rank_cache.clear()
    asyncio.run(warm())
    assert not warmer._scope_rank_cache


def test_inline_compute_cannot_hold_the_request_past_deadline(monkeypatch):
    async def miss(conn, targets, *args, **kwargs):
        chunk = service_rank._Chunk(targets=targets, ids={}, scan_meta={}, device_rows={}, hunt_meta={},
                                    finding_rows={}, tokens={})
        chunk.misses = targets.copy()
        return chunk

    async def stall(*args, **kwargs):
        await asyncio.sleep(5)

    monkeypatch.setattr(service_rank, "_read_chunk", miss)
    monkeypatch.setattr(service_rank, "_compute_chunk", stall)
    warmer, ensured = _warmer(monkeypatch, inline_seconds=0.05)
    conn = _Conn()
    assert _rank(warmer, conn, _targets(1)) == [None]
    assert conn.rolled_back == 1 and len(ensured) == 1
