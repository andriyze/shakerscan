import asyncio

import pytest

from api.exposure import router
from api.finding_routes.list_query import FindingFilters, SqlParams
from api.operations.dashboard_data import KeyedSingleFlightCache


@pytest.mark.asyncio
async def test_changes_share_only_identical_unfiltered_windows(monkeypatch):
    calls = []
    pool = object()
    monkeypatch.setattr(router, "_pool", lambda: pool)
    monkeypatch.setattr(router, "_overview", KeyedSingleFlightCache(ttl=lambda: 15, cancel_on_disconnect=True))

    async def read(*args):
        calls.append(args)
        await asyncio.sleep(0)
        return {"total_changes": len(calls)}

    monkeypatch.setattr(router, "_read_changes", read)
    first, second = await asyncio.gather(router.exposure_changes(), router.exposure_changes())
    assert first == second and len(calls) == 1
    await router.exposure_changes(days=30)
    await router.exposure_changes(examples=0)
    for _ in range(2):
        await router.exposure_changes(root_domain="example.test")
    assert len(calls) == 5


@pytest.mark.asyncio
async def test_changes_cache_distinguishes_anchors_in_the_same_minute(monkeypatch):
    pool = object()
    calls = []
    monkeypatch.setattr(router, "_pool", lambda: pool)
    monkeypatch.setattr(router, "_overview", KeyedSingleFlightCache(ttl=lambda: 15))

    async def read(pool, anchor, *args):
        calls.append(anchor)
        return {"since": anchor.isoformat()}

    monkeypatch.setattr(router, "_read_changes", read)
    for second in ("55", "03", "55"):
        since = f"2026-12-17T12:00:{second}+00:00"
        assert await router.exposure_changes(since=since) == {"since": since}
    assert len(calls) == 2


@pytest.mark.asyncio
async def test_cancelled_read_releases_database_work_and_waiter_retries():
    cache = KeyedSingleFlightCache(ttl=lambda: 15, cancel_on_disconnect=True)
    started, released = asyncio.Event(), asyncio.Event()

    async def slow():
        started.set()
        try:
            await asyncio.Future()
        finally:
            released.set()

    async def retry():
        assert released.is_set()
        return 42

    task = asyncio.create_task(cache.get("overview", slow))
    await started.wait()
    waiter = asyncio.create_task(cache.get("overview", retry))
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert await asyncio.wait_for(waiter, 1) == 42


def test_active_priority_predicate_is_visible_to_generic_plans():
    params = SqlParams()
    assert "f.status = 'active'" in FindingFilters(status="active").clauses(params)
    assert params.values == []
    assert "f.status = $1" in FindingFilters(status="resolved").clauses(params)
    assert params.values == ["resolved"]


@pytest.mark.asyncio
async def test_changes_since_shares_equivalent_timestamps(monkeypatch):
    calls = []
    pool = object()
    monkeypatch.setattr(router, "_pool", lambda: pool)
    monkeypatch.setattr(router, "_overview", KeyedSingleFlightCache(ttl=lambda: 15, cancel_on_disconnect=True))

    async def read(*args):
        calls.append(args)
        await asyncio.sleep(0)
        return {"total_changes": len(calls)}

    monkeypatch.setattr(router, "_read_changes", read)
    a, b = await asyncio.gather(
        router.exposure_changes(since="2026-12-17T01:28:10Z"),
        router.exposure_changes(since="2026-12-17T01:28:10+00:00"),
    )
    assert a == b and len(calls) == 1
    await router.exposure_changes(since="2026-12-17T01:29:05Z")
    assert len(calls) == 2


def test_finding_list_strips_retired_suffix_and_heavy_slots_cover_fuzzers():
    from api.finding_routes.list_query import ROW_EXTRA_COLUMNS
    from api.runtime.heavy_slots import HEAVY_SCANNER_TOOLS

    assert "#retired=" in ROW_EXTRA_COLUMNS["target_url"]
    assert {"nuclei", "dalfox", "sqlmap"}.issubset(HEAVY_SCANNER_TOOLS)
