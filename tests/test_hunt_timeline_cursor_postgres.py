"""Hunt Timeline paging (``actions_limit`` with ``actions_offset`` or ``actions_after``) on real PostgreSQL.

The schema is db/init.sql plus the startup migrations; the Hunt starts through the actual FastAPI
app and its history is read through ``GET /hunts/{id}``. The action rows are fixture rows inserted
directly (a capability call would need a live target). Settled history has explicit timestamps.
Fresh actions use the production column default, the clock at insert.
"""
import asyncio
import uuid
from datetime import timedelta

from httpx import ASGITransport, AsyncClient

from tests.test_hunt_briefing_live_counts_postgres import (
    _fresh_connection,
    _start,
    _web_contract,
)
from tests.test_instruction_proposals_postgres import _prepared
from tests.test_target_asset_startup_postgres import startup_database

ORIGIN = 'https://app.timeline.test'


async def _settled_actions(conn, hunt, count):
    """Ordered history older than the five-minute floor, even with other transactions open."""
    start = await conn.fetchval("SELECT clock_timestamp() - interval '10 minutes'")
    actions = [uuid.uuid4() for _ in range(count)]
    await conn.executemany(
        """INSERT INTO hunt_actions(id,hunt_run_id,capability_name,status,started_at,timeline_at,completed_at)
           VALUES($1,$2,'http.request','completed',$3,$3,$3)""",
        [(action, hunt, start + timedelta(seconds=i)) for i, action in enumerate(actions)])
    return [str(action) for action in actions]


async def _fixture_action(conn, hunt):
    """Fixture: one completed action row of the Hunt, stamped by the column default at insert."""
    action = uuid.uuid4()
    await conn.execute(
        """INSERT INTO hunt_actions(id,hunt_run_id,capability_name,status,completed_at)
           VALUES($1,$2,'http.request','completed',NOW())""",
        action, hunt)
    return str(action)


async def _page(operator, hunt, limit, *, after=None, offset=None):
    params = {'actions_limit': limit}
    if after is not None:
        params['actions_after'] = after
    if offset is not None:
        params['actions_offset'] = offset
    response = await operator.get(f'/hunts/{hunt}', params=params)
    assert response.status_code == 200, response.text
    return response.json()


def _ids(page):
    return [item['action_id'] for item in page['actions']]


async def _hunt(conn, operator):
    target = await conn.fetchval('INSERT INTO targets(url) VALUES($1) RETURNING id', ORIGIN)
    hunt = (await _start(operator, _web_contract(target)))['hunt_id']
    existing = await conn.fetchval('SELECT count(*) FROM hunt_actions WHERE hunt_run_id=$1', uuid.UUID(hunt))
    assert existing == 0, 'the fixture Hunt starts without actions'
    return hunt


def test_cursor_pages_keep_order_without_duplicates_or_gaps_and_offset_still_pages(monkeypatch):
    async def run():
        async with startup_database() as conn:
            app_module = await _prepared(conn, monkeypatch)
            async with AsyncClient(transport=ASGITransport(app_module.app), base_url='http://operator') as operator:
                hunt = await _hunt(conn, operator)
                inserted = await _settled_actions(conn, hunt, 7)

                # Only a settled page can use its replay point as its forward cursor.
                after = None
                for offset in (0, 3, 6):
                    page = await _page(operator, hunt, 3, after=after)
                    expected = inserted[offset:offset + 3]
                    assert _ids(page) == expected, 'ledger order, every action once'
                    assert page['actions_total'] == 7
                    assert page['actions_has_more'] is (offset + 3 < 7)
                    after = page['actions_next_after']
                    assert after == expected[-1]
                end = await _page(operator, hunt, 3, after=after)
                assert _ids(end) == [] and end['actions_has_more'] is False
                assert end['actions_next_after'] is None

                # Older clients page by offset; the same order and totals.
                by_offset = []
                for offset in (0, 3, 6):
                    page = await _page(operator, hunt, 3, offset=offset)
                    assert page['actions_offset'] == offset and page['actions_total'] == 7
                    assert page['actions_has_more'] is (offset + 3 < 7)
                    by_offset += _ids(page)
                assert by_offset == inserted

                mixed = await operator.get(f'/hunts/{hunt}', params={
                    'actions_limit': 3, 'actions_offset': 3, 'actions_after': inserted[0]})
                assert mixed.status_code == 422, mixed.text
                unknown = await operator.get(f'/hunts/{hunt}', params={
                    'actions_limit': 3, 'actions_after': str(uuid.uuid4())})
                assert unknown.status_code == 404, unknown.text

    asyncio.run(run())


def test_forward_paging_and_replay_diverge_when_an_unrelated_transaction_is_open(monkeypatch):
    async def run():
        async with startup_database() as conn:
            app_module = await _prepared(conn, monkeypatch)
            async with AsyncClient(transport=ASGITransport(app_module.app), base_url='http://operator') as operator:
                hunt = await _hunt(conn, operator)
                inserted = await _settled_actions(conn, hunt, 1)
                async with _fresh_connection(conn) as other, other.transaction():
                    # Pin the horizon without touching Hunt. Only the first action is settled.
                    await other.fetchval('SELECT pg_current_xact_id()')
                    inserted += [await _fixture_action(conn, hunt) for _ in range(6)]
                    first = await _page(operator, hunt, 3)
                    assert _ids(first) == inserted[:3] and first['actions_has_more']
                    resume = first['actions_next_after']
                    assert resume == inserted[0]

                # A refresh must replay actions 2 and 3. Load more continues after action 3,
                # as readActionsAfter does in the UI, without losing the safe refresh point.
                assert _ids(await _page(operator, hunt, 3, after=resume)) == inserted[1:4]
                second = await _page(operator, hunt, 3, after=_ids(first)[-1])
                assert second['actions_has_more']
                third = await _page(operator, hunt, 3, after=_ids(second)[-1])
                assert not third['actions_has_more']
                assert _ids(first) + _ids(second) + _ids(third) == inserted

    asyncio.run(run())


def test_an_action_committed_after_a_later_one_was_served_is_returned_on_resume(monkeypatch):
    async def run():
        async with startup_database() as conn:
            app_module = await _prepared(conn, monkeypatch)
            async with AsyncClient(transport=ASGITransport(app_module.app), base_url='http://operator') as operator:
                hunt = await _hunt(conn, operator)
                first = await _settled_actions(conn, hunt, 2)
                async with _fresh_connection(conn) as lane:
                    # A parallel lane stamps its action first but has not committed it.
                    transaction = lane.transaction()
                    await transaction.start()
                    late = await _fixture_action(lane, hunt)
                    later = [await _fixture_action(conn, hunt) for _ in range(2)]
                    stamps = await lane.fetch(
                        'SELECT id::text, timeline_at FROM hunt_actions WHERE hunt_run_id=$1', uuid.UUID(hunt))
                    stamped = {row['id']: row['timeline_at'] for row in stamps}
                    assert stamped[late] < stamped[later[0]] < stamped[later[1]], 'the late row sorts before both'
                    # The open lane holds the horizon at its start, never more than five minutes back.
                    from hunt.run_service import HUNT_ACTION_SETTLED_HORIZON_QUERY
                    horizon, floor = await conn.fetchrow(
                        f"SELECT ({HUNT_ACTION_SETTLED_HORIZON_QUERY}), clock_timestamp() - interval '5 minutes'")
                    assert floor < horizon <= stamped[late]

                    page = await _page(operator, hunt, 2)
                    assert _ids(page) == first and page['actions_has_more'] is True
                    assert page['actions_next_after'] == first[-1]
                    page = await _page(operator, hunt, 2, after=page['actions_next_after'])
                    assert _ids(page) == later, 'the uncommitted row is not visible yet'
                    assert page['actions_has_more'] is False
                    # Both served rows are stamped after the open transaction began: unsettled, so
                    # the page names no resume point and the client keeps its own (the last settled
                    # row) instead of passing the late one.
                    assert page['actions_next_after'] is None
                    resume = first[-1]
                    await transaction.commit()

                # Resuming from the last served row would skip the late row for good.
                assert _ids(await _page(operator, hunt, 10, after=later[-1])) == []
                # Another transaction can still hold the horizon after the lane commits.
                # Establish settlement before the single read that must advance the cursor.
                async with asyncio.timeout(5):
                    while await conn.fetchval(HUNT_ACTION_SETTLED_HORIZON_QUERY) <= stamped[later[-1]]:
                        await asyncio.sleep(0.01)
                resumed = await _page(operator, hunt, 10, after=resume)
                assert _ids(resumed) == [late, *later], 'the late row in its place, re-read rows once each'
                assert resumed['actions_has_more'] is False
                assert resumed['actions_next_after'] == later[-1], 'resume advances through the settled tail'
                assert resumed['actions_total'] == 5

    asyncio.run(run())
