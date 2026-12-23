"""query kind=activity against real PostgreSQL: a planner waits for a change instead of polling.

The actual app, startup migrations, Hunt admission, the capability route and the Hunt query route.
Actions inserted directly are fixture rows: the ledger record of something that settled.
"""
import asyncio
import json
import os
import time
from datetime import datetime, timezone
from uuid import UUID, uuid4

import pytest
from httpx import ASGITransport, AsyncClient

from api.hunt.activity import ActivityQueryError, decode_cursor, encode_cursor, parse_filters
from tests.test_interpretations_postgres import _hunt, _web_target
from tests.test_instruction_proposals_postgres import _prepared
from tests.test_target_asset_startup_postgres import startup_database


async def _settle(conn, hunt, status='completed', capability='http.request'):
    """Fixture: an action of this Hunt settling now, as the action ledger records it."""
    action = uuid4()
    await conn.execute("""INSERT INTO hunt_actions(id,hunt_run_id,capability_name,status,completed_at)
        VALUES($1,$2,$3,$4,clock_timestamp())""", action, UUID(hunt.id), capability, status)
    return str(action)


def test_a_cursor_round_trips_and_only_the_servers_own_is_accepted():
    after, seen = decode_cursor(encode_cursor(decode_cursor(encode_cursor(
        __import__('datetime').datetime(2026, 11, 17, tzinfo=__import__('datetime').timezone.utc), ['a:1']))[0], ['a:1', 'l:2:3']))
    assert after.isoformat() == '2026-11-17T00:00:00+00:00' and seen == frozenset({'a:1', 'l:2:3'})
    for bad in ('', 'not-a-cursor', 'e30', 7, 'x' * 9000):
        with pytest.raises(ActivityQueryError):
            decode_cursor(bad)
    for filters in ({'since': 'x'}, {'wait_seconds': 16}, {'wait_seconds': True}, {'after': 'nope'}):
        with pytest.raises(ActivityQueryError):
            parse_filters(filters)
    assert parse_filters({}) == (None, 0, None)
    markers = [f"{i:032x}" for i in range(150)]
    now = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
    snapshot = "100000:100201:" + ",".join(str(x) for x in range(100000, 100200))
    cursor = encode_cursor(now, markers, baseline=(now, snapshot))
    assert decode_cursor(cursor) == (now, frozenset(markers))
    # A wait without after waits from now; agents asked for it first and were refused.
    assert parse_filters({'wait_seconds': 5}) == (None, 5, None)


@pytest.mark.parametrize("snapshot", [
    "10:20:15,12", "10:20:12,12", "4294967296:4294967300:", "10:4294967297:",
    "10:4294967300:4294967298", "2:20:", "10:20:20", "10:18446744073709551616:",
])
def test_invalid_snapshot_rejected_before_query(snapshot):
    now = datetime.now(timezone.utc)
    with pytest.raises(ActivityQueryError):
        parse_filters({"after": encode_cursor(now, [], baseline=(now, snapshot))})


def test_activity_visibility_across_xid_wraparound():
    from api.hunt.activity import _after_snapshot

    async def run():
        async with startup_database() as conn:
            sql = f"SELECT {_after_snapshot('$1')} FROM (SELECT $2::text::xid AS xmin) AS fixture"
            for snapshot, xid, expected in [
                ("6442450947:6442450950:", "2", False),
                ("6442450947:6442450950:", "1", False),
                ("6442450947:6442450950:", "0", False),
                ("6442450947:6442450950:", "3", True),
                (None, "2", True),
                ("4294967299:4294967310:", "100", True),
                ("4294967299:4294967310:", "5", False),
                ("4294967299:4294967310:4294967301", "5", True),
                ("4294967299:4294967310:", "4294967295", False),
                ("4294967290:4294967295:", "3", True),
                ("4294967290:4294967310:4294967294", "4294967294", True),
                (None, "5", True),
            ]:
                assert await conn.fetchval(sql, snapshot, xid) is expected, (snapshot, xid)

    asyncio.run(run())


def test_a_hunt_waits_for_its_actions_and_its_targets_leads_and_hears_each_change_once(monkeypatch):
    async def run():
        async with startup_database() as conn:
            app_module = await _prepared(conn, monkeypatch)
            target = await _web_target(conn, 'https://app.activity.test')
            other = await _web_target(conn, 'https://other.activity.test')
            async with AsyncClient(transport=ASGITransport(app_module.app), base_url='http://operator') as operator:
                hunt = (await _hunt(operator, target)).hunt
                peer = (await _hunt(operator, target)).hunt
                stranger = (await _hunt(operator, other)).hunt

                async def activity(asker=hunt, **filters):
                    response = await operator.post(f'/hunts/{asker.id}/query',
                                                   json={'kind': 'activity', 'filter': filters})
                    assert response.status_code == 200, response.text
                    return response.json()

                # An entire pre-subscription burst, including tied timestamps,
                # belongs to the baseline even when it exceeds one page.
                await conn.execute("""INSERT INTO hunt_actions(id,hunt_run_id,capability_name,status,completed_at)
                    SELECT gen_random_uuid(),$1,'http.request','completed',statement_timestamp()
                    FROM generate_series(1, 130)""", UUID(hunt.id))
                start = await activity()
                assert start['changed'] is False and start['actions'] == [] and start['waited'] is False
                cursor = start['cursor']

                # Nothing happens: the wait is honoured and returns unchanged.
                began = time.monotonic()
                quiet = await activity(after=cursor, wait_seconds=1)
                assert quiet['changed'] is False and quiet['waited'] is True and time.monotonic() - began >= 0.9

                # This Hunt's action settles, a peer moves a lead on the shared target, and unrelated
                # things happen elsewhere. Only the first two reach this Hunt.
                mine = await _settle(conn, hunt, status='failed', capability='xss.verify')
                await _settle(conn, peer)
                await _settle(conn, stranger)
                lead = (await peer.ok('hypothesis.propose', {
                    'family': 'bola', 'title': 'A title that must not travel in activity',
                    'dedupe_dimensions': {'route': '/api/orders/{id}'}}))['result']['hypothesis']
                await stranger.ok('hypothesis.propose', {
                    'family': 'sqli', 'title': 'Elsewhere', 'dedupe_dimensions': {'route': '/x'}})
                began = time.monotonic()
                woke = await activity(after=cursor, wait_seconds=15)
                assert woke['changed'] is True and time.monotonic() - began < 5
                assert [(item['action_id'], item['capability'], item['status']) for item in woke['actions']] == [
                    (mine, 'xss.verify', 'failed')]
                assert [(item['hypothesis_id'], item['status'], item['held_by_this_hunt']) for item in woke['leads']] == [
                    (lead['id'], 'open', False)]
                # Ids and states only.
                assert 'must not travel' not in json.dumps(woke) and '/api/orders' not in json.dumps(woke)

                # The same change is not reported twice, even though the cursor overlaps in time.
                again = await activity(after=woke['cursor'])
                assert again['changed'] is False and again['actions'] == [] and again['leads'] == []

                # A later move of the same lead is a new change; holding it is visible.
                await hunt.ok('hypothesis.claim', {'hypothesis_id': lead['id'], 'expected_version': lead['version']})
                moved = await activity(after=again['cursor'], wait_seconds=10)
                assert [(item['hypothesis_id'], item['status'], item['held_by_this_hunt']) for item in moved['leads']] == [
                    (lead['id'], 'claimed', True)]
                # The capability call that claimed it settled too, and is this Hunt's own action.
                assert [item['capability'] for item in moved['actions']] == ['hypothesis.claim']

                # Waiting without a cursor waits from now and hands back a cursor.
                began = time.monotonic()
                fresh = await activity(wait_seconds=1)
                assert fresh['waited'] is True and fresh['changed'] is False and fresh['cursor']
                assert time.monotonic() - began >= 0.9

                # ...and hears what happens during it: an action settling one second in. The app runs
                # on this test's single connection, so the concurrent writer uses its own (as a worker
                # would): two operations on one asyncpg connection at once fail intermittently.
                import os
                import asyncpg
                writer = await asyncpg.connect(os.environ['TARGET_ASSET_TEST_DATABASE_URL'],
                                               database=await conn.fetchval('SELECT current_database()'))

                async def settle_later():
                    await asyncio.sleep(1)
                    return await _settle(writer, hunt, capability='sqli.verify')
                try:
                    waited, later = await asyncio.gather(activity(wait_seconds=10), settle_later())
                finally:
                    await writer.close()
                assert waited['changed'] is True
                assert [item['action_id'] for item in waited['actions']] == [later]
                for bad in ({'after': 'not-a-cursor'}, {'since': 'release'}):
                    refused = await operator.post(f'/hunts/{hunt.id}/query', json={'kind': 'activity', 'filter': bad})
                    assert refused.status_code == 422, (bad, refused.text)
    asyncio.run(run())


def test_same_timestamp_page_boundary_preserves_every_action(monkeypatch):
    from api.hunt.activity import activity_since

    async def run():
        async with startup_database() as conn:
            app = await _prepared(conn, monkeypatch)
            target = await _web_target(conn, 'https://tied.activity.test')
            async with AsyncClient(transport=ASGITransport(app=app.app), base_url='http://operator') as client:
                hunt = (await _hunt(client, target)).hunt
                record = {"id": hunt.id}
                before = await conn.fetchval("SELECT clock_timestamp() - interval '1 minute'")
                ids = sorted(uuid4() for _ in range(101))
                await conn.execute("""INSERT INTO hunt_actions(id,hunt_run_id,capability_name,status,completed_at)
                    SELECT id, $1, 'http.request', 'completed', statement_timestamp() - interval '10 seconds'
                    FROM unnest($2::uuid[]) AS rows(id)""", UUID(hunt.id), ids)
                page = {"cursor": encode_cursor(before, [])}
                url = f"/hunts/{hunt.id}/query"

                async def filtered(action_id):
                    return await client.post(url, json={"kind": "activity", "filter": {
                        "after": page["cursor"], "action_id": action_id}})

                assert (await filtered("invalid")).status_code == 422
                scoped = await filtered(str(ids[-1]))
                assert scoped.status_code == 200, scoped.text
                assert [a["action_id"] for a in scoped.json()["actions"]] == [str(ids[-1])]
                assert not scoped.json()["more"]
                assert not (await filtered(str(uuid4()))).json()["actions"]
                received = []
                for index in range(3):
                    page = await activity_since(conn, record, page["cursor"])
                    assert page["more_feeds"] == (["actions"] if index < 2 else [])
                    received.extend(row["action_id"] for row in page["actions"])
                assert received == list(map(str, ids))
                assert not page["more"]
                assert not (await activity_since(conn, record, page["cursor"]))["actions"]
    asyncio.run(run())


@pytest.mark.parametrize("already_open", [False, True])
def test_a_transaction_that_commits_behind_a_burst_is_still_reported(monkeypatch, already_open):
    from api.hunt.activity import activity_since
    asyncpg = pytest.importorskip('asyncpg')
    insert = """INSERT INTO hunt_actions(id,hunt_run_id,capability_name,status,completed_at)
        VALUES($1,$2,'http.request','completed',NOW())"""

    async def run():
        async with startup_database() as conn:
            app = await _prepared(conn, monkeypatch)
            target = await _web_target(conn, 'https://late.activity.test')
            async with AsyncClient(transport=ASGITransport(app=app.app), base_url='http://operator') as client:
                hunt = (await _hunt(client, target)).hunt
            record = {"id": hunt.id}
            page = None if already_open else await activity_since(conn, record, None)
            other = await asyncpg.connect(os.environ['TARGET_ASSET_TEST_DATABASE_URL'],
                                          database=await conn.fetchval('SELECT current_database()'))
            try:
                late, received = uuid4(), []
                async with other.transaction():
                    await other.execute(insert, late, UUID(hunt.id))
                    page = page or await activity_since(conn, record, None)
                    for _ in range(60):
                        await conn.execute(insert, uuid4(), UUID(hunt.id))
                    scoped = await activity_since(conn, record, page["cursor"], action_id=late)
                    assert not scoped["actions"] and not scoped["more"]
                    for _ in range(3):
                        page = await activity_since(conn, record, page["cursor"])
                        received.extend(row["action_id"] for row in page["actions"])
                    assert received and str(late) not in received
                scoped = await activity_since(conn, record, scoped["cursor"], action_id=late)
                assert [row["action_id"] for row in scoped["actions"]] == [str(late)]
                page = await activity_since(conn, record, page["cursor"])
                assert str(late) in {row["action_id"] for row in page["actions"]}
            finally:
                await other.close()
    asyncio.run(run())


def test_activity_says_an_exhausted_hunt_ended_only_once_it_is_finished(monkeypatch):
    async def run():
        async with startup_database() as conn:
            app = await _prepared(conn, monkeypatch)
            target = await _web_target(conn, 'https://exhausted.activity.test')
            async with AsyncClient(transport=ASGITransport(app=app.app), base_url='http://operator') as client:
                hunt = (await _hunt(client, target)).hunt
                await conn.execute("UPDATE hunt_runs SET status='budget_exhausted' WHERE id=$1", UUID(hunt.id))

                async def state():
                    response = await client.post(f'/hunts/{hunt.id}/query', json={'kind': 'activity', 'filter': {}})
                    assert response.status_code == 200, response.text
                    body = response.json()
                    return body['hunt_status'], body['hunt_finished']

                assert await state() == ('budget_exhausted', False)
                finished = await client.post(f'/hunts/{hunt.id}/finish', json={
                    'summary': 'Budget exhausted', 'force': True, 'force_reason': 'activity end state fixture'})
                assert finished.status_code == 200, finished.text
                assert await state() == ('budget_exhausted', True)
    asyncio.run(run())
