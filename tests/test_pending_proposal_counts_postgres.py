"""Pending-review counts and the browser review link, against real PostgreSQL.

The actual FastAPI app, startup migrations, Hunt admission and finish, and the target and proposal
routes. Completed Hunt actions and the operator's own proposals are inserted as labelled fixtures;
nothing reaches a target.
"""
import asyncio
import json

from httpx import ASGITransport, AsyncClient

from tests.test_hunt_recording_postgres import _finished_hunt
from tests.test_instruction_proposals_postgres import _prepared
from tests.test_target_asset_startup_postgres import startup_database


async def _instruction_proposal(conn, target, status='pending'):
    """Labelled fixture: an operator's instruction proposal in the given state."""
    await conn.execute("""INSERT INTO target_instruction_proposals(target_id,base_revision,title,methodology,
        methodology_sha256,reason,proposed_by,status) VALUES($1,0,'Target instructions','Inspect /admin.',$2,
        'The admin path answers.','operator:fixture',$3)""", target, 'a' * 64, status)


def test_listings_count_pending_reviews_and_finish_links_to_the_browser_review(monkeypatch):
    async def scenario():
        async with startup_database() as conn:
            app = await _prepared(conn, monkeypatch)
            host = await conn.fetchval("INSERT INTO targets(url) VALUES('host://counts.fixture.test') RETURNING id")
            web = await conn.fetchval("INSERT INTO targets(url) VALUES('https://web.counts.fixture.test') RETURNING id")
            quiet = await conn.fetchval("INSERT INTO targets(url) VALUES('https://quiet.counts.fixture.test') RETURNING id")
            async with AsyncClient(transport=ASGITransport(app.app), base_url='http://operator') as client:
                empty = (await client.get('/instruction-proposals')).json()
                assert (empty['total'], empty['pending_count'], empty['by_kind']) == (
                    0, 0, {'instructions': 0, 'saved_action': 0})

                # A finish files the retained-checks proposal and names where a browser reviews it.
                _hunt, outcome = await _finished_hunt(client, conn, host, [
                    {'method': 'GET', 'path': '/health', 'origin': 'https://counts.fixture.test'},
                    {'capability': 'web.crawl', 'origin': 'https://counts.fixture.test'}])
                assert outcome['status'] == 'proposed', outcome
                assert outcome['review'] == 'shakerscan knowledge review'
                assert outcome['review_url'] == f'/targets/{host}/asset#pending-proposals'
                # Finishing wrote no saved action: the proposal waits for the operator.
                assert (await client.get(f'/targets/{host}/actions')).json()['actions'] == []

                await _instruction_proposal(conn, web)
                await _instruction_proposal(conn, web)
                await _instruction_proposal(conn, web, status='rejected')

                listed = (await client.get('/instruction-proposals', params={'limit': 1})).json()
                # The counts cover the whole scope, not the page.
                assert listed['count'] == 1 and listed['has_more'] is True
                assert listed['total'] == 3 and listed['pending_count'] == 3
                assert listed['by_kind'] == {'instructions': 2, 'saved_action': 1}
                decided = (await client.get('/instruction-proposals', params={'status': 'rejected'})).json()
                assert decided['count'] == decided['total'] == 1 and decided['pending_count'] == 3
                actions_only = (await client.get('/instruction-proposals', params={'kind': 'saved_action'})).json()
                assert actions_only['total'] == 1 and actions_only['by_kind']['instructions'] == 2

                scoped = (await client.get(f'/targets/{host}/instruction-proposals')).json()
                assert scoped['total'] == scoped['pending_count'] == 1
                assert scoped['by_kind'] == {'instructions': 0, 'saved_action': 1}
                [retained] = scoped['proposals']
                assert retained['proposed_by'] == 'hunt:retained-checks' and retained['status'] == 'pending'
                web_scoped = (await client.get(f'/targets/{web}/instruction-proposals')).json()
                assert web_scoped['pending_count'] == 2 and web_scoped['by_kind']['saved_action'] == 0

                assert (await client.get(f'/targets/{host}')).json()['pending_proposals_count'] == 1
                assert (await client.get(f'/targets/{web}')).json()['pending_proposals_count'] == 2
                assert (await client.get(f'/targets/{quiet}')).json()['pending_proposals_count'] == 0
                rows = {row['id']: row for row in (await client.get('/targets')).json()['targets']}
                assert rows[str(web)]['pending_proposals_count'] == 2
                assert rows[str(quiet)]['pending_proposals_count'] == 0

                # Rejecting is the operator's decision; the counts follow it.
                rejected = await client.post(
                    f"/targets/{host}/instruction-proposals/{retained['id']}/reject", json={})
                assert rejected.status_code == 200, rejected.text
                after = (await client.get('/instruction-proposals')).json()
                assert after['pending_count'] == 2 and after['by_kind'] == {'instructions': 2, 'saved_action': 0}
                assert (await client.get(f'/targets/{host}')).json()['pending_proposals_count'] == 0
                assert json.loads(await conn.fetchval(
                    "SELECT count(*)::text FROM target_instruction_proposals WHERE status='rejected'")) == 2
    asyncio.run(scenario())
