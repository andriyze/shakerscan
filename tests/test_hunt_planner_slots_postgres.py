"""Planner slots against real PostgreSQL: two planners drive one Hunt without taking each other's leads.

The actual app, startup migrations, Hunt admission, the capability route and the Hunt query route.
A slot is attribution and lead-claim ownership, never authority (docs/hunt-parallel-planners-rfc.md).
"""
import asyncio
from uuid import UUID

from httpx import ASGITransport, AsyncClient

from tests.test_hunt_activity_postgres import _settle
from tests.test_interpretations_postgres import _hunt, _web_target
from tests.test_instruction_proposals_postgres import Hunt, _prepared
from tests.test_target_asset_startup_postgres import startup_database

SLOT = 'X-ShakerScan-Planner-Slot'


class Slot(Hunt):
    """The same Hunt, driven by one planner slot (the header the MCP server sends)."""

    def __init__(self, client, hunt_id, slot):
        super().__init__(client, hunt_id)
        self.slot = slot

    async def call(self, name, values):
        self.calls += 1
        return await self.client.post(
            f'/hunts/{self.id}/capabilities/{name}', headers={SLOT: self.slot},
            json={'idempotency_key': f'slot-{self.slot}-{self.calls:03d}', 'input': values})

    async def query(self, kind, **filters):
        response = await self.client.post(f'/hunts/{self.id}/query', headers={SLOT: self.slot},
                                          json={'kind': kind, 'filter': filters})
        assert response.status_code == 200, response.text
        return response.json()


def _detail(response):
    return response.json()['detail']


async def _version(conn, lead):
    return await conn.fetchval('SELECT version FROM hypotheses WHERE id=$1', UUID(str(lead)))


def test_two_slots_of_one_hunt_claim_separately_and_their_actions_are_attributed(monkeypatch):
    async def run():
        async with startup_database() as conn:
            app_module = await _prepared(conn, monkeypatch)
            target = await _web_target(conn, 'https://app.slots.test')
            async with AsyncClient(transport=ASGITransport(app_module.app), base_url='http://operator') as operator:
                lead_planner = (await _hunt(operator, target)).hunt
                s1 = Slot(operator, lead_planner.id, 's1')
                s2 = Slot(operator, lead_planner.id, 's2')

                # The lead proposes a lead; it is the Hunt's, whichever slot wrote it.
                lead = (await lead_planner.ok('hypothesis.propose', {
                    'family': 'bola', 'title': 'Order read may ignore the owner',
                    'dedupe_dimensions': {'method': 'GET', 'route': '/api/orders/{id}'}}))['result']['hypothesis']

                # s1 claims it under its own owner; the Hunt holds it, s1's slot holds it.
                claimed = (await s1.ok('hypothesis.claim', {
                    'hypothesis_id': lead['id'], 'expected_version': await _version(conn, lead['id'])}))['result']
                claim = claimed['hypothesis']['claim']
                assert claim['held_by_this_hunt'] is True and claim['held_by_this_slot'] is True
                assert claim['slot'] == 's1' and claim['owner'] == f"hunt:{lead_planner.id}"
                assert await conn.fetchval('SELECT claim_owner FROM hypotheses WHERE id=$1',
                                           UUID(lead['id'])) == f"hunt:{lead_planner.id}/s1"

                # A sibling slot of the same Hunt is refused the claim and cannot move the lead.
                version = await _version(conn, lead['id'])
                taken = await s2.call('hypothesis.claim', {'hypothesis_id': lead['id'], 'expected_version': version})
                assert taken.status_code == 409 and _detail(taken)['error'] == 'hypothesis_not_claimable', taken.text
                moved = await s2.call('hypothesis.transition', {
                    'hypothesis_id': lead['id'], 'expected_version': version, 'to': 'blocked',
                    'reason_code': 'missing_prerequisite'})
                assert moved.status_code == 409 and _detail(moved)['error'] == 'hypothesis_not_claimed_by_caller'
                # ...nor can the lead planner, which is a slot like any other.
                by_lead = await lead_planner.call('hypothesis.transition', {
                    'hypothesis_id': lead['id'], 'expected_version': version, 'to': 'blocked',
                    'reason_code': 'missing_prerequisite'})
                assert by_lead.status_code == 409, by_lead.text

                # The holder moves it, and s2's frontier ranks it as another holder's work.
                await s1.ok('hypothesis.transition', {
                    'hypothesis_id': lead['id'], 'expected_version': version, 'to': 'testing',
                    'reason_code': 'testing_started', 'falsifier': 'Read order 1 as user_b',
                    'expected_signal': '200 with user_a data'})
                frontier = (await s2.query('hypotheses'))
                assert frontier['rows'], frontier

                # Every capability call is attributed to the slot that made it; the lead's stay NULL.
                slots = {row['planner_slot'] or 'lead': row['n'] for row in await conn.fetch(
                    """SELECT planner_slot, count(*) AS n FROM hunt_actions WHERE hunt_run_id=$1
                       GROUP BY planner_slot""", UUID(lead_planner.id))}
                assert slots['s1'] == 2 and slots['lead'] >= 1, slots

                # query kind=slots reports each slot's actions and live claims.
                report = await s2.query('slots')
                by_slot = {item['slot']: item for item in report['slots']}
                assert report['slots'][0]['slot'] == 'lead'
                assert by_slot['s1']['leads_held'] == 1 and by_slot['s2']['leads_held'] == 0
                assert by_slot['s1']['actions'] == {'completed': 2}
                assert by_slot.get('s2', {}).get('action_count', 0) == slots.get('s2', 0)
                assert sum(item['action_count'] for item in report['slots']) == sum(slots.values())

                # Activity filtered by slot reports only that slot's settled actions, and each lead
                # says whether the asking slot holds it.
                cursor = (await s1.query('activity', planner_slot='s1'))['cursor']
                # Fixture rows: a settled action of s1 and one of the lead.
                mine = await _settle(conn, lead_planner)
                await conn.execute("UPDATE hunt_actions SET planner_slot='s1' WHERE id=$1", UUID(mine))
                other = await _settle(conn, lead_planner)
                await s1.ok('hypothesis.transition', {
                    'hypothesis_id': lead['id'], 'expected_version': await _version(conn, lead['id']),
                    'to': 'blocked', 'reason_code': 'missing_prerequisite'})
                woke = await s1.query('activity', planner_slot='s1', after=cursor)
                ids = [item['action_id'] for item in woke['actions']]
                assert mine in ids and other not in ids
                # blocked keeps the claim: the lead moved, and s1 still holds it.
                assert [(item['hypothesis_id'], item['held_by_this_hunt'], item['held_by_this_slot'])
                        for item in woke['leads']] == [(lead['id'], True, True)]
                everything = await lead_planner_query(operator, lead_planner.id, after=cursor)
                assert {mine, other} <= {item['action_id'] for item in everything['actions']}

                # A malformed or reserved slot name is refused before anything runs.
                for bad in ('engine', 'no good'):
                    refused = await operator.post(f'/hunts/{lead_planner.id}/query', headers={SLOT: bad},
                                                  json={'kind': 'slots'})
                    assert refused.status_code == 422 and _detail(refused)['error'] == 'invalid_planner_slot'

                # s1 releases it; s2 takes it; ending the Hunt gives back every slot's claims.
                await s1.ok('hypothesis.transition', {
                    'hypothesis_id': lead['id'], 'expected_version': await _version(conn, lead['id']),
                    'to': 'open', 'reason_code': 'released'})
                again = (await s2.ok('hypothesis.claim', {
                    'hypothesis_id': lead['id'], 'expected_version': await _version(conn, lead['id'])}))['result']
                assert again['hypothesis']['claim']['slot'] == 's2'
                finished = await operator.post(f'/hunts/{lead_planner.id}/finish',
                                               json={'summary': 'Done', 'next_actions': []})
                assert finished.status_code == 200, finished.text
                assert await conn.fetchval('SELECT claim_owner FROM hypotheses WHERE id=$1', UUID(lead['id'])) is None
    asyncio.run(run())


async def lead_planner_query(operator, hunt_id, **filters):
    response = await operator.post(f'/hunts/{hunt_id}/query', json={'kind': 'activity', 'filter': filters})
    assert response.status_code == 200, response.text
    return response.json()
