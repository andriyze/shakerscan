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


def test_the_lead_slices_a_sub_planner_and_admission_holds_it_to_its_slice(monkeypatch):
    async def run():
        async with startup_database() as conn:
            app_module = await _prepared(conn, monkeypatch)
            target = await _web_target(conn, 'https://app.slices.test')
            async with AsyncClient(transport=ASGITransport(app_module.app), base_url='http://operator') as operator:
                started = await _hunt(operator, target)
                lead_planner = started.hunt
                s1 = Slot(operator, lead_planner.id, 's1')
                path = f'/hunts/{lead_planner.id}/planner-slots/s1/slice'
                budget = await conn.fetchval('SELECT budget_json FROM hunt_runs WHERE id=$1', UUID(lead_planner.id))
                hunt_calls = __import__('json').loads(budget)['max_capability_calls']

                # Only the lead sets a slice; a slice cannot pass the Hunt's budget or name the lead.
                refused = await operator.put(path, headers={SLOT: 's1'}, json={'limits': {'agent_actions': 2}})
                assert refused.status_code == 403 and _detail(refused)['error'] == 'planner_slot_not_lead'
                too_big = await operator.put(path, json={'limits': {'agent_actions': hunt_calls + 1}})
                assert too_big.status_code == 422 and _detail(too_big)['error'] == 'invalid_slice'
                lead_slice = await operator.put(f'/hunts/{lead_planner.id}/planner-slots/lead/slice',
                                                json={'limits': {'agent_actions': 1}})
                assert lead_slice.status_code == 422
                set_ = await operator.put(path, json={'limits': {'agent_actions': 2}, 'expected_revision': 0})
                assert set_.status_code == 200, set_.text
                assert set_.json()['revision'] == 1 and set_.json()['authority_granted'] is False
                stale = await operator.put(path, json={'limits': {'agent_actions': 3}, 'expected_revision': 0})
                assert stale.status_code == 409 and _detail(stale)['error'] == 'slice_revision_conflict'
                # Two slices together stay within the Hunt's ceiling.
                over = await operator.put(f'/hunts/{lead_planner.id}/planner-slots/s2/slice',
                                          json={'limits': {'agent_actions': hunt_calls - 1}})
                assert over.status_code == 422, over.text

                # s1 spends its slice; its next call is refused, reserving and recording nothing.
                for index in range(2):
                    await s1.ok('hypothesis.propose', {
                        'family': 'bola', 'title': f'Lead {index}',
                        'dedupe_dimensions': {'route': f'/api/things/{index}'}})
                before = await conn.fetchval('SELECT count(*) FROM hunt_actions WHERE hunt_run_id=$1',
                                             UUID(lead_planner.id))
                spent = await s1.call('hypothesis.propose', {
                    'family': 'bola', 'title': 'Lead 2', 'dedupe_dimensions': {'route': '/api/things/2'}})
                assert spent.status_code == 409, spent.text
                detail = _detail(spent)
                assert detail['reason_code'] == 'planner_slot_slice_exhausted' and detail['planner_slot'] == 's1'
                assert detail['slice_shortages']['agent_actions'] == {'limit': 2, 'used': 2, 'charge': 1}
                assert await conn.fetchval('SELECT count(*) FROM hunt_actions WHERE hunt_run_id=$1',
                                           UUID(lead_planner.id)) == before

                # The lead and other slots still work within the Hunt's budget.
                await lead_planner.ok('hypothesis.propose', {
                    'family': 'bola', 'title': 'Lead from the lead', 'dedupe_dimensions': {'route': '/api/l'}})
                await Slot(operator, lead_planner.id, 's3').ok('hypothesis.propose', {
                    'family': 'bola', 'title': 'Lead from s3', 'dedupe_dimensions': {'route': '/api/s3'}})

                # The slots report shows the slice; widening it lets s1 go on with the same key.
                report = {item['slot']: item for item in (await s1.query('slots'))['slots']}
                assert report['s1']['slice'] == {'agent_actions': {'limit': 2, 'used': 2, 'remaining': 0}}
                widened = await operator.put(path, json={'limits': {'agent_actions': 3}, 'expected_revision': 1})
                assert widened.status_code == 200 and widened.json()['used'] == {'agent_actions': 2}
                s1.calls -= 1  # the refused call recorded nothing: send it again under its key
                await s1.ok('hypothesis.propose', {
                    'family': 'bola', 'title': 'Lead 2', 'dedupe_dimensions': {'route': '/api/things/2'}})

                # Removing the slice leaves s1 bound by the Hunt's budget alone.
                removed = await operator.delete(path)
                assert removed.status_code == 200 and removed.json()['removed'] is True
                assert 'slice' not in {item['slot']: item for item in (await s1.query('slots'))['slots']}['s1']
    asyncio.run(run())


def test_hunt_wide_decisions_stay_with_the_lead_and_a_closed_slot_gives_its_leads_back(monkeypatch):
    """Review of PR #833: a sub-planner cannot end, cancel or resume the Hunt, or open a budget raise;
    closing its slot frees its leads at once and admits nothing more from it."""
    import json

    async def run():
        async with startup_database() as conn:
            app_module = await _prepared(conn, monkeypatch)
            target = await _web_target(conn, 'https://app.slot-close.test')
            async with AsyncClient(transport=ASGITransport(app_module.app), base_url='http://operator') as operator:
                lead_planner = (await _hunt(operator, target)).hunt
                hunt = UUID(lead_planner.id)
                s1 = Slot(operator, lead_planner.id, 's1')
                s2 = Slot(operator, lead_planner.id, 's2')

                # Hunt-wide lifecycle calls are the lead's: a sub-planner is refused and nothing moves.
                for route, body in (('finish', {'summary': 'my lead is done', 'next_actions': []}),
                                    ('cancel', None), ('resume', None)):
                    refused = await operator.post(f'/hunts/{lead_planner.id}/{route}', headers={SLOT: 's1'},
                                                  json=body)
                    assert refused.status_code == 403, (route, refused.text)
                    assert _detail(refused)['error'] == 'planner_slot_not_lead'
                    assert _detail(refused)['planner_slot'] == 's1'
                assert await conn.fetchval('SELECT status FROM hunt_runs WHERE id=$1', hunt) == 'active'

                # skip_if_attempted: the same capability and input under another key, from another slot,
                # is refused naming the first action, and records nothing.
                values = {'family': 'bola', 'title': 'Order read may ignore the owner',
                          'dedupe_dimensions': {'method': 'GET', 'route': '/api/orders/{id}'}}
                first = await lead_planner.ok('hypothesis.propose', values)
                lead = first['result']['hypothesis']
                before = await conn.fetchval('SELECT count(*) FROM hunt_actions WHERE hunt_run_id=$1', hunt)
                duplicate = await operator.post(
                    f'/hunts/{lead_planner.id}/capabilities/hypothesis.propose', headers={SLOT: 's2'},
                    json={'idempotency_key': 'slot-s2-duplicate', 'input': values, 'skip_if_attempted': True})
                assert duplicate.status_code == 409, duplicate.text
                assert _detail(duplicate)['reason_code'] == 'attempt_already_made'
                assert _detail(duplicate)['duplicate_planner_slot'] == 'lead'
                assert _detail(duplicate)['duplicate_of_action_id'] == first['action_id']
                assert await conn.fetchval('SELECT count(*) FROM hunt_actions WHERE hunt_run_id=$1', hunt) == before

                # s1 claims the lead, then stops answering; the lead closes s1.
                await s1.ok('hypothesis.claim', {'hypothesis_id': lead['id'],
                                                 'expected_version': await _version(conn, lead['id'])})
                await s1.ok('hypothesis.transition', {
                    'hypothesis_id': lead['id'], 'expected_version': await _version(conn, lead['id']),
                    'to': 'testing', 'reason_code': 'testing_started', 'falsifier': 'Read order 1 as user_b',
                    'expected_signal': '200 with user_a data'})
                close = f'/hunts/{lead_planner.id}/planner-slots/s1/close'
                by_slot = await operator.post(close, headers={SLOT: 's2'})
                assert by_slot.status_code == 403 and _detail(by_slot)['error'] == 'planner_slot_not_lead'
                closed = await operator.post(close)
                assert closed.status_code == 200, closed.text
                assert closed.json()['leads_released'] == 1 and closed.json()['authority_granted'] is False
                row = await conn.fetchrow('SELECT status, claim_owner FROM hypotheses WHERE id=$1', UUID(lead['id']))
                assert (row['status'], row['claim_owner']) == ('open', None)
                again = await operator.post(close)
                assert again.status_code == 200 and again.json()['closed_at'] == closed.json()['closed_at']
                assert again.json()['leads_released'] == 0

                # The closed slot admits nothing (nothing recorded); its slice cannot be reopened.
                before = await conn.fetchval('SELECT count(*) FROM hunt_actions WHERE hunt_run_id=$1', hunt)
                late = await s1.call('hypothesis.propose', {
                    'family': 'bola', 'title': 'Late', 'dedupe_dimensions': {'route': '/api/late'}})
                assert late.status_code == 409 and _detail(late)['reason_code'] == 'planner_slot_closed', late.text
                assert await conn.fetchval('SELECT count(*) FROM hunt_actions WHERE hunt_run_id=$1', hunt) == before
                reopen = await operator.put(f'/hunts/{lead_planner.id}/planner-slots/s1/slice',
                                            json={'limits': {'agent_actions': 5}})
                assert reopen.status_code == 409 and _detail(reopen)['error'] == 'planner_slot_closed'
                # Another slot takes the freed lead at once, not after s1's claim lease.
                taken = (await s2.ok('hypothesis.claim', {
                    'hypothesis_id': lead['id'], 'expected_version': await _version(conn, lead['id'])}))['result']
                assert taken['hypothesis']['claim']['slot'] == 's2'
                report = {item['slot']: item for item in (await s2.query('slots'))['slots']}
                assert report['s1']['closed_at'] == closed.json()['closed_at']
                assert (await s2.query('slots'))['target_pressure']['level'] == 'none'

                # A budget raise: s2 may not open one; the lead's call opens it; s2 then waits on it.
                budget = json.loads(await conn.fetchval('SELECT budget_json FROM hunt_runs WHERE id=$1', hunt))
                used = json.loads(await conn.fetchval('SELECT budget_used_json FROM hunt_runs WHERE id=$1', hunt))
                budget['max_capability_calls'] = int(used['agent_actions'])
                await conn.execute('UPDATE hunt_runs SET budget_json=$2::jsonb WHERE id=$1', hunt, json.dumps(budget))
                proposal = {'family': 'bola', 'title': 'Over budget', 'dedupe_dimensions': {'route': '/api/over'}}
                sub = await s2.call('hypothesis.propose', proposal)
                assert sub.status_code == 403, sub.text
                assert _detail(sub)['reason_code'] == 'planner_slot_not_lead' and _detail(sub)['planner_slot'] == 's2'
                assert await conn.fetchval(
                    'SELECT count(*) FROM hunt_permission_requests WHERE hunt_run_id=$1', hunt) == 0
                asked = await lead_planner.call('hypothesis.propose', proposal)
                assert asked.status_code == 409 and _detail(asked)['code'] == 'permission_required', asked.text
                request_id = await conn.fetchval(
                    "SELECT id FROM hunt_permission_requests WHERE hunt_run_id=$1 AND kind='budget.raise'", hunt)
                assert request_id is not None
                s2.calls -= 1  # the refused call recorded nothing: send it again under its key
                joined = await s2.call('hypothesis.propose', proposal)
                assert joined.status_code == 409 and _detail(joined)['code'] == 'permission_required', joined.text
                assert await conn.fetchval(
                    'SELECT count(*) FROM hunt_permission_requests WHERE hunt_run_id=$1', hunt) == 1
    asyncio.run(run())
