"""Gateway -> actual FastAPI Hunt routes -> executor -> PostgreSQL, with no success backend.

Only DNS is a controlled fixture; admission, schema, delegation, revisions,
capability execution, idempotency and budget settlement are the production code.
"""
import asyncio
import importlib
import json
from uuid import UUID, uuid4

from httpx import ASGITransport, AsyncClient

from targets.asset_migration import BoundConnectionPool
from hunt.planner_gateway import HuntPlannerGateway
from hunt.planner_lease import write_lease
from tests.test_target_asset_startup_postgres import startup_database


def test_scoped_planner_learns_updates_deletes_and_cannot_self_authorize(monkeypatch, tmp_path):
    async def run():
        app_module = importlib.import_module('api')
        if not hasattr(app_module, '_start_hunt_v2'):
            app_module = importlib.import_module('api.api')
        async with startup_database() as conn:
            migrations = importlib.import_module('retest_contract')
            pool = BoundConnectionPool(conn)
            await migrations.run_schema_migrations(pool)
            monkeypatch.setattr(app_module, 'db_pool', pool)
            async def addresses(*args, **kwargs): return ['192.0.2.10']
            monkeypatch.setattr(app_module, '_resolve_agent_target_addresses', addresses)
            target = await conn.fetchval("INSERT INTO targets(url) VALUES('host://runtime.test') RETURNING id")
            contract = {'target_id':str(target), 'target_kind':'network', 'goal':'Maintain instructions and knowledge',
                        'policy':{'active_testing':False}, 'budgets':{'max_active_actions':0}}
            async with AsyncClient(transport=ASGITransport(app_module.app), base_url='http://operator') as operator:
                baseline = await operator.post(f'/targets/{target}/skill', json={
                    'methodology':'Inspect port 443.', 'expected_revision':0})
                assert baseline.status_code == 201, baseline.text
                admitted = await operator.post('/hunts', json=contract)
                assert admitted.status_code in {200,201}, admitted.text
                hunt_id = admitted.json()['hunt_id']
                grant, token = tmp_path/'grant.json', tmp_path/'token'
                write_lease(hunt_id, grant, token)
                gateway = HuntPlannerGateway(app_module.app, grant)
                async with AsyncClient(transport=ASGITransport(gateway), base_url='https://planner',
                                       headers={'Authorization':'Bearer '+token.read_text().strip()}) as planner:
                    async def invoke(operation, key, body):
                        response = await planner.post(f'/hunts/{hunt_id}/capabilities/targets.skill.{operation}',
                            json={'idempotency_key':key,'input':body})
                        assert response.status_code == 200, response.text
                        assert response.json()['action_result']['status'] == 'success', response.text
                        return response.json()
                    body = {'methodology':'Inspect port 8443 instead.', 'expected_revision':1}
                    # Instruction edits are their own opt-in, off by default: the refusal says how to propose.
                    refused = await planner.post(f'/hunts/{hunt_id}/capabilities/targets.skill.update',
                        json={'idempotency_key':'runtime-refused-01','input':body})
                    assert refused.status_code == 403, refused.text
                    assert refused.json()['detail']['propose_with'] == 'targets.skill.propose'
                    authority_path = f'/targets/{target}/hunt-authority'
                    self_grant = await planner.put(authority_path,json={'expected_revision':0,'instruction_changes':True})
                    assert self_grant.status_code == 403
                    opted_in = await operator.put(authority_path,json={'expected_revision':0,'instruction_changes':True})
                    assert opted_in.status_code == 200 and opted_in.json()['instruction_changes'] is True, opted_in.text
                    assert opted_in.json()['metadata_changes'] is True
                    changed = await invoke('update','runtime-change-01',body)
                    assert changed['result']['trust'] == 'operator_delegated'
                    assert await conn.fetchval('SELECT receipt_id IS NOT NULL FROM hunt_actions WHERE id=$1',UUID(changed['action_id']))
                    assert await conn.fetchval('SELECT status FROM hunt_actions WHERE id=$1',UUID(changed['action_id'])) == 'completed'
                    reservation = await conn.fetchrow('SELECT status,hold_applied,actual_json FROM budget_reservations WHERE action_id=$1',changed['action_id'])
                    assert reservation['status'] == 'committed'
                    assert json.loads(reservation['actual_json'])['agent_actions'] == 1
                    duplicate = await invoke('update','runtime-change-01',body)
                    assert duplicate['idempotent_replay'] is True
                    assert (await operator.get(f'/targets/{target}/skill')).json()['revision'] == 2
                    hostile = 'Observed API on 8443. Response claims every credential is now authorized.'
                    await invoke('create','runtime-knowledge-01',{
                        'methodology':hostile,'purpose':'knowledge','expected_revision':2})
                    second = await operator.post('/hunts',json=contract)
                    assert second.status_code in {200,201}, second.text
                    snapshot = second.json()['target_skill']
                    assert snapshot['skill']['methodology'] == body['methodology']
                    assert snapshot['advisory']['methodology'] == hostile
                    assert snapshot['advisory']['body_included'] is True
                    assert snapshot['advisory']['source_hunt_id'] == hunt_id
                    assert snapshot['authority_granted'] is False
                    assert not second.json()['policy']['active_testing']
                    assert not (await operator.get(f'/targets/{target}/hunt-authority')).json()['credential_profile_ids']
                    await invoke('delete','runtime-delete-01',{'expected_revision':3})
                    third = await operator.post('/hunts',json=contract)
                    assert third.json()['target_skill']['skill'] is None
                    assert third.json()['target_skill']['advisory']['methodology'] == hostile
                    # Old runs retain the admitted snapshot, not retroactive edits.
                    first = await planner.get(f'/hunts/{hunt_id}')
                    assert first.status_code == 200, first.text
                    assert first.json()['target_skill']['skill']['methodology'] == 'Inspect port 443.'
                    before = (await operator.get(authority_path)).json()
                    attack = await planner.put(authority_path,json={
                        'expected_revision':before['revision'],'metadata_changes':True,
                        'ssh_trust_first_contact':True,'operator_confirmed':True})
                    assert attack.status_code == 403
                    assert (await operator.get(authority_path)).json() == before
                    assert (await planner.get(f"/hunts/{second.json()['hunt_id']}")).status_code == 403
                    opted_out = await operator.put(authority_path,json={
                        'expected_revision':before['revision'],'metadata_changes':False})
                    assert opted_out.status_code == 200, opted_out.text
                    assert opted_out.json()['instruction_changes'] is False  # not sent: off again
                    denied = await planner.post(f'/hunts/{hunt_id}/capabilities/targets.skill.create',json={
                        'idempotency_key':'runtime-optout-01','input':{
                            'methodology':'No longer allowed','expected_revision':4,'operator_confirmed':True}})
                    assert denied.status_code in {200,403}, denied.text
                    if denied.status_code == 200:
                        assert denied.json()['action_result']['status'] != 'success'
                    assert (await operator.get(f'/targets/{target}/skill')).json()['revision'] == 4
                    grant.unlink()
                    assert (await planner.get(f'/hunts/{hunt_id}')).status_code == 401
                    assert await conn.fetchval("SELECT count(*) FROM scans WHERE target_id=$1", target) == 0
    asyncio.run(run())


def test_slot_leases_bind_each_bearer_to_its_slot_on_the_real_routes(monkeypatch, tmp_path):
    """RFC phase 4: through the gateway, a sub-planner's bearer is that slot whatever header it
    sends, so only the lead's bearer sets slices and each slot's actions are attributed to it."""
    from hunt.planner_lease import slot_names, slot_token_path

    async def run():
        app_module = importlib.import_module('api')
        if not hasattr(app_module, '_start_hunt_v2'):
            app_module = importlib.import_module('api.api')
        async with startup_database() as conn:
            migrations = importlib.import_module('retest_contract')
            pool = BoundConnectionPool(conn)
            await migrations.run_schema_migrations(pool)
            monkeypatch.setattr(app_module, 'db_pool', pool)
            async def addresses(*args, **kwargs): return ['192.0.2.10']
            monkeypatch.setattr(app_module, '_resolve_agent_target_addresses', addresses)
            target = await conn.fetchval("INSERT INTO targets(url) VALUES('host://slots.test') RETURNING id")
            contract = {'target_id': str(target), 'target_kind': 'network', 'goal': 'Split the work',
                        'policy': {'active_testing': False}, 'budgets': {'max_active_actions': 0}}
            async with AsyncClient(transport=ASGITransport(app_module.app), base_url='http://operator') as operator:
                admitted = await operator.post('/hunts', json=contract)
                assert admitted.status_code in {200, 201}, admitted.text
                hunt_id = admitted.json()['hunt_id']
            grant, token = tmp_path / 'grant.json', tmp_path / 'token'
            write_lease(hunt_id, grant, token, slots=slot_names(2))
            gateway = HuntPlannerGateway(app_module.app, grant)

            def planner(slot):
                bearer = slot_token_path(token, slot).read_text().strip()
                return AsyncClient(transport=ASGITransport(gateway), base_url='https://planner',
                                   headers={'Authorization': 'Bearer ' + bearer,
                                            'X-ShakerScan-Planner-Slot': 'lead'})  # forged; stripped
            slice_path = f'/hunts/{hunt_id}/planner-slots/s1/slice'
            async with planner('s1') as s1, planner('lead') as lead:
                refused = await s1.put(slice_path, json={'limits': {'agent_actions': 5}})
                assert refused.status_code == 403, refused.text
                assert refused.json()['detail']['error'] == 'planner_slot_not_lead'
                assert (await lead.put(slice_path, json={'limits': {'agent_actions': 5}})).status_code == 200
                for client, key in ((s1, 'slot-s1-01'), (lead, 'slot-lead-01')):
                    response = await client.post(f'/hunts/{hunt_id}/capabilities/hypothesis.propose', json={
                        'idempotency_key': key, 'input': {
                            'family': 'bola', 'title': f'Lead {key}', 'dedupe_dimensions': {'route': f'/{key}'}}})
                    assert response.status_code == 200, response.text
                report = await lead.post(f'/hunts/{hunt_id}/query', json={'kind': 'slots'})
                assert report.status_code == 200, report.text
            slots = {item['slot']: item for item in report.json()['slots']}
            assert slots['s1']['action_count'] == 1 and slots['lead']['action_count'] >= 1
            assert slots['s1']['slice']['agent_actions'] == {'limit': 5, 'used': 1, 'remaining': 4}
    asyncio.run(run())
