"""One asset count and history across network scans and distinct web origins."""
import asyncio
import uuid

import pytest

from targets.asset_migration import migrate_target_assets
from targets.asset_inputs_migration import migrate_asset_inputs
from targets.scale_summary import install_summary_counts
from scan.assessment_columns import install_scan_assessment_columns
from targets.liveness import install_target_liveness
from targets.asset_store import list_assets, asset_detail, asset_history
from targets.asset_router import ensure_device_profile, DeviceProfileCreate
from tests.test_target_asset_migration_postgres import database
from tests.test_target_asset_inputs_postgres import prepare, encryption


def test_web_and_network_filters_apply_before_complete_group_pagination(monkeypatch):
    encryption(monkeypatch)
    async def run():
        async with database() as conn:
            await prepare(conn)
            async with conn.transaction():
                await migrate_target_assets(conn)
                await migrate_asset_inputs(conn)
                await install_summary_counts(conn)
                await install_target_liveness(conn)
                await install_scan_assessment_columns(conn)
            ids={}
            for host in ['example.test','api.example.test','tv.example.test','192.0.2.8','2001:db8::8','router.local']:
                from targets.asset_migration import host_url
                ids[host]=await conn.fetchval("INSERT INTO targets(url,discovery_source) VALUES($1,'host') RETURNING id",host_url(host))
            await conn.execute("INSERT INTO targets(url) VALUES('http://192.0.2.8:8080')")
            await ensure_device_profile(conn,ids['tv.example.test'],DeviceProfileCreate(device_class='media'))
            web=await list_assets(conn,asset_type='web',group_by='domain')
            network=await list_assets(conn,asset_type='network',group_by='domain')
            assert {row['locator'] for row in web['targets']} == {'example.test','api.example.test','tv.example.test','192.0.2.8'}
            assert {row['locator'] for row in network['targets']} == {'tv.example.test','192.0.2.8','2001:db8::8','router.local'}
            pages=[await list_assets(conn,asset_type='web',group_by='domain',limit=1,offset=i) for i in range(web['total_groups'])]
            assert sum(len(page['targets']) for page in pages)==web['total']
            assert any(len(page['targets'])==3 for page in pages)
            assert (await list_assets(conn,asset_type='network',search='tv.example'))['total']==1
            await conn.execute('UPDATE targets SET is_active=false WHERE id=$1',ids['192.0.2.8'])
            assert (await list_assets(conn,asset_type='network'))['total']==3
            assert (await list_assets(conn,asset_type='network',include_inactive=True))['total']==4
    asyncio.run(run())


def test_inventory_groups_origins_and_profile_addition_reuses_the_asset(monkeypatch):
    encryption(monkeypatch)
    async def run():
        async with database() as conn:
            await prepare(conn)
            first = await conn.fetchval("INSERT INTO targets(url) VALUES('https://inventory.test:8443') RETURNING id")
            second = await conn.fetchval("INSERT INTO targets(url) VALUES('http://inventory.test:3000') RETURNING id")
            async with conn.transaction():
                await migrate_target_assets(conn)
                await migrate_asset_inputs(conn)
                await install_summary_counts(conn)
                await install_target_liveness(conn)
                await install_scan_assessment_columns(conn)
            inventory = await list_assets(conn)
            assert inventory['total'] == 1
            assert inventory['targets'][0]['origin_count'] == 2
            asset = inventory['targets'][0]['id']
            assert not inventory['targets'][0]['connected_device']
            async with conn.transaction():
                enabled = await ensure_device_profile(conn,first,DeviceProfileCreate(device_class='media'))
            assert enabled == asset
            assert (await list_assets(conn,connected_only=True))['total'] == 1
            assert await conn.fetchval('SELECT id FROM device_targets WHERE id=$1',asset) == asset
            first_scan = await conn.fetchval("INSERT INTO scans(target_url,target_id,status) VALUES('https://inventory.test:8443',$1,'completed') RETURNING id",first)
            second_scan = await conn.fetchval("INSERT INTO scans(target_url,target_id,status) VALUES('http://inventory.test:3000',$1,'completed') RETURNING id",second)
            device_scan = await conn.fetchval("INSERT INTO scans(target_url,device_target_id,status,run_kind) VALUES('inventory.test',$1,'completed','device_posture') RETURNING id",asset)
            detail = await asset_detail(conn,first)
            assert detail['target']['id'] == asset
            assert {row['id'] for row in detail['origins']} == {first,second}
            assert {row['id'] for row in detail['history']['items']} == {first_scan,second_scan,device_scan}
            history = await asset_history(conn,second,limit=2,offset=0)
            assert history['total'] == 3 and len(history['items']) == 2
            assert len((await asset_history(conn,asset,limit=2,offset=2))['items']) == 1
            assert (await list_assets(conn,search=':3000'))['total'] == 1
            service_choices = await list_assets(conn,include_services=True)
            assert {item['id'] for item in service_choices['targets']} == {asset,first,second}
            assert all(item['asset_id'] == asset for item in service_choices['targets'])
            assert (await list_assets(conn,search='not-present'))['total'] == 0
            await conn.execute("UPDATE targets SET name='One shared name' WHERE id=$1",asset)
            assert await conn.fetchval('SELECT name FROM device_targets WHERE id=$1',asset) == 'One shared name'
    asyncio.run(run())


def test_domain_hierarchy_pages_complete_groups_without_merging_asset_authority(monkeypatch):
    encryption(monkeypatch)
    async def run():
        async with database() as conn:
            await prepare(conn)
            async with conn.transaction():
                await migrate_target_assets(conn)
                await migrate_asset_inputs(conn)
                await install_summary_counts(conn)
                await install_target_liveness(conn)
                await install_scan_assessment_columns(conn)
            hosts = ['example.test','api.example.test','tv.example.test','other.test',
                     '192.0.2.1','192.0.2.2','2001:db8::1','router.local',
                     'example.co.uk','api.example.co.uk','other.co.uk']
            from targets.asset_migration import host_url
            ids = {}
            for host in hosts:
                ids[host] = await conn.fetchval("INSERT INTO targets(url,name,discovery_source) VALUES($1,$2,'host') RETURNING id",host_url(host),host)
            origin = await conn.fetchval("INSERT INTO targets(url) VALUES('https://api.example.test:8443') RETURNING id")
            result = await list_assets(conn,group_by='domain',limit=2)
            assert result['total'] == len(hosts)
            assert result['total_groups'] == 8
            pages = [await list_assets(conn,group_by='domain',limit=2,offset=offset) for offset in range(0,8,2)]
            groups = {group['root_domain']:group['targets'] for page in pages for group in page['groups']}
            assert set(groups) == {'example.test','other.test','192.0.2.1','192.0.2.2','2001:db8::1','router.local','example.co.uk','other.co.uk'}
            assert [asset['locator'] for asset in groups['example.test']] == ['example.test','api.example.test','tv.example.test']
            assert {asset['locator'] for asset in groups['example.co.uk']} == {'example.co.uk','api.example.co.uk'}
            assert sum(len(group) for group in groups.values()) == len(hosts)
            assert next(asset for asset in groups['example.test'] if asset['locator']=='api.example.test')['origin_count'] == 1
            assert await conn.fetchval('SELECT target_asset_access_owner($1)',ids['api.example.test']) == ids['api.example.test']
            assert await conn.fetchval('SELECT asset_owner_id FROM targets WHERE id=$1',origin) == ids['api.example.test']
            assert len((await list_assets(conn,search='api.example.test',group_by='domain'))['groups']) == 1
            await conn.execute('UPDATE targets SET is_active=false WHERE id=$1',ids['tv.example.test'])
            active = await list_assets(conn,group_by='domain')
            retired = await list_assets(conn,group_by='domain',include_inactive=True)
            assert active['total'] == len(hosts)-1 and retired['total'] == len(hosts)
    asyncio.run(run())


def test_inventory_filters_counts_and_sorts_before_paging(monkeypatch):
    encryption(monkeypatch)
    async def run():
        async with database() as conn:
            await prepare(conn)
            async with conn.transaction():
                await migrate_target_assets(conn)
                await migrate_asset_inputs(conn)
                await install_summary_counts(conn)
                await install_target_liveness(conn)
                await install_scan_assessment_columns(conn)
            from targets.asset_migration import host_url
            import target_authorization
            ids = {}
            for host, environment in [('alpha.test','production'),('beta.test','production'),('gamma.test','lab')]:
                ids[host] = await conn.fetchval("""INSERT INTO targets(url,name,discovery_source,metadata_json)
                    VALUES($1,$2,'host',jsonb_build_object('environment',$3::text)) RETURNING id""",
                    host_url(host), host, environment)
            origin = await conn.fetchval("INSERT INTO targets(url) VALUES('https://alpha.test:8443') RETURNING id")
            await target_authorization.authorize_target(conn, ids['alpha.test'], approved_by='operator')
            await conn.execute("""INSERT INTO findings(target_id,fingerprint,title,severity,status)
                VALUES($1,'fp-critical','Critical issue','critical','active'),($1,'fp-low','Low issue','low','active')""",
                ids['beta.test'])
            await conn.execute("UPDATE targets SET last_scanned_at=NOW(),last_grade='B' WHERE id=$1", origin)
            await conn.execute("INSERT INTO scans(target_url,target_id,status) VALUES('https://gamma.test',$1,'running')", ids['gamma.test'])

            result = await list_assets(conn, group_by='domain', include_facets=True)
            rows = {row['locator']: row for row in result['targets']}
            assert rows['alpha.test']['authorized'] is True and rows['beta.test']['authorized'] is False
            # A linked application origin inherits the host's standing authorization.
            assert await conn.fetchval('SELECT target_effective_authorization_target($1)', origin) == ids['alpha.test']
            assert [item['url'] for item in rows['alpha.test']['origins']] == ['https://alpha.test:8443']
            assert rows['alpha.test']['origins'][0]['last_grade'] == 'B'
            assert rows['alpha.test']['last_scanned_at'] is not None and rows['beta.test']['last_scanned_at'] is None
            assert rows['beta.test']['severity_counts'] == {'critical': 1, 'low': 1}
            assert rows['gamma.test']['scanning'] is True and rows['alpha.test']['scanning'] is False
            assert rows['gamma.test']['environment'] == 'lab'
            facets = result['facets']
            assert facets['total'] == 3
            assert facets['authorization'] == {'authorized': 1, 'unauthorized': 2}
            assert facets['findings'] == {'any': 1, 'critical_high': 1, 'none': 2}
            assert facets['activity'] == {'scanned': 1, 'never': 1, 'scanning': 1}
            assert facets['environment'] == {'production': 2, 'lab': 1}

            def locators(page):
                return [row['locator'] for row in page['targets']]
            assert locators(await list_assets(conn, authorization='authorized')) == ['alpha.test']
            assert locators(await list_assets(conn, authorization='unauthorized')) == ['beta.test', 'gamma.test']
            assert locators(await list_assets(conn, findings='critical_high')) == ['beta.test']
            assert locators(await list_assets(conn, findings='none')) == ['alpha.test', 'gamma.test']
            assert locators(await list_assets(conn, activity='never')) == ['beta.test']
            assert locators(await list_assets(conn, activity='scanning')) == ['gamma.test']
            assert locators(await list_assets(conn, environment='LAB')) == ['gamma.test']
            assert locators(await list_assets(conn, sort='risk')) == ['beta.test', 'alpha.test', 'gamma.test']
            assert locators(await list_assets(conn, sort='recent'))[0] == 'alpha.test'
            # Facets describe the search scope, independent of the other filters.
            filtered = await list_assets(conn, authorization='authorized', include_facets=True)
            assert filtered['total'] == 1 and filtered['facets']['total'] == 3
            assert (await list_assets(conn, search='beta', include_facets=True))['facets']['total'] == 1
            # Revoking the host removes the authorized state the page shows.
            await target_authorization.revoke_target_authorization(conn, ids['alpha.test'], revoked_by='operator', reason='test')
            assert locators(await list_assets(conn, authorization='authorized')) == []
    asyncio.run(run())


def test_alphabetical_groups_follow_the_domain_not_member_names(monkeypatch):
    encryption(monkeypatch)
    async def run():
        async with database() as conn:
            await prepare(conn)
            async with conn.transaction():
                await migrate_target_assets(conn)
                await migrate_asset_inputs(conn)
                await install_summary_counts(conn)
                await install_target_liveness(conn)
                await install_scan_assessment_columns(conn)
            from targets.asset_migration import host_url
            for locator, name in [('zeta.test', 'Alpha storefront'), ('alpha.test', 'Zulu portal'), ('mid.test', None)]:
                await conn.execute("INSERT INTO targets(url,name,discovery_source) VALUES($1,$2,'host')", host_url(locator), name or locator)
            result = await list_assets(conn, group_by='domain')
            assert [group['root_domain'] for group in result['groups']] == ['alpha.test', 'mid.test', 'zeta.test']
    asyncio.run(run())


def test_inventory_authorization_follows_the_authority_the_scan_path_resolves(monkeypatch):
    """An authorized web address must not be listed as "Not authorized". On the home lab the
    honey origin had its own standing receipt and active scans ran under it, while the host row
    the list shows had none, so the Targets page said "Not authorized" and offered to authorize."""
    encryption(monkeypatch)
    async def run():
        async with database() as conn:
            await prepare(conn)
            async with conn.transaction():
                await migrate_target_assets(conn)
                await migrate_asset_inputs(conn)
                await install_summary_counts(conn)
                await install_target_liveness(conn)
                await install_scan_assessment_columns(conn)
            from targets.asset_migration import host_url
            import target_authorization
            hosts, origins = {}, {}
            for host in ('origin-only.test', 'host-only.test', 'host-revoked-origin.test', 'neither.test'):
                hosts[host] = await conn.fetchval(
                    "INSERT INTO targets(url,discovery_source) VALUES($1,'host') RETURNING id", host_url(host))
                origins[host] = await conn.fetchval(
                    "INSERT INTO targets(url) VALUES($1) RETURNING id", f'https://{host}')
            # Authority recorded on the web address only: what the scan flow does.
            await target_authorization.authorize_target(conn, origins['origin-only.test'], approved_by='operator')
            # Host authority, inherited by its web app.
            await target_authorization.authorize_target(conn, hosts['host-only.test'], approved_by='operator')
            # Host authority with the web app explicitly withdrawn from it.
            await target_authorization.authorize_target(conn, hosts['host-revoked-origin.test'], approved_by='operator')
            await target_authorization.revoke_target_authorization(
                conn, origins['host-revoked-origin.test'], revoked_by='operator', reason='excluded')

            async def scan_authorized(target_id):
                return await target_authorization.current_target_authorization(conn, target_id) is not None

            result = await list_assets(conn, include_facets=True)
            rows = {row['locator']: row for row in result['targets']}
            for host in hosts:
                row = rows[host]
                origin = next(item for item in row['origins'] if item['id'] == str(origins[host]))
                # Each listed flag is what the scan path resolves for the same target.
                assert row['authorized'] is await scan_authorized(hosts[host]), host
                assert origin['authorized'] is await scan_authorized(origins[host]), host
                assert row['authorized_origin_count'] == int(origin['authorized']), host

            assert rows['origin-only.test']['authorized'] is False
            assert rows['origin-only.test']['authorized_origin_count'] == 1
            assert rows['host-only.test']['authorized'] is True
            assert rows['host-only.test']['authorized_origin_count'] == 1
            assert rows['host-revoked-origin.test']['authorized'] is True
            assert rows['host-revoked-origin.test']['authorized_origin_count'] == 0
            assert rows['neither.test']['authorized'] is False
            assert rows['neither.test']['authorized_origin_count'] == 0

            def locators(page):
                return sorted(row['locator'] for row in page['targets'])
            assert locators(await list_assets(conn, authorization='authorized')) == [
                'host-only.test', 'host-revoked-origin.test', 'origin-only.test']
            assert locators(await list_assets(conn, authorization='unauthorized')) == ['neither.test']
            assert result['facets']['authorization'] == {'authorized': 3, 'unauthorized': 1}

            detail = await asset_detail(conn, hosts['origin-only.test'])
            assert detail['authorization'] is None
            assert [item['authorized'] for item in detail['origins']] == [True]
    asyncio.run(run())


def test_a_leading_zero_ipv4_target_is_never_authorized_in_the_list(monkeypatch):
    """R3 follow-up: PostgreSQL inet reads 010.000.000.001 as 10.0.0.1 (resolvers may read it as
    octal 8.0.0.1). A target stored with that spelling before normalisation refused it must not
    show "Authorized" from a receipt for 10.0.0.1, which the scan path does not honour."""
    encryption(monkeypatch)
    monkeypatch.setenv('SHAKERSCAN_PRIVATE_NETWORK_TARGETS', 'allow')
    async def run():
        async with database() as conn:
            await prepare(conn)
            async with conn.transaction():
                await migrate_target_assets(conn)
                await migrate_asset_inputs(conn)
                await install_summary_counts(conn)
                await install_target_liveness(conn)
                await install_scan_assessment_columns(conn)
            import target_authorization
            from targets.router import TargetNormalizationError, normalize_target_url
            for spelling in ('https://010.000.000.001/', 'https://10.1/', 'https://0x0a.0.0.1/'):
                try:
                    normalize_target_url(spelling)
                except TargetNormalizationError:
                    pass
                else:
                    raise AssertionError(f"{spelling} must be refused at normalisation")
            proper = await conn.fetchval("INSERT INTO targets(url) VALUES('https://10.0.0.1/') RETURNING id")
            await target_authorization.authorize_target(conn, proper, approved_by='operator')
            legacy = await conn.fetchval("INSERT INTO targets(url) VALUES('https://010.000.000.001:8443/') RETURNING id")
            # A standing receipt on the legacy row whose scope names 10.0.0.1 (copied from the
            # proper target's): inet reads the row's host as 10.0.0.1, so before the fix the
            # list called it "Authorized" while the scan path refused it.
            async def copy(table, old_id, **changes):
                columns = [row['column_name'] for row in await conn.fetch(
                    "SELECT column_name FROM information_schema.columns WHERE table_name=$1 "
                    "AND table_schema=current_schema() ORDER BY ordinal_position", table)]
                select = ", ".join(
                    f"${list(changes).index(name) + 2}" if name in changes else name for name in columns)
                await conn.execute(
                    f"INSERT INTO {table}({', '.join(columns)}) SELECT {select} FROM {table} WHERE id=$1",
                    old_id, *changes.values())
            scope = await conn.fetchrow("SELECT id FROM scope_receipts WHERE target_id=$1", proper)
            approval = await conn.fetchrow("SELECT id FROM approval_receipts WHERE scope_receipt_id=$1", scope['id'])
            new_scope = 'scope-legacy-octal' if isinstance(scope['id'], str) else uuid.uuid4()
            new_approval = 'approval-legacy-octal' if isinstance(approval['id'], str) else uuid.uuid4()
            await copy('scope_receipts', scope['id'], id=new_scope, target_id=legacy)
            await copy('approval_receipts', approval['id'], id=new_approval, scope_receipt_id=new_scope)
            assert await target_authorization.current_target_authorization(conn, proper) is not None
            assert await target_authorization.current_target_authorization(conn, legacy) is None
            authorized = [row['locator'] for row in (await list_assets(conn, authorization='authorized'))['targets']]
            assert '10.0.0.1' in authorized
            origins = {str(item['id']): item for row in (await list_assets(conn))['targets']
                       for item in row.get('origins') or ()}
            assert origins[str(proper)]['authorized'] is True
            assert origins[str(legacy)]['authorized'] is False, "the list agrees with the scan path"
    asyncio.run(run())


@pytest.mark.parametrize('url', ['https://[::ffff:10.0.0.1]/', 'https://[64:ff9b::c000:201]/'])
def test_an_ipv6_address_embedding_ipv4_is_authorized_in_the_list_as_the_scan_path_reads_it(url, monkeypatch):
    """R3 review: the numeric-spelling check read ::ffff:10.0.0.1 and 64:ff9b::192.0.2.1 as IPv4
    text and compared them as NULL, so the scan path authorized the target and the list did not."""
    encryption(monkeypatch)
    monkeypatch.setenv('SHAKERSCAN_PRIVATE_NETWORK_TARGETS', 'allow')
    async def run():
        async with database() as conn:
            await prepare(conn)
            async with conn.transaction():
                await migrate_target_assets(conn)
                await migrate_asset_inputs(conn)
                await install_summary_counts(conn)
                await install_target_liveness(conn)
                await install_scan_assessment_columns(conn)
            import target_authorization
            from targets.router import normalize_target_url
            normalized, _note = normalize_target_url(url)
            target = await conn.fetchval("INSERT INTO targets(url) VALUES($1) RETURNING id", normalized)
            await target_authorization.authorize_target(conn, target, approved_by='operator')
            assert await target_authorization.current_target_authorization(conn, target) is not None
            origins = {str(item['id']): item for row in (await list_assets(conn))['targets']
                       for item in row.get('origins') or ()}
            assert origins[str(target)]['authorized'] is True
    asyncio.run(run())


def test_an_ipv6_web_address_is_authorized_in_the_list_as_the_scan_path_reads_it(monkeypatch):
    """The scope stores the address as written (2001:db8::0001); the locator canonicalises it
    (2001:db8::1). Python authorized the scan while the list said "Not authorized"."""
    encryption(monkeypatch)
    async def run():
        async with database() as conn:
            await prepare(conn)
            async with conn.transaction():
                await migrate_target_assets(conn)
                await migrate_asset_inputs(conn)
                await install_summary_counts(conn)
                await install_target_liveness(conn)
                await install_scan_assessment_columns(conn)
            import target_authorization
            origin = await conn.fetchval("INSERT INTO targets(url) VALUES('https://[2001:DB8::0001]:8443/') RETURNING id")
            other = await conn.fetchval("INSERT INTO targets(url) VALUES('https://[2001:db8::2]:8443/') RETURNING id")
            await target_authorization.authorize_target(conn, origin, approved_by='operator')
            scope_hosts = await conn.fetchval(
                'SELECT s.allowed_hosts FROM scope_receipts s WHERE s.target_id=$1 ORDER BY s.created_at DESC LIMIT 1', origin)
            # A new receipt records the one canonical spelling (host_names.canonical_host).
            assert '2001:db8::1' in str(scope_hosts) and '0001' not in str(scope_hosts), scope_hosts
            # A receipt recorded before that kept the address as written: the drift this test
            # exists for, which both readers must still resolve to one host.
            await conn.execute(
                """UPDATE scope_receipts SET allowed_hosts='["2001:db8::0001"]'::jsonb,
                       normalized_scope=jsonb_set(normalized_scope, '{host}', '"2001:db8::0001"')
                   WHERE target_id=$1""", origin)

            assert await target_authorization.current_target_authorization(conn, origin) is not None
            assert await target_authorization.current_target_authorization(conn, other) is None
            rows = {row['locator']: row for row in (await list_assets(conn))['targets']}
            asset = rows['2001:db8::1']
            assert [item['authorized'] for item in asset['origins']] == [True]
            assert asset['authorized_origin_count'] == 1
            assert rows['2001:db8::2']['authorized_origin_count'] == 0
            assert '2001:db8::1' in [row['locator'] for row in (await list_assets(conn, authorization='authorized'))['targets']]
    asyncio.run(run())


def test_inventory_counts_leave_out_a_service_archived_on_its_own(monkeypatch):
    """The inventory counts the findings the Findings list and Dashboard count: a web service
    archived on its own no longer adds its findings to its asset's count, severity pills,
    findings facet or group pills. An archived asset keeps its archived services' findings."""
    encryption(monkeypatch)
    async def run():
        from list_contract import Page
        from targets.asset_inventory import list_assets_v1
        async with database() as conn:
            await prepare(conn)
            async with conn.transaction():
                await migrate_target_assets(conn)
                await migrate_asset_inputs(conn)
                await install_summary_counts(conn)
                await install_target_liveness(conn)
                await install_scan_assessment_columns(conn)
            from targets.asset_migration import host_url
            host = await conn.fetchval("INSERT INTO targets(url,name,discovery_source) VALUES($1,'delta.test','host') "
                                       "RETURNING id", host_url('delta.test'))
            service = await conn.fetchval("INSERT INTO targets(url) VALUES('https://delta.test:8443') RETURNING id")
            assert await conn.fetchval('SELECT asset_owner_id FROM targets WHERE id=$1', service) == host
            await conn.execute("""INSERT INTO findings(target_id,fingerprint,title,severity,status)
                VALUES($1,'fp-host-low','Host low','low','active'),($2,'fp-svc-high','Service high','high','active')""",
                host, service)

            async def counts(**kwargs):
                result = await list_assets(conn, group_by='domain', include_facets=True, **kwargs)
                row = next(row for row in result['targets'] if row['locator'] == 'delta.test')
                v1 = await list_assets_v1(conn, Page(limit=20, sort='name'), group_by='domain', **kwargs)
                group = next(item for item in v1['items'] if item['root_domain'] == 'delta.test')
                detail = await asset_detail(conn, service)
                assert detail['active_findings'] == row['severity_counts']
                return row, result['facets']['findings'], group['severity_counts']

            row, facet, pills = await counts()
            assert row['active_findings_count'] == 2
            assert row['severity_counts'] == {'high': 1, 'low': 1}
            assert facet['critical_high'] == 1 and pills == {'high': 1, 'low': 1}

            from targets.scale_summary import compact
            await compact(conn)
            await conn.execute('UPDATE targets SET is_active=false WHERE id=$1', service)
            row, facet, pills = await counts()
            assert row['active_findings_count'] == 1
            assert row['severity_counts'] == {'low': 1}
            assert facet['critical_high'] == 0 and facet['any'] == 1
            assert pills == {'low': 1}

            await conn.execute('UPDATE targets SET is_active=false WHERE id=$1', host)
            row, facet, pills = await counts(archived_only=True)
            assert row['active_findings_count'] == 2
            assert row['severity_counts'] == {'high': 1, 'low': 1}
            assert pills == {'high': 1, 'low': 1}
    asyncio.run(run())
