import assert from 'node:assert/strict'
import test from 'node:test'
import { partitionSharedServices, presenceOf, sharedServiceHuntHref, summarizeEvidence } from './sharedServicePorts.mjs'

const targetId = '00000000-0000-4000-8000-000000000294'
const ssh = { id: 'a', port: 22, transport: 'tcp', presence: 'observed_open', state: 'open', evidence: [] }
const dns = { id: 'b', port: 53, transport: 'udp', presence: 'inconclusive', state: 'open|filtered', service: 'domain', evidence: [] }
const snmpLegacy = { id: 'c', port: 161, transport: 'udp', state: 'open|filtered', evidence: [] }
const huntReceipt = { id: 'd', port: 9000, transport: 'tcp', evidence: [] }
const smtpClosed = { id: 'e', port: 25, transport: 'tcp', presence: 'not_observed', state: 'closed', evidence: [] }

test('presence follows the API rule, falling back to state when presence is absent', () => {
  assert.equal(presenceOf(ssh), 'observed_open')
  assert.equal(presenceOf(dns), 'inconclusive')
  assert.equal(presenceOf(snmpLegacy), 'inconclusive')
  assert.equal(presenceOf(huntReceipt), 'inconclusive')
  assert.equal(presenceOf({ state: 'OPEN' }), 'observed_open')
  assert.equal(presenceOf({ state: 'filtered' }), 'not_observed')
  assert.equal(presenceOf(smtpClosed), 'not_observed')
})

test('only confirmed open ports are listed as discovered; no-response probes are separate and nothing is dropped uncounted', () => {
  const { confirmed, unconfirmed, notObservedCount } = partitionSharedServices([ssh, dns, snmpLegacy, huntReceipt, smtpClosed])
  assert.deepEqual(confirmed.map(s => s.id), ['a'])
  assert.deepEqual(unconfirmed.map(s => s.id), ['b', 'c', 'd'])
  assert.equal(notObservedCount, 1)
  assert.deepEqual(partitionSharedServices(undefined), { confirmed: [], unconfirmed: [], notObservedCount: 0 })
})

test('Hunt is offered only for confirmed open ports at a current address', () => {
  for (const service of [dns, snmpLegacy, huntReceipt, smtpClosed]) assert.equal(sharedServiceHuntHref(service, targetId), null)
  const href = sharedServiceHuntHref(ssh, targetId)
  assert.ok(href && href.startsWith('/hunt?'))
  const params = new URLSearchParams(href.slice('/hunt?'.length))
  assert.equal(params.get('target'), targetId)
  assert.match(params.get('objective'), /Investigate observed tcp\/22 on this target/)
  assert.equal(sharedServiceHuntHref({ ...ssh, binding_status: 'historical_locator' }, targetId), null)
})

test('one port seen by a Hunt and by a scan is listed once, with both as evidence', () => {
  // Soak N25: 22/tcp was listed twice on the device page, once per source.
  const fromScan = { id: 's', port: 22, transport: 'tcp', presence: 'observed_open', address: '2.28.1.228',
    service: 'ssh', binding_status: 'current', evidence: [{ scan_id: 'c2e71720-0000' }] }
  const fromHunt = { id: 'h', port: 22, transport: 'TCP', presence: 'observed_open', address: null,
    evidence: [{ hunt_id: 'a1b2c3d4-0000' }] }
  const noReply = { id: 'n', port: 22, transport: 'tcp', presence: 'inconclusive', evidence: [{ hunt_id: 'x' }] }
  const { confirmed, unconfirmed } = partitionSharedServices([fromScan, fromHunt, noReply])
  assert.equal(confirmed.length, 1)
  assert.equal(confirmed[0].address, '2.28.1.228')
  assert.equal(confirmed[0].service, 'ssh')
  assert.deepEqual(confirmed[0].evidence, [{ scan_id: 'c2e71720-0000' }, { hunt_id: 'a1b2c3d4-0000' }])
  assert.deepEqual(unconfirmed, [])
  // Distinct addresses stay distinct rows.
  const other = { ...fromScan, id: 'o', address: '10.0.0.9', evidence: [] }
  assert.equal(partitionSharedServices([fromScan, other]).confirmed.length, 2)
  // The input records are not mutated.
  assert.deepEqual(fromScan.evidence, [{ scan_id: 'c2e71720-0000' }])
})

test('a port-only receipt cannot mask a saved name or inherit its identity across locator changes', () => {
  const port = { ...ssh, address: '192.0.2.1', service: 'unknown', binding_status: 'current', evidence: [{ scan_id: '1' }] }
  const named = { ...port, id: 'named', service: 'ssh', product: 'Example', version: '1.2', evidence: [{ scan_id: '2' }] }
  for (const records of [[port, named], [named, port]]) {
    const [row] = partitionSharedServices(records).confirmed
    assert.deepEqual([row.id, row.service, row.product, row.version], ['named', 'ssh', 'Example', '1.2'])
    assert.equal(row.evidence.length, 2)
  }
  const old = { ...named, binding_status: 'historical_locator' }
  for (const records of [[old, port], [port, old]]) {
    const [row] = partitionSharedServices(records).confirmed
    assert.deepEqual([row.id, row.service, row.product, row.version], ['a', 'unknown', undefined, undefined])
    assert.equal(row.evidence.length, 2)
  }
})

test('a retained origin stays with its own service when port evidence is merged', () => {
  const named = { ...ssh, service: 'ssh' }
  const web = { ...ssh, id: 'web', service: 'https', application_origin: 'https://example.test:22' }
  for (const records of [[named, web], [web, named]]) {
    const [row] = partitionSharedServices(records).confirmed
    assert.deepEqual([row.service, row.application_origin], ['https', web.application_origin])
  }
})

test('an unattributed current receipt never borrows a historical address', () => {
  const old = { ...ssh, address: '192.0.2.1', binding_status: 'historical_locator', service: 'ssh' }
  const current = { ...ssh, id: 'current', address: null, binding_status: 'observation_only' }
  for (const records of [[old, current], [current, old]]) {
    const { confirmed } = partitionSharedServices(records)
    assert.equal(confirmed.length, 2)
    assert.deepEqual(confirmed.find(row => row.id === current.id), current)
    assert.deepEqual(confirmed.find(row => row.id === old.id), old)
  }
})

test('only a compatible open observation accounts for a no-response probe', () => {
  const open = { ...ssh, address: '192.0.2.1', application_origin: 'https://one.test:22' }
  const probe = { ...open, id: 'probe', presence: 'inconclusive', state: 'unknown' }
  for (const changed of [{ address: '192.0.2.2' }, { application_origin: 'https://two.test:22' },
    { binding_status: 'historical_locator' }]) {
    const other = { ...probe, ...changed }
    const result = partitionSharedServices([open, probe, other])
    assert.deepEqual(result.unconfirmed, [other])
    assert.deepEqual(result.confirmed, [open])
  }
  const missing = { ...open, address: null }
  assert.deepEqual(partitionSharedServices([missing, probe]).unconfirmed, [probe])
})

test('distinct origins keep their own evidence and an ambiguous receipt stays separate', () => {
  const first = { ...ssh, address: '192.0.2.1', service: 'https', application_origin: 'https://one.test:22', evidence: [{ scan_id: '1' }] }
  const second = { ...first, id: 'second', application_origin: 'https://two.test:22', evidence: [{ scan_id: '2' }] }
  const plain = { ...ssh, id: 'plain', address: first.address, evidence: [{ hunt_id: '3' }] }
  for (const records of [[first, second, plain], [plain, second, first]]) {
    assert.deepEqual(partitionSharedServices(records).confirmed, records)
  }
})

test('repeated evidence from one source is one label with a count', () => {
  const hunt = '79d5443a-0000-4000-8000-000000000001'
  const evidence = [...Array(12)].map(() => ({ hunt_id: hunt, status: 'succeeded' }))
  evidence.push({ scan_id: 'abcdef01-0000-4000-8000-000000000002', status: 'completed' }, {})
  assert.deepEqual(summarizeEvidence(evidence, 'observed'), [
    { label: 'Hunt 79d5443a · succeeded', count: 12 },
    { label: 'Scan abcdef01 · completed', count: 1 },
    { label: 'Observation · observed', count: 1 },
  ])
})
