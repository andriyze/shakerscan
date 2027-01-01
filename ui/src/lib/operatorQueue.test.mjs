import assert from 'node:assert/strict'
import { test } from 'node:test'
import { operatorQueue, nextQueueItem, reportItem } from './operatorQueue.ts'

const a = '10000000-0000-4000-8000-000000000001'
const b = '10000000-0000-4000-8000-000000000002'
const hunt = { hunt_id: a, target_id: b, status: 'budget_exhausted' }
const request = { id: 'request', hunt_id: a, status: 'pending', kind: 'budget.raise', subject: { target_id: a } }

test('one operator decision per blocking budget and no reminders for completed budgets or cancelled runs', () => {
  assert.deepEqual(operatorQueue({ hunts: [hunt, hunt] }).map(row => row.kind), ['budget'])
  assert.deepEqual(operatorQueue({ hunts: [hunt], permissions: [request] }).map(row => row.kind), ['permission'])
  assert.deepEqual(operatorQueue({
    hunts: [{ ...hunt, completed_at: '2026-12-01' }, { hunt_id: b, status: 'cancelled' }],
    permissions: [{ ...request, status: 'expired' }], scans: [{ id: a, status: 'cancelled' }],
  }), [])
})

test('the owning run sets scope, never a credential home or an untrusted title', () => {
  const pending = { ...request, title: 'https://unsafe.invalid' }
  assert.deepEqual(operatorQueue({ targetId: a, hunts: [hunt], permissions: [pending] }), [])
  assert.deepEqual(operatorQueue({ targetId: a, permissions: [pending] }), [])
  const [row] = operatorQueue({ targetId: b, hunts: [hunt], permissions: [pending] })
  assert.equal(row.href, `/hunt?run=${a}`)
  assert.equal(row.targetId, b)
  assert.deepEqual(operatorQueue({ permissions: [{ ...pending, hunt_id: '../inbox' }] }), [])
})

test('explicit analyst review and suspected findings are distinct from closed findings', () => {
  const record = { id: a, proof_state: 'suspected', title: 'Check', status: 'active' }
  const items = operatorQueue({ findings: [record, { ...record, id: b, analyst_verdict: 'retest_needed' },
    { ...record, analyst_verdict: 'duplicate' }, { ...record, status: 'resolved' }] })
  assert.equal(items.length, 2)
  assert.match(items[0].title, /Suspected/)
  assert.match(items[1].title, /Retest requested/)
  assert.equal(nextQueueItem(items), items[0])
  assert.equal(nextQueueItem(items, items[0].id), items[1])
  assert.equal(nextQueueItem(items, items[1].id), items[0])
  assert.equal(nextQueueItem(items, 'gone'), items[0])
  assert.equal(nextQueueItem([]), undefined)
})

test('linked reports always name the matching console campaign and version', () => {
  const campaign_id = 'cmp_0123456789abcdef'
  const link = `/_enterprise/#reports?campaign=${campaign_id}&review=3`
  const notice = { campaign_id, version: 3, kind: 'report_ready', link, created_at: 1798761600 }
  assert.equal(reportItem(notice).when, '2027-01-01T00:00:00.000Z')
  assert.equal(reportItem(notice).href, link)
  assert.equal(reportItem({ ...notice, version: 4 }), null)
  assert.equal(reportItem({ ...notice, kind: 'report_review' }).kind, 'report_review')
  for (const bad of ['//unsafe.invalid', `https://unsafe.invalid${link}`, link + '&redirect=other']) {
    assert.equal(reportItem({ ...notice, link: bad }), null)
  }
})
