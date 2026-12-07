import assert from 'node:assert/strict'
import test from 'node:test'

import { mergeActionRows, refreshLoadedActions, refreshOffsets, timelineRecordKey } from './huntTimelineModel.mjs'

const PAGE = 100
const row = (index, status = 'completed') => ({ action_id: `a${index}`, status })

// A paged Hunt read over an in-memory action ledger, counting the reads it answered.
function ledger(rows) {
  const server = { rows, reads: [] }
  server.fetchPage = async (offset) => {
    server.reads.push(offset)
    return { actions: server.rows.slice(offset, offset + PAGE).map((item) => ({ ...item })), actions_total: server.rows.length }
  }
  return server
}

test('a running action settles across polls and a loaded second page survives the poll', async () => {
  const server = ledger(Array.from({ length: 150 }, (_, index) => row(index, index === 120 || index === 149 ? 'running' : 'completed')))
  // First page, then the operator loads page 2.
  let view = await refreshLoadedActions([], { fetchPage: server.fetchPage, pageSize: PAGE, hasMore: false, total: 150 })
  assert.equal(view.actions.length, 100)
  assert.equal(view.hasMore, true)
  view = { ...view, actions: mergeActionRows(view.actions, (await server.fetchPage(100)).actions) }
  assert.equal(view.actions.length, 150)

  // The server settles both running actions; nothing new was started.
  server.rows[120] = row(120, 'failed')
  server.rows[149] = row(149, 'completed')
  server.reads = []
  const polled = await refreshLoadedActions(view.actions, { fetchPage: server.fetchPage, pageSize: PAGE, hasMore: false, total: 150 })
  assert.deepEqual(server.reads, [100], 'only the page holding unsettled rows is re-read')
  assert.equal(polled.actions.length, 150, 'page 2 is not wiped')
  assert.equal(polled.actions[120].status, 'failed')
  assert.equal(polled.actions[149].status, 'completed')
  assert.equal(polled.actions.filter((item) => item.status === 'running').length, 0)
  assert.equal(polled.actions.filter((item) => item.status === 'failed').length, 1, 'the Failed filter counts the settled row')

  // Nothing in flight and nothing new: a poll reads nothing.
  server.reads = []
  const idle = await refreshLoadedActions(polled.actions, { fetchPage: server.fetchPage, pageSize: PAGE, hasMore: false, total: 150 })
  assert.deepEqual(server.reads, [])
  assert.equal(idle.actions, polled.actions)
})

test('new actions append at the tail once the end is reached, and only raise the total before then', async () => {
  const server = ledger(Array.from({ length: 100 }, (_, index) => row(index)))
  const loaded = (await server.fetchPage(0)).actions
  server.rows.push(row(100, 'running'), row(101, 'reserved'))
  const atEnd = await refreshLoadedActions(loaded, { fetchPage: server.fetchPage, pageSize: PAGE, hasMore: false, total: 102 })
  assert.equal(atEnd.actions.length, 102)
  assert.equal(atEnd.actions[100].status, 'running')
  assert.equal(atEnd.hasMore, false)

  server.reads = []
  const notAtEnd = await refreshLoadedActions(loaded.slice(0, 100), { fetchPage: server.fetchPage, pageSize: PAGE, hasMore: true, total: 102 })
  assert.deepEqual(server.reads, [])
  assert.equal(notAtEnd.total, 102)
  assert.equal(notAtEnd.hasMore, true)
})

test('rows are replaced in place by action id and a settled row never regresses', () => {
  const existing = [row(1, 'running'), row(2, 'completed')]
  const merged = mergeActionRows(existing, [row(2, 'running'), row(1, 'failed'), row(3, 'reserved')])
  assert.deepEqual(merged.map((item) => [item.action_id, item.status]), [['a1', 'failed'], ['a2', 'completed'], ['a3', 'reserved']])
  assert.equal(mergeActionRows(existing, []), existing)
})

test('refresh offsets name each loaded page with an unsettled row once', () => {
  const loaded = Array.from({ length: 250 }, (_, index) => row(index, [5, 7, 210].includes(index) ? 'running' : 'completed'))
  assert.deepEqual(refreshOffsets(loaded, { pageSize: PAGE, hasMore: false, total: 250 }), [0, 200])
  assert.deepEqual(refreshOffsets(loaded, { pageSize: PAGE, hasMore: false, total: 260 }), [0, 200, 250])
})

test('the call-details record is re-read when an action status changes, not only on new actions', () => {
  const running = { actions_total: 3, outcome_summary: { action_statuses: { completed: 2, running: 1 } } }
  const settled = { actions_total: 3, outcome_summary: { action_statuses: { completed: 2, failed: 1 } } }
  assert.notEqual(timelineRecordKey(running), timelineRecordKey(settled))
  assert.equal(timelineRecordKey(settled), timelineRecordKey({ ...settled, outcome_summary: { action_statuses: { failed: 1, completed: 2 } } }))
  assert.notEqual(timelineRecordKey({ actions: [row(1, 'running')] }), timelineRecordKey({ actions: [row(1, 'completed')] }))
})
