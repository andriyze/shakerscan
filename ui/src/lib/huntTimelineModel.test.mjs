import assert from 'node:assert/strict'
import test from 'node:test'

import {
  advanceSettledCursor, mergeActionRows, readActionsAfter, refreshActionsByCursor, refreshLoadedActions,
  refreshOffsets, timelineRecordKey,
} from './huntTimelineModel.mjs'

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

// A cursor-reading server over an ordered ledger. `committed` rows are visible; a row stamped
// before `horizon` (an index into the order) is settled. Mirrors api/hunt/run_service.py: rows
// after the cursor in order, `actions_next_after` the last settled row of the page (or null).
function cursorLedger(order, { pageSize = 2 } = {}) {
  const server = { order, committed: new Set(order.map((item) => item.action_id)), horizon: order.length, reads: [] }
  server.fetchAfter = async (after) => {
    server.reads.push(after)
    const visible = server.order.filter((item) => server.committed.has(item.action_id))
    const start = after === null ? 0 : visible.findIndex((item) => item.action_id === after) + 1
    const rows = visible.slice(start, start + pageSize + 1)
    const page = rows.slice(0, pageSize)
    const settled = page.filter((item) => server.order.indexOf(item) < server.horizon)
    return {
      actions: page.map((item) => ({ ...item })),
      actions_total: visible.length,
      actions_has_more: rows.length > pageSize,
      actions_next_after: settled.length ? settled.at(-1).action_id : null,
    }
  }
  return server
}

const ids = (rows) => rows.map((item) => item.action_id)

test('Load more advances beyond a full budget of unsettled pages without skipping late commits', async () => {
  const order = Array.from({ length: 8 }, (_, index) => row(index))
  const server = cursorLedger(order)
  server.horizon = 0
  server.committed.delete('a2')
  const loaded = order.slice(0, 6).filter((item) => item.action_id !== 'a2')
  const view = await readActionsAfter(loaded, { fetchAfter: server.fetchAfter, minNew: 2, maxPages: 2 })
  assert.deepEqual(ids(view.actions), ['a0', 'a1', 'a3', 'a4', 'a5', 'a6', 'a7'])
  assert.equal(view.settled, null)
  assert.ok(server.reads.length <= 2)
  server.committed.add('a2')
  server.horizon = order.length
  const backfilled = await readActionsAfter(view.actions, {
    fetchAfter: server.fetchAfter, settled: view.settled, minNew: 2,
  })
  assert.deepEqual(ids(backfilled.actions), ids(order))
  assert.equal(backfilled.hasMore, false)
})

test('Load more can backfill a gap beyond the first read budget while settlement stays pinned', async () => {
  const order = Array.from({ length: 12 }, (_, index) => row(index))
  const server = cursorLedger(order)
  server.horizon = 0
  let actions = order.filter((item) => item.action_id !== 'a8')
  let continuation = null
  for (let click = 0; click < 3; click += 1) {
    server.reads = []
    const view = await readActionsAfter(actions, { fetchAfter: server.fetchAfter, continuation, minNew: 2, maxPages: 2 })
    assert.ok(server.reads.length <= 2)
    assert.equal(view.settled, null)
    actions = view.actions
    continuation = view.continuation
  }
  assert.deepEqual(ids(actions), ids(order))
  assert.equal(continuation, null)
})

test('Load more keeps the gap cursor when a single page reaches minNew', async () => {
  const order = Array.from({ length: 8 }, (_, index) => row(index))
  const server = cursorLedger(order)
  server.horizon = 0
  const options = { fetchAfter: server.fetchAfter, minNew: 1, maxPages: 1 }
  const first = await readActionsAfter([order[0], order[7]], options)
  assert.equal(first.continuation, 'a1')
  const second = await readActionsAfter(first.actions, { ...options, continuation: first.continuation })
  assert.deepEqual(server.reads, [null, 'a1'])
  assert.equal(second.continuation, 'a3')
})

test('an action stamped earlier that commits after a later one was served is not skipped', async () => {
  const order = Array.from({ length: 6 }, (_, index) => row(index))
  const server = cursorLedger(order)
  // a3 is stamped before a4 and a5 but its transaction is still open: the horizon stops at a3.
  server.committed.delete('a3')
  server.horizon = 3
  let view = await readActionsAfter([], { fetchAfter: server.fetchAfter, settled: null, maxPages: 1 })
  assert.deepEqual(ids(view.actions), ['a0', 'a1'])
  view = await readActionsAfter(view.actions, { fetchAfter: server.fetchAfter, settled: view.settled, minNew: 2 })
  assert.deepEqual(ids(view.actions), ['a0', 'a1', 'a2', 'a4'])
  assert.equal(view.settled, 'a2', 'the resume point never passes the unsettled stamp')
  view = await readActionsAfter(view.actions, { fetchAfter: server.fetchAfter, settled: view.settled, minNew: 2 })
  assert.deepEqual(ids(view.actions), ['a0', 'a1', 'a2', 'a4', 'a5'])
  assert.equal(view.hasMore, false)
  assert.equal(view.settled, 'a2')

  // a3 commits; everything is settled. The next poll re-reads from a2 and places a3 in order.
  server.committed.add('a3')
  server.horizon = order.length
  const polled = await refreshActionsByCursor(view.actions, {
    fetchAfter: server.fetchAfter, settled: view.settled, hasMore: false, total: view.total,
  })
  assert.deepEqual(ids(polled.actions), ['a0', 'a1', 'a2', 'a3', 'a4', 'a5'])
  assert.equal(new Set(ids(polled.actions)).size, polled.actions.length, 'no duplicates')
  assert.equal(polled.total, 6)
  assert.equal(polled.hasMore, false)
  assert.equal(polled.settled, 'a5')
})

test('automatic polls continue past an unsettled prefix without skipping a delayed row', async () => {
  const order = Array.from({ length: 9 }, (_, index) => row(index))
  const server = cursorLedger(order)
  server.horizon = 0
  server.committed.delete('a5')
  const loaded = order.slice(0, 8).filter(item => item.action_id !== 'a5')
  const options = { fetchAfter: server.fetchAfter, maxPages: 2 }
  let view = await refreshActionsByCursor(loaded, { ...options, total: 8, hasMore: false })
  assert.equal(view.continuation, 'a3')
  view = await refreshActionsByCursor(view.actions, { ...options, ...view })
  assert.equal(view.actions.at(-1).action_id, 'a8')
  assert.equal(view.settled, null)
  server.committed.add('a5')
  server.horizon = order.length
  for (let tick = 0; tick < 3; tick += 1) {
    view = await refreshActionsByCursor(view.actions, { ...options, ...view })
  }
  assert.deepEqual(ids(view.actions), ids(order))
  assert.equal(view.hasMore, false)
})

test('a late commit behind the continuation is recovered after reaching the tail', async () => {
  const order = Array.from({ length: 9 }, (_, index) => row(index))
  const server = cursorLedger(order)
  server.horizon = 0
  server.committed.delete('a1')
  const loaded = order.slice(0, 8).filter(item => item.action_id !== 'a1')
  const options = { fetchAfter: server.fetchAfter, maxPages: 2 }
  let view = await refreshActionsByCursor(loaded, { ...options, total: 8, hasMore: false })
  assert.equal(view.continuation, 'a4')
  server.committed.add('a1')
  server.horizon = order.length
  view = await refreshActionsByCursor(view.actions, { ...options, ...view })
  assert.equal(view.continuation, null)
  assert.equal(view.replayPending, true)
  assert.equal(view.settled, null)
  view = await refreshActionsByCursor(view.actions, { ...options, ...view })
  assert.deepEqual(ids(view.actions), ids(order))
  assert.equal(view.replayPending, false)
  assert.equal(view.hasMore, false)
})

test('the resume point only moves on a read that started at it', async () => {
  const order = Array.from({ length: 5 }, (_, index) => row(index))
  const server = cursorLedger(order)
  server.horizon = 1
  // Chained reads past a1 make progress but keep the resume point at a0.
  const view = await readActionsAfter([], { fetchAfter: server.fetchAfter, settled: null })
  assert.deepEqual(ids(view.actions), ids(order))
  assert.equal(view.settled, 'a0')
  assert.deepEqual(server.reads, [null, 'a1', 'a3'])
})

test('cursor refresh re-reads an unsettled row before the tail from the row before it', async () => {
  const order = Array.from({ length: 4 }, (_, index) => row(index, index === 1 ? 'running' : 'completed'))
  const server = cursorLedger(order)
  const view = await readActionsAfter([], { fetchAfter: server.fetchAfter, settled: null })
  assert.equal(view.settled, 'a3')
  server.order[1] = row(1, 'failed')
  server.reads = []
  const polled = await refreshActionsByCursor(view.actions, {
    fetchAfter: server.fetchAfter, settled: view.settled, hasMore: false, total: 4,
  })
  assert.deepEqual(server.reads, ['a3', 'a0'])
  assert.equal(polled.actions[1].status, 'failed')
  assert.deepEqual(ids(polled.actions), ids(order))
})

test('an ordered merge places new rows after their predecessor and still dedupes', () => {
  const existing = [row(0), row(2), row(4)]
  const merged = mergeActionRows(existing, [row(2), row(3), row(4), row(5)], 'a0')
  assert.deepEqual(ids(merged), ['a0', 'a2', 'a3', 'a4', 'a5'])
  assert.deepEqual(ids(mergeActionRows(existing, [row(1), row(2)], 'a0')), ['a0', 'a1', 'a2', 'a4'])
  assert.deepEqual(ids(mergeActionRows([row(1)], [row(0), row(1)], null)), ['a0', 'a1'])
  assert.equal(mergeActionRows(existing, [existing[1], existing[2]], 'a0'), existing)
})

test('a page without a settled row keeps the resume point', async () => {
  const order = Array.from({ length: 3 }, (_, index) => row(index))
  const server = cursorLedger(order)
  server.horizon = 0
  const view = await readActionsAfter([], { fetchAfter: server.fetchAfter, settled: null })
  assert.deepEqual(ids(view.actions), ids(order))
  assert.equal(view.settled, null)
  server.horizon = 1
  const later = await readActionsAfter(view.actions, { fetchAfter: server.fetchAfter, settled: 'a0' })
  assert.equal(later.settled, 'a0', 'an empty page after the resume point does not clear it')
})

test('ordered merge and settled cursor advance cleanly when overlapping reads include late-committed rows', () => {
  const fromLoadMore = [row(1), row(2), row(4), row(5)]
  const fromPoll = [row(1), row(2), row(3), row(4)]
  const merged = mergeActionRows(fromLoadMore, fromPoll, null)
  assert.deepEqual(ids(merged), ['a1', 'a2', 'a3', 'a4', 'a5'])
  assert.equal(advanceSettledCursor(merged, 'a2', 'a4'), 'a4')
  assert.equal(advanceSettledCursor(merged, 'a4', 'a2'), 'a4', 'an older settled cursor never regresses')
  assert.equal(advanceSettledCursor(merged, null, 'a2'), 'a2')
  assert.equal(advanceSettledCursor(merged, 'a2', null), 'a2')
})
