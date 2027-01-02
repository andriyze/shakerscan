import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  formatFoldDuration,
  groupTimelineActions,
  isRoutineFoldableAction,
  needsTimelineReview,
  timelineReviewTotal,
} from './huntTimelineFold.ts'

function action(id, capability, overrides = {}) {
  return {
    action_id: id,
    capability_name: capability,
    status: 'completed',
    started_at: '2027-01-01T10:00:00Z',
    completed_at: '2027-01-01T10:00:05Z',
    result: {
      ok: true, partial: false, timed_out: false, observation_count: 2,
      reference_ids: { scan_ids: [], finding_ids: [], candidate_ids: [] },
    },
    ...overrides,
  }
}

test('groupTimelineActions folds contiguous routine bursts while keeping failures, running steps, and findings visible', () => {
  const list = [
    action('a1', 'http.request', { started_at: '2027-01-01T10:00:00Z', completed_at: '2027-01-01T10:00:04Z' }),
    action('a2', 'http.request', { started_at: '2027-01-01T10:00:04Z', completed_at: '2027-01-01T10:00:09Z' }),
    action('a3', 'web.crawl', { started_at: '2027-01-01T10:00:09Z', completed_at: '2027-01-01T10:00:25Z' }),
    action('a4', 'sqli.verify', {
      result: { ...action('a4', '').result, reference_ids: { scan_ids: [], finding_ids: ['f-1'], candidate_ids: [] } },
    }),
    action('a5', 'http.request', { status: 'failed' }),
    action('a6', 'http.request'),
    action('a7', 'http.request'),
    action('a8', 'http.request', { status: 'running' }),
  ]

  const segments = groupTimelineActions(list)
  assert.equal(segments.length, 6)
  assert.equal(segments[0].kind, 'fold')
  assert.equal(segments[0].count, 3)
  assert.equal(segments[0].totalDurationMs, 25_000)
  assert.equal(segments[0].totalObservations, 6)
  assert.equal(segments[0].capabilitySummary, 'http.request ×2, web.crawl ×1')
  assert.equal(segments[1].kind, 'action')
  assert.equal(segments[1].action.action_id, 'a4')
  assert.equal(segments[2].kind, 'action')
  assert.equal(segments[2].action.action_id, 'a5')
  // Only 2 routine actions before a8 (below threshold 3), so they remain individual rows.
  assert.equal(segments[3].kind, 'action')
  assert.equal(segments[4].kind, 'action')
  assert.equal(segments[5].kind, 'action')
  assert.equal(segments[5].action.action_id, 'a8')
})

test('evidence-only actions stay visible between routine groups without becoming failures', () => {
  const rows = Array.from({ length: 7 }, (_, index) => action(String(index), 'review'))
  // The first group uses legacy receipts without evidence_ids.
  for (const row of rows.slice(3)) row.result.reference_ids.evidence_ids = []
  rows[3].result.reference_ids.evidence_ids.push('cc75f29a-a474-4b9e-bbd7-b0a37671c811')

  const segments = groupTimelineActions(rows)
  assert.deepEqual(segments.map(segment => segment.kind), ['fold', 'action', 'fold'])
  assert.deepEqual(segments[0].actions, rows.slice(0, 3))
  assert.equal(segments[1].action, rows[3])
  assert.deepEqual(segments[2].actions, rows.slice(4))
  assert.equal(needsTimelineReview(rows[3]), false)
})

test('isRoutineFoldableAction excludes scan-producing and blocked actions', () => {
  assert.equal(isRoutineFoldableAction(action('s1', 'templates.scan', {
    result: { ...action('s1', '').result, reference_ids: { scan_ids: ['scan-1'], finding_ids: [], candidate_ids: [] } },
  })), false)
  assert.equal(isRoutineFoldableAction(action('b1', 'http.request', { status: 'blocked' })), false)
  assert.equal(isRoutineFoldableAction(action('c1', 'http.request', { status: 'completed' })), true)
})

test('formatFoldDuration formats seconds, minutes, and hours cleanly', () => {
  assert.equal(formatFoldDuration(0), '0s')
  assert.equal(formatFoldDuration(12_400), '12s')
  assert.equal(formatFoldDuration(95_000), '1m 35s')
  assert.equal(formatFoldDuration(3_720_000), '1h 2m')
})

test('incomplete, refused, candidate-producing and trace-error rows break a fold', () => {
  const row = action('b', 'review')
  for (const result of [
    { ok: false }, { ok: undefined }, { ok: null }, { timed_out: true }, { partial: true },
    { budget_accounting: { basis: 'refused_at_admission' } },
    { budget_accounting: { basis: 'refused_before_execution' } },
    { budget_accounting: { basis: 'settlement_failed' } },
    { budget_accounting: { basis: 'exact_settlement', settlement_status: 'failed' } },
  ]) {
    const incomplete = { ...row, result: { ...row.result, ...result } }
    assert.equal(needsTimelineReview(incomplete), true)
    assert.equal(isRoutineFoldableAction(incomplete), false)
  }
  assert.equal(isRoutineFoldableAction({ ...row, status: 'partial' }), false)
  assert.equal(needsTimelineReview({ ...row, status: 'running' }), false)
  assert.equal(isRoutineFoldableAction({
    ...row, result: { ...row.result, reference_ids: { ...row.result.reference_ids, candidate_ids: ['candidate'] } },
  }), false)
  const rows = [action('a', 'first'), row, action('c', 'last')]
  const segments = groupTimelineActions(rows, { hasTraceErrors: item => item.action_id === 'b' })
  assert.deepEqual(segments.map(segment => segment.action), rows)
})

test('adding rows keeps the fold key and counts only the union of valid work intervals', () => {
  const rows = [
    action('a', 'a'),
    action('b', 'b', { started_at: '2027-01-01T11:00:00Z', completed_at: '2027-01-01T11:00:05Z' }),
    action('c', 'c', { started_at: '2027-01-01T10:00:02Z', completed_at: '2027-01-01T10:00:10Z' }),
  ]
  const [before] = groupTimelineActions(rows)
  const [after] = groupTimelineActions([...rows, action('d', 'd'), action('e', 'e', { started_at: 'invalid' })])
  assert.equal(before.totalDurationMs, 15_000)
  assert.equal(after.id, before.id)
  assert.equal(after.totalDurationMs, 15_000)
})

test('the page count includes known unsuccessful dispatches before loading their rows', () => {
  const summary = {
    schema_version: 'hunt-outcome-summary/v3', action_statuses: { completed: 6, failed: 1, partial: 1 }, successful_calls: 4,
  }
  const unsuccessful = action('a', 'review')
  unsuccessful.result.ok = false
  const traceError = action('b', 'review')
  assert.equal(timelineReviewTotal([], summary), 4)
  assert.equal(timelineReviewTotal([unsuccessful], summary), 4)
  assert.equal(timelineReviewTotal([unsuccessful, traceError], summary), 5)
  assert.equal(timelineReviewTotal([unsuccessful], { ...summary, schema_version: 'hunt-outcome-summary/v2' }), 3)
})
