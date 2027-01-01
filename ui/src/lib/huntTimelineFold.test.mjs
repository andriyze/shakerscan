import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  formatFoldDuration,
  groupTimelineActions,
  isRoutineFoldableAction,
} from './huntTimelineFold.ts'

function action(id, capability, overrides = {}) {
  return {
    action_id: id,
    capability_name: capability,
    status: 'completed',
    started_at: '2027-01-01T10:00:00Z',
    completed_at: '2027-01-01T10:00:05Z',
    result: {
      observation_count: 2,
      reference_ids: { scan_ids: [], finding_ids: [] },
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
      result: { observation_count: 1, reference_ids: { scan_ids: [], finding_ids: ['f-1'] } },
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

test('isRoutineFoldableAction excludes scan-producing and blocked actions', () => {
  assert.equal(isRoutineFoldableAction(action('s1', 'templates.scan', {
    result: { observation_count: 1, reference_ids: { scan_ids: ['scan-1'], finding_ids: [] } },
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
