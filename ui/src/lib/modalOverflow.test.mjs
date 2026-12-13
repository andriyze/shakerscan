import assert from 'node:assert/strict'
import test from 'node:test'

import { measureScrollOverflow, nextModalScrollTop } from './modalOverflow.mjs'

test('non-overflowing modal body reports neither scroll direction', () => {
  const state = measureScrollOverflow({ scrollTop: 0, scrollHeight: 500, clientHeight: 500 })
  assert.deepEqual(state, {
    hasOverflow: false,
    canScrollUp: false,
    canScrollDown: false,
    overflowPx: 0,
  })
})

test('sub-threshold rounding jitter does not show a false scroll cue', () => {
  const state = measureScrollOverflow({ scrollTop: 0, scrollHeight: 502, clientHeight: 500 })
  assert.equal(state.hasOverflow, false)
  assert.equal(state.canScrollDown, false)
})

test('overflowing modal body tracks top, middle, and bottom scroll positions', () => {
  const atTop = measureScrollOverflow({ scrollTop: 0, scrollHeight: 900, clientHeight: 500 })
  assert.equal(atTop.hasOverflow, true)
  assert.equal(atTop.canScrollUp, false)
  assert.equal(atTop.canScrollDown, true)

  const inMiddle = measureScrollOverflow({ scrollTop: 180, scrollHeight: 900, clientHeight: 500 })
  assert.equal(inMiddle.canScrollUp, true)
  assert.equal(inMiddle.canScrollDown, true)

  const atBottom = measureScrollOverflow({ scrollTop: 398, scrollHeight: 900, clientHeight: 500 })
  assert.equal(atBottom.canScrollUp, true)
  assert.equal(atBottom.canScrollDown, false)
})

test('nextModalScrollTop advances cleanly by ~70% viewport and clamps to max scroll', () => {
  assert.equal(nextModalScrollTop({ scrollTop: 0, scrollHeight: 1200, clientHeight: 500 }), 350)
  assert.equal(nextModalScrollTop({ scrollTop: 550, scrollHeight: 1200, clientHeight: 500 }), 700)
})
