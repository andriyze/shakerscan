import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  PALETTE_ROUTES,
  filterPaletteRoutes,
  isCommandOnlyQuery,
  normalizePaletteQuery,
  shouldTriggerGlobalInboxShortcut,
} from './commandPalette.ts'

test('command palette detects command-only prefix and filters routes by multi-word query', () => {
  assert.equal(isCommandOnlyQuery('> inbox'), true)
  assert.equal(isCommandOnlyQuery('  >scan'), true)
  assert.equal(isCommandOnlyQuery('scan'), false)
  assert.equal(normalizePaletteQuery(' >  dast scan '), 'dast scan')

  const hits = filterPaletteRoutes(PALETTE_ROUTES, '> sarif gate')
  assert.deepEqual(hits.map(item => item.href), ['/scans'])

  const inboxHits = filterPaletteRoutes(PALETTE_ROUTES, 'approvals')
  assert.deepEqual(inboxHits.map(item => item.href), ['/inbox'])
})

test('command palette respects workspace capability gating for managed deployments', () => {
  const allowed = new Set(['/', '/scans', '/findings'])
  const hits = filterPaletteRoutes(PALETTE_ROUTES, '', href => allowed.has(href))
  assert.deepEqual(hits.map(item => item.href), ['/', '/scans', '/findings'])
  assert.deepEqual(filterPaletteRoutes(PALETTE_ROUTES, 'hunt', href => allowed.has(href)), [])
})

test('global Ctrl/Cmd+Shift+U shortcut yields to in-page DecisionQueue on Inbox and Investigations', () => {
  assert.equal(shouldTriggerGlobalInboxShortcut('/inbox', false), false)
  assert.equal(shouldTriggerGlobalInboxShortcut('/inbox', true), false)
  assert.equal(shouldTriggerGlobalInboxShortcut('/investigations', true), false)
  assert.equal(shouldTriggerGlobalInboxShortcut('/investigations', false), true)
  assert.equal(shouldTriggerGlobalInboxShortcut('/hunt', false), true)
  assert.equal(shouldTriggerGlobalInboxShortcut('/findings', false), true)
  assert.equal(shouldTriggerGlobalInboxShortcut('/', false), true)
})
