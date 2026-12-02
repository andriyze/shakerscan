import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

import {
  acceptBody, anchorKind, evidenceRefs, pendingBadgeText, pendingByTarget, pendingOfKind, proposedRecipe,
  proposedStepCount, proposerLabel, reviewHref, reviewTarget, safeReviewUrl, sourceHuntId, stepSummary,
} from './instructionProposalsModel.mjs'

const TARGET = '00000000-0000-4000-8000-000000000501'
const OTHER = '00000000-0000-4000-8000-000000000502'
const HUNT = '00000000-0000-4000-8000-000000000503'

// The engine's review text for a recipe: indented, key-sorted JSON (api/targets/actions.py review_text).
const recipeText = (steps) => JSON.stringify({ instructions: 'Replay these.', name: 'Checks retained from finished Hunts', parameters: {}, steps }, null, 2)
const STEPS = [
  { capability: 'http.request', input: { method: 'GET', origin: 'https://tv.test', path: '/health' } },
  { capability: 'web.crawl', input: { origin: 'https://tv.test' } },
  { capability: 'javascript.analyze', input: { origin: 'https://tv.test', path: '/static/app.js', max_bytes: 4096 } },
]
const retained = { id: 'p1', target_id: TARGET, target_name: 'Living room TV', status: 'pending', kind: 'saved_action',
  action_operation: 'create', proposed_by: 'hunt:retained-checks', hunt_id: HUNT, methodology: recipeText(STEPS),
  methodology_sha256: 'b'.repeat(64), evidence_refs: [HUNT, 'not-a-record', '<img src=x>'] }
const instructions = { id: 'p2', target_id: OTHER, target_name: 'Router', status: 'pending', kind: 'instructions',
  proposed_by: `hunt:${HUNT}`, methodology: '## Scope\nInspect 8443.', methodology_sha256: 'c'.repeat(64) }

test('a retained-checks proposal reads as its steps, from the exact text accepted', () => {
  const recipe = proposedRecipe(retained)
  assert.equal(recipe.steps.length, 3)
  assert.deepEqual(recipe.steps.map((step) => step.capability), ['http.request', 'web.crawl', 'javascript.analyze'])
  assert.equal(stepSummary(recipe.steps[0]), 'GET https://tv.test/health')
  assert.equal(stepSummary(recipe.steps[1]), 'origin=https://tv.test')
  assert.equal(stepSummary(recipe.steps[2]), 'https://tv.test/static/app.js max_bytes=4096')
  assert.equal(stepSummary({ capability: 'targets.skill.read', input: {} }), 'no input')
  // A deletion has no recipe, nor does unreadable text, nor an instruction proposal.
  assert.equal(proposedRecipe({ ...retained, action_operation: 'delete' }), null)
  assert.equal(proposedRecipe({ ...retained, methodology: '{"steps": oops' }), null)
  assert.equal(proposedRecipe(instructions), null)
})

test('badges count pending proposals and their steps per kind', () => {
  const all = [retained, instructions, { ...retained, id: 'p3', status: 'rejected' }]
  assert.equal(pendingBadgeText(all, 'saved_action'), '1 pending · 3 steps')
  assert.equal(pendingBadgeText(all, 'instructions'), '1 pending')
  assert.equal(pendingBadgeText([], 'saved_action'), '')
  assert.equal(pendingBadgeText(null, 'instructions'), '')
  assert.equal(pendingBadgeText([{ ...retained, methodology: recipeText([STEPS[0]]) }], 'saved_action'), '1 pending · 1 step')
  assert.equal(proposedStepCount(all), 3)
  assert.deepEqual(pendingOfKind(all, 'saved_action').map((item) => item.id), ['p1'])
})

test('the review anchor sits on the first kind with something pending, and always exists', () => {
  assert.equal(anchorKind([retained, instructions]), 'instructions')
  assert.equal(anchorKind([retained]), 'saved_action')
  assert.equal(anchorKind([]), null)
})

test('provenance and references are shown only in their expected shapes', () => {
  assert.equal(proposerLabel(retained), 'Checks retained from finished Hunts')
  assert.equal(proposerLabel(instructions), 'Proposed by a Hunt')
  assert.equal(proposerLabel({ proposed_by: 'operator:alice' }), 'Proposed by an operator')
  assert.equal(sourceHuntId(retained), HUNT)
  assert.equal(sourceHuntId({ hunt_id: 'javascript:alert(1)' }), null)
  assert.deepEqual(evidenceRefs(retained), [HUNT])
})

test('accepting names the digest of the text shown', () => {
  assert.deepEqual(acceptBody(retained), { note: null, methodology_sha256: 'b'.repeat(64) })
})

test('the review list groups pending proposals by target, most first', () => {
  const groups = pendingByTarget([instructions, retained, { ...retained, id: 'p4', kind: 'instructions', methodology: 'x' },
    { ...retained, id: 'p5', status: 'accepted' }, { ...retained, id: 'p6', target_id: '../x' }])
  assert.deepEqual(groups, [
    { targetId: TARGET, name: 'Living room TV', count: 2, steps: 3, instructions: 1 },
    { targetId: OTHER, name: 'Router', count: 1, steps: 0, instructions: 1 },
  ])
  assert.equal(reviewHref(TARGET), `/targets/${TARGET}/asset#pending-proposals`)
})

test('a finish review_url becomes a link only in the shape the engine writes', () => {
  assert.equal(safeReviewUrl(`/targets/${TARGET}/asset#pending-proposals`), `/targets/${TARGET}/asset#pending-proposals`)
  for (const value of ['https://evil.test/targets/x', `//evil.test/targets/${TARGET}/asset#pending-proposals`,
    `/targets/${TARGET}/asset`, 'javascript:alert(1)', null, 42]) {
    assert.equal(safeReviewUrl(value), null, String(value))
  }
})

test('proposal content is rendered as text: no component sets inner HTML', () => {
  for (const file of ['TargetPendingProposals.tsx', 'PendingReviewsBadge.tsx', 'TargetLearnedKnowledge.tsx']) {
    const source = readFileSync(new URL(`../components/targets/${file}`, import.meta.url), 'utf8')
    assert.doesNotMatch(source, /dangerouslySetInnerHTML|innerHTML|ReactMarkdown/, file)
  }
})

test('reviewTarget keeps a linked service UUID when the asset view resolves to its host', () => {
  const host = { id: TARGET, name: 'Living room TV', locator: 'tv.test' }
  const service = { id: OTHER, name: 'Admin API', url: 'https://tv.test:8443' }
  assert.deepEqual(
    reviewTarget(OTHER, { target: host, requested_target_id: OTHER, origins: [service] }),
    { id: OTHER, name: 'Admin API', isServiceOrigin: true, originUrl: 'https://tv.test:8443' },
  )
  assert.deepEqual(
    reviewTarget(OTHER, { target: host, origins: [{ ...service, name: null }] }),
    { id: OTHER, name: 'https://tv.test:8443', isServiceOrigin: true, originUrl: 'https://tv.test:8443' },
  )
  assert.deepEqual(
    reviewTarget(TARGET, { target: host, requested_target_id: TARGET, origins: [service] }),
    { id: TARGET, name: 'Living room TV', isServiceOrigin: false, originUrl: null },
  )
  assert.equal(reviewTarget(TARGET, null), null)
})
