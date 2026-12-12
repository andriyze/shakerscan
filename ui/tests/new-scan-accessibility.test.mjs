import assert from 'node:assert/strict'
import fs from 'node:fs'
import test from 'node:test'

const page = fs.readFileSync(
  new URL('../src/app/scan/new/page.tsx', import.meta.url),
  'utf8',
)

test('New Scan labels target entry and exposes selected budget state', () => {
  assert.match(page, /<Field label="Target URL or hostname" required>/)
  assert.match(page, /<Field label="Target URLs \(one per line\)" required>/)
  assert.match(page, /role="group" aria-label="Scan budget"/)
  assert.match(page, /aria-pressed=\{budgetProfile === budget\.value\}/)
})

test('New Scan exposes disclosure and validation state to assistive technology', () => {
  assert.match(page, /<form\s+noValidate\s+onSubmit=\{handleSubmit\}/)
  assert.match(page, /aria-expanded=\{showAdvanced\}/)
  assert.match(page, /aria-controls="advanced-scan-options"/)
  assert.match(page, /id="advanced-scan-options"/)
  // The submit refusal sits beside Run Scan as an alert that is scrolled into view and focused.
  assert.match(page, /ref=\{errorRef\} tabIndex=\{-1\} role="alert"/)
  assert.match(page, /node\.scrollIntoView\(/)
  assert.match(page, /node\.focus\(/)
})

test('New Scan clears stale validation when the operator edits the form', () => {
  assert.match(page, /onChange=\{\(\) => \{ if \(error\) setError\(null\) \}\}/)
  assert.match(page, /setBudgetProfile\(budget\.value\); setError\(null\)/)
})

test('ordinary active scans need one runnable worker, not release-fleet uniformity', () => {
  assert.match(page, /execution_capacity\?\.total_available \?\? currentWorkerCount/)
  assert.match(page, /require_current_workers: false/)
  assert.match(page, /placementPreviewLabel\(topology, runnableWorkerCount\)/)
  assert.match(page, /Expected build:/)
  // Build hashes and plan schema ids stay out of the main text, in a collapsed disclosure.
  assert.match(page, /<summary[^>]*>Technical details<\/summary>/)
  assert.doesNotMatch(page, /Execution topology|Release-authoritative|Resolved families:/)
  assert.match(page, /Reported running builds:/)
  assert.match(page, /activeTesting && !activeWorkerAvailable/)
  assert.doesNotMatch(page, /Active testing is paused until the worker fleet is uniformly current/)
})

test('active testing expresses active coverage intent and requires ownership before submit', () => {
  assert.match(page, /if \(familyPreset === 'passive'\) setFamilyPreset\('standard_active'\)/)
  // Ownership is confirmed on the form unless the target already has a valid standing
  // authorization (new-scan-standing-authorization.test.mjs); credential use always confirms.
  assert.match(page, /const confirmationNeeded = \(activeTesting \|\| credentialUse\) && !standingCoversScan/)
  assert.match(page, /if \(confirmationNeeded && !authorized\)/)
  assert.match(page, /\(confirmationNeeded && !authorized\) \|\|/)
})

test('submission waits for the family preview matching the current controls', () => {
  assert.match(page, /setContractPreviewLoading\(true\)/)
  assert.match(page, /contractPreviewLoading \|\| contractPreviewError \|\| !contractPreview/)
  assert.match(page, /disabled=\{contractPreviewLoading \|\| !contractPreview/)
})
