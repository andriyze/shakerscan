import { readFile } from 'node:fs/promises'
import { expect, test, type Page } from '@playwright/test'
import { mockPageApi, serverError, type MockHandler } from './mock-page-api'

const a = '10000000-0000-4000-8000-000000000001'
const b = '10000000-0000-4000-8000-000000000002'
const run = '10000000-0000-4000-8000-000000000003'
const stamp = '2026-12-01T00:00:00.000Z'
const first = { id: a, name: 'Alpha', url: 'https://alpha.example.test', is_active: true }
const second = { id: b, name: 'Beta', url: 'https://beta.example.test', is_active: true }
const asset = { target: first, origins: [{ ...second, authorized: false }], authorization: { approval_receipt_id: 'host-only' } }
const hunt = { hunt_id: run, status: 'active', target_id: a, target_name: first.name, created_at: stamp, objective: 'Alpha session' }
const findings = [{ id: run, target_id: a, title: 'Alpha review', status: 'active', proof_state: 'suspected', last_seen_at: stamp, severity: 'high' }]

async function fixture(page: Page, failed = false, extra: Record<string, MockHandler> = {}) {
  let saves = 0
  return mockPageApi(page, {
    'GET /health': () => ({ status: 'healthy' }),
    'GET /targets/inventory': () => ({ targets: [first, second], total: 2 }),
    [`GET /targets/${a}/asset`]: () => ({ ...asset, requested_target_id: a }),
    [`GET /targets/${b}/asset`]: () => ({ ...asset, requested_target_id: b }),
    'GET /hunts': url => ({ hunts: url.searchParams.has('status') ? [] : [hunt] }),
    'GET /scans': () => ({ scans: [], total: 0 }),
    'GET /timeline': () => ({ events: [] }),
    'GET /findings': () => ({ findings, total: 1 }),
    'GET /hunts/permission-requests': () => ({
      items: [{ id: run, hunt_id: run, title: 'Alpha permission', status: 'pending', created_at: stamp }], has_more: false,
    }),
    'GET /instruction-proposals': () => failed ? serverError() : { proposals: [] },
    [`GET /targets/${a}/instruction-proposals`]: () => ({ proposals: [] }),
    [`GET /targets/${b}/instruction-proposals`]: () => ({ proposals: [] }),
    [`GET /targets/${a}/assessments`]: () => saves ? { revision: 2, notes: 'Concurrent edit' } : { revision: 1, notes: 'Existing text' },
    [`GET /targets/${b}/assessments`]: () => ({ revision: 0, notes: '' }),
    [`PUT /targets/${a}/assessments/notes`]: (_url, request) => {
      expect(request.postDataJSON()).toEqual({ revision: saves + 1, notes: 'My draft' })
      return saves++ === 0 ? { status: 409, json: {} } : { notes: 'My draft', revision: 3 }
    },
    ...extra,
  })
}

test('inbox retains other feeds on error, filters and focuses the next decision without submitting one', async ({ page }) => {
  const api = await fixture(page, true)
  await page.goto('/inbox')
  await expect(page.getByText(/Could not load Proposals/)).toBeVisible()
  const rows = page.getByRole('list', { name: 'Decisions and follow-up' }).getByRole('listitem')
  await expect(rows).toHaveCount(2)
  await page.getByRole('button', { name: 'Next item' }).click()
  await expect(rows.first()).toBeFocused()
  await page.keyboard.press('Control+Shift+u')
  await expect(rows.last()).toBeFocused()
  await page.getByLabel('Filter decisions').fill('permission')
  await expect(rows).toHaveCount(1)
  await expect(rows.getByRole('link', { name: 'Review in Hunt' })).toHaveAttribute('href', `/hunt?run=${run}`)
  expect(api.requests.every(entry => entry.startsWith('GET '))).toBe(true)
  expect(api.unhandled).toEqual([])
})

test('palette drops stale targets during search and applies the sidebar capability gates', async ({ page }) => {
  let release!: () => void
  const pending = new Promise<void>(resolve => { release = resolve })
  const api = await fixture(page, false, {
    'GET /session/capabilities': () => ({
      schema_version: 'session-capabilities/v1', actions: { 'scans.start': false }, pages: { '/credentials': false },
    }),
    'GET /targets/inventory': async url => {
      if (url.searchParams.get('search') !== 'zzbeta') return { targets: [first], total: 1 }
      await pending
      return { targets: [second], total: 1 }
    },
  })
  await page.goto('/inbox')
  await expect(page.getByText('Alpha permission')).toBeVisible()
  const palette = page.getByRole('dialog', { name: 'Command palette' })
  const input = palette.getByRole('combobox')
  const drawer = page.getByRole('button', { name: 'Open navigation' })
  if (await drawer.isVisible()) {
    await drawer.click()
    await page.keyboard.press('Control+k')
    await expect(palette).toBeHidden()
    await page.keyboard.press('Escape')
    await expect(drawer).toBeFocused()
  }
  await page.keyboard.press('Control+k')
  await expect(palette.getByRole('option', { name: /Operator Inbox/ })).toBeVisible()
  for (const term of ['new dast scan', 'fleet', 'credentials']) {
    await input.fill(`> ${term}`)
    await expect(palette.getByRole('option')).toHaveCount(0)
  }
  await input.fill('zzalpha')
  await expect(palette.getByRole('option', { name: /Alpha/ })).toBeVisible()
  try {
    await input.fill('zzbeta')
    await expect(palette.getByRole('option')).toHaveCount(0)
    await input.press('Enter')
    await expect(palette).toBeVisible()
    await expect(page).toHaveURL(/\/inbox$/)
  } finally {
    release()
  }
  await palette.getByRole('option', { name: /Beta/ }).click()
  await expect(page).toHaveURL(new RegExp(`/investigations\\?target=${b}$`))
  expect(api.unhandled).toEqual([])
})

test('shortcuts respect editors, open dialogs, local decision queues and unsaved notes', async ({ page }) => {
  const api = await fixture(page)
  await page.goto(`/investigations?target=${a}&tab=notes`)
  const notes = page.getByLabel('Investigation notes')
  await expect(notes).toHaveValue('Existing text')
  await notes.fill('My draft')
  const palette = page.getByRole('dialog', { name: 'Command palette' })
  await page.keyboard.press('Control+k')
  await expect(palette).toBeHidden()
  await page.getByRole('tab', { name: 'Decisions' }).click()
  const rows = page.getByRole('list', { name: 'Decisions and follow-up' }).getByRole('listitem')
  await page.keyboard.press('Control+Shift+u')
  await expect(rows.first()).toBeFocused()
  await page.keyboard.press('Control+k')
  await palette.getByRole('button', { name: 'Close command palette' }).focus()
  await page.keyboard.press('Control+Shift+u')
  await page.keyboard.press('Escape')
  await expect(rows.first()).toBeFocused()
  await page.keyboard.press('Control+Shift+u')
  await expect(rows.last()).toBeFocused()

  await page.getByRole('tab', { name: 'Notes' }).click()
  const prompts: string[] = []
  page.on('dialog', async dialog => {
    prompts.push(dialog.message())
    await dialog.dismiss()
  })
  await page.keyboard.press('Control+Shift+u')
  await expect.poll(() => prompts).toEqual(['Leave Investigations and discard unsaved notes?'])
  await page.keyboard.press('Control+k')
  await palette.getByRole('option', { name: /Operator Inbox/ }).click()
  await expect.poll(() => prompts.length).toBe(2)
  await page.keyboard.press('Escape')
  await expect(notes).toHaveValue('My draft')
  await notes.fill('Existing text')
  await page.getByRole('tab', { name: 'Timeline' }).click()
  await page.keyboard.press('Control+Shift+u')
  await expect(page).toHaveURL(/\/inbox$/)
  expect(api.unhandled).toEqual([])
})

test('workspace binds notes and permissions to the selected origin and preserves drafts on conflict', async ({ page }) => {
  const api = await fixture(page)
  await page.goto(`/investigations?target=${a}&tab=notes`)
  const notes = page.getByLabel('Investigation notes')
  await expect(notes).toHaveValue('Existing text')
  await notes.fill('My draft')
  await page.getByRole('button', { name: /Beta/ }).click()
  await expect(notes).toHaveValue('')
  await expect(page.getByText('No standing authorization recorded')).toBeVisible()
  await page.getByRole('tab', { name: 'Decisions' }).click()
  await expect(page.getByText('No decisions in the loaded records')).toBeVisible()
  await expect(page.getByText('Alpha permission')).toHaveCount(0)
  await page.getByRole('button', { name: /Alpha/ }).click()
  await expect(page.getByText('Alpha permission')).toBeVisible()
  await page.getByRole('tab', { name: 'Notes' }).click()
  await expect(notes).toHaveValue('My draft')
  await page.getByRole('button', { name: 'Save notes' }).click()
  await expect(page.getByText('Concurrent edit')).toBeVisible()
  await expect(notes).toHaveValue('My draft')
  await page.getByRole('button', { name: 'Keep editing my draft' }).click()
  await page.getByRole('button', { name: 'Save notes' }).click()
  await expect(page.getByText(/Saved revision 3/)).toBeVisible()
  expect(api.unhandled).toEqual([])
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true)
})

test('freeze a pair, compare versions and preview only the approved model input before sending', async ({ page }) => {
  const path = `/targets/${a}/assessments`
  const base = { id: a, target_id: a, created_at: stamp, digest: '1'.repeat(64), finding_count: 1 }
  const version = { ...base, id: b, digest: '2'.repeat(64) }
  const provider = { id: 'primary', route: '4'.repeat(64), origin: 'https://model.example.test', model: 'Fixture' }
  const preview = {
    observations: {
      status_code: 403, response_status: 403, baseline_status: 200, control_status: 200, http_status: 403,
      payload_executed: false, browser_verified: false, authenticated: false, matched: false, control_matched: false,
      reproduced: false, truncated: false, partial: false, timed_out: false, blocked: true, method: 'GET',
    },
    evidence_objects: 1, scan_verified: false, hunt_verified: true, paired_run_selected: true,
  }
  const finding = {
    id: run, fingerprint: '3'.repeat(64), title: 'Private finding title', severity: 'high', proof: 'verified', status: 'active',
    evidence_digest: '5'.repeat(64), references: [{ id: a, digest: '9'.repeat(64) }], observations: preview.observations,
    review_input: preview, sources: ['hunt'], retest: 'completed', retest_verdict: 'likely_fixed',
  }
  const opinion = { reviewer: provider, finding_id: run, verdict: 'uncertain', severity: 'unknown', explanation: 'More context needed.', limitations: 'Partial evidence.' }
  let saved = false
  let sent = false
  const api = await fixture(page, false, {
    [`GET ${path}`]: () => ({
      notes: 'Confidential project notes', revision: 1, providers: [provider], snapshots: saved ? [version, base] : [base],
      scans: [{ id: b, created_at: stamp }], hunts: [{ id: run, created_at: stamp }],
    }),
    [`GET ${path}/snapshots/${a}`]: () => ({ ...base, findings: [{ ...finding, retest_verdict: 'inconclusive' }], comparison: null, reviews: [] }),
    [`GET ${path}/snapshots/${b}`]: () => ({ ...version, findings: [finding], reviews: sent ? [opinion] : [],
      comparison: { scan_id: b, hunt_id: run, scan_seconds: 40, hunt_seconds: 90, scan: 1, hunt: 2, comparable: true,
        shared: 1, scan_only: 0, hunt_only: 1, combined: 2, increase_percent: 100 } }),
    [`POST ${path}/snapshots`]: (_url, request) => {
      expect(request.postDataJSON()).toEqual({ scan_id: b, hunt_id: run, comparable: true })
      saved = true
      return version
    },
    [`POST ${path}/reviews`]: (_url, request) => {
      expect(request.postDataJSON()).toEqual({ snapshot_id: b, digest: version.digest, finding_id: run, provider: 'primary', route: provider.route })
      sent = true
      return opinion
    },
  })
  await page.goto(`/investigations?target=${a}&tab=review`)
  await expect(page.getByText(finding.title)).toBeVisible()
  await page.getByRole('combobox', { name: 'Scan', exact: true }).selectOption(b)
  const save = page.getByRole('button', { name: 'Save assessment version' })
  await expect(save).toBeDisabled()
  await page.getByRole('combobox', { name: 'Hunt', exact: true }).selectOption(run)
  await page.getByRole('checkbox', { name: /I confirmed/ }).check()
  await save.click()
  await expect(page.getByText('Changed', { exact: true })).toBeVisible()
  await expect(page.getByText('Hunt only', { exact: true })).toBeVisible()
  await expect(page.getByRole('link', { name: 'Scan runtime · 40s' })).toHaveAttribute('href', `/scans/${b}`)
  await expect(page.getByRole('link', { name: 'Hunt elapsed time · 90s' })).toHaveAttribute('href', `/hunt?run=${run}`)
  const terms = page.getByLabel(/Custom literal terms/)
  const masks = 'Private\ncontext'
  await terms.fill(masks)
  await page.getByLabel('Independent reviewer').selectOption(provider.route)
  await page.getByText(finding.title).click()
  await expect(page.getByText(/Retest status · completed · Retest verdict · inconclusive/)).toBeVisible()
  await expect(page.getByText(/Retest status · completed · Retest verdict · likely fixed/)).toBeVisible()
  await page.getByRole('button', { name: 'Preview reviewer input' }).click()
  const dialog = page.getByRole('dialog', { name: 'Request an independent opinion?' })
  await expect(dialog).toBeVisible()
  expect(JSON.parse(await dialog.locator('code').innerText())).toEqual(preview)
  await expect(dialog).not.toContainText(finding.title)
  await expect(dialog).not.toContainText('Confidential project notes')
  await expect(dialog).toContainText(provider.origin)
  expect(sent).toBe(false)
  const confirm = dialog.getByRole('button', { name: 'Send for review' })
  await expect(confirm).toBeInViewport({ ratio: 1 })
  const input = dialog.locator('code')
  await input.focus()
  await page.keyboard.press('End')
  await expect.poll(() => input.evaluate(el => el.scrollTop)).toBeGreaterThan(0)
  await page.setViewportSize({ width: 640, height: 320 })
  await expect(dialog).toBeInViewport({ ratio: 1 })
  await confirm.scrollIntoViewIfNeeded()
  await expect(confirm).toBeInViewport({ ratio: 1 })
  await confirm.click()
  await expect(page.getByText('More context needed.')).toBeAttached()
  expect(sent).toBe(true)
  await expect(terms).toHaveValue(masks)
  await page.getByLabel('Compare against').selectOption('')
  await expect(page.getByText('Changed', { exact: true })).toHaveCount(0)
  await expect(terms).toHaveValue(masks)
  const refreshed = page.waitForResponse(response => new URL(response.url()).pathname === `${path}/snapshots/${b}`)
  await page.getByRole('tabpanel').getByRole('button', { name: 'Refresh', exact: true }).click()
  await refreshed
  await expect(terms).toHaveValue(masks)
  await page.getByText(/Preview exported Markdown/).click()
  const report = page.getByRole('tabpanel').locator('pre')
  await expect(report).toContainText('█ finding title')
  await expect(report).toContainText('More █ needed.')
  await expect(report).not.toContainText(/Private|context/)
  await page.getByLabel('Selected version').selectOption(a)
  await expect(terms).toHaveValue('')
  expect(api.unhandled).toEqual([])
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true)
})

test('compare proof credit and reject incomplete current or baseline details against history', async ({ page }) => {
  const path = `/targets/${a}/assessments`
  const base = { id: a, target_id: a, created_at: stamp, digest: '1'.repeat(64), finding_count: 1 }
  const current = { ...base, id: b, digest: '2'.repeat(64) }
  const finding = { ...findings[0], fingerprint: '3'.repeat(64), proof: 'verified',
    evidence_digest: '5'.repeat(64), references: [], observations: { cwe: 'CWE-20' }, sources: ['scan'] }
  let short = ''
  await fixture(page, false, {
    [`GET ${path}`]: () => ({ snapshots: [current, base], scans: [], hunts: [], providers: [] }),
    // Older engines omitted the detail count. Only history can tell whether a row was dropped.
    [`GET ${path}/snapshots/${a}`]: () => ({ ...base, finding_count: undefined, comparison: null, reviews: [],
      findings: short === a ? [] : [finding] }),
    [`GET ${path}/snapshots/${b}`]: () => ({ ...current, comparison: null, reviews: [],
      findings: short === b ? [] : [{ ...finding, sources: ['hunt'] }] }),
  })
  await page.goto(`/investigations?target=${a}&tab=review`)
  await page.getByLabel('Compare against').selectOption(a)
  await page.getByText('Changed', { exact: true }).click()
  await expect(page.getByText('Proof source · scan')).toBeVisible()
  await expect(page.getByText('Proof source · hunt')).toBeVisible()
  await page.getByText(/Preview exported Markdown/).click()
  await expect(page.locator('pre')).toContainText('Proof: hunt · Changed')
  for (const id of [a, b]) {
    short = id
    const refresh = page.getByRole('tabpanel').getByRole('button', { name: 'Refresh', exact: true })
    await refresh.click()
    await expect(page.getByText(/This assessment is incomplete/)).toBeVisible()
    await expect(page.getByText(/Preview exported Markdown/)).toHaveCount(0)
    await expect(page.getByRole('button', { name: /Copy Markdown|Download .md/ })).toHaveCount(0)
    short = ''
    await refresh.click()
    await expect(page.getByRole('button', { name: 'Copy Markdown' })).toBeEnabled()
  }
})

test('assessment history stays available without exposing comparison controls when Hunt is disabled', async ({ page }) => {
  const path = `/targets/${a}/assessments`
  const version = { id: b, target_id: a, created_at: stamp, digest: '1'.repeat(64), finding_count: 1 }
  await fixture(page, false, {
    'GET /session/capabilities': () => ({
      schema_version: 'session-capabilities/v1', role: 'operator', default: 'allow', actions: {}, pages: { '/hunt': false },
    }),
    [`GET ${path}`]: () => ({
      snapshots: [version], scans: [{ id: a, created_at: stamp }], hunts: [{ id: run, created_at: stamp }],
      providers: [{ id: 'primary', route: '4'.repeat(64), origin: 'https://model.example.test', model: 'Fixture' }],
    }),
    [`GET ${path}/snapshots/${b}`]: () => ({
      ...version, comparison: { scan_id: a, hunt_id: run, scan: 0, hunt: 1, comparable: false }, reviews: [],
      findings: [{ ...findings[0], fingerprint: '3'.repeat(64), proof: 'verified', evidence_digest: '5'.repeat(64),
        references: [], observations: {}, sources: ['hunt'] }],
    }),
  })
  await page.goto(`/investigations?target=${a}&tab=review`)
  await expect(page.getByRole('tab', { name: 'Hunts' })).toHaveCount(0)
  await expect(page.getByText('Alpha review')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Save assessment version' })).toBeEnabled()
  await expect(page.getByRole('combobox', { name: /^(Scan|Hunt|Filter by proof source)$/ })).toHaveCount(0)
  await expect(page.getByText('What did Hunt add?')).toHaveCount(0)
  await expect(page.locator('summary', { hasText: 'Alpha review' })).not.toContainText(/hunt/i)
  await page.getByText(/Preview exported Markdown/).click()
  await expect(page.locator('pre')).toContainText('Alpha review')
  await expect(page.locator('pre')).not.toContainText(/hunt/i)
  await expect(page.getByLabel('Independent reviewer')).toHaveCount(0)
})

test('saving after permissions change clears a baseline no longer listed', async ({ page }) => {
  const path = `/targets/${a}/assessments`
  const old = { id: a, target_id: a, created_at: stamp, digest: '1'.repeat(64), finding_count: 0 }
  const current = { ...old, id: b, digest: '2'.repeat(64) }
  let saved = false
  let staleReads = 0
  await fixture(page, false, {
    [`GET ${path}`]: () => ({ snapshots: [saved ? current : old], hunts: [], scans: [], providers: [] }),
    [`GET ${path}/snapshots/${a}`]: () => {
      if (saved) { staleReads++; return { status: 403, json: { detail: 'Hunt disabled' } } }
      return { ...old, findings: [], reviews: [], comparison: null }
    },
    [`POST ${path}/snapshots`]: () => { saved = true; return current },
    [`GET ${path}/snapshots/${b}`]: () => ({ ...current, findings: [], reviews: [], comparison: null }),
  })
  await page.goto(`/investigations?target=${a}&tab=review`)
  await expect(page.getByText(old.digest, { exact: false })).toBeVisible()
  await page.getByRole('button', { name: 'Save assessment version' }).click()
  await expect(page.getByText(current.digest, { exact: false })).toBeVisible()
  await expect(page.getByLabel('Compare against')).toHaveValue('')
  expect(staleReads).toBe(0)
})

test('managed inbox surfaces only matching report handoffs and viewers see no report requests', async ({ page }) => {
  const campaign = 'cmp_0123456789abcdef'
  const link = `/_enterprise/#reports?campaign=${campaign}&review=4`
  let reads = 0
  let role = 'operator'
  await page.addInitScript(() => {
    window.__SHAKERSCAN_CAPABILITIES__ = {
      schema: 'shakerscan.workspace-capabilities/v1', mode: 'managed', edition: 'Enterprise',
      features: { targets: { state: 'enabled' } }, navigation: { '/targets': 'targets', '/investigations': 'targets', '/inbox': 'targets' },
      ui_routes: ['/targets', '/investigations', '/inbox'],
    }
  })
  await page.route('**/_enterprise/reports/reviews/inbox', route => {
    reads += 1
    const item = { campaign_id: campaign, version: 4, link, kind: 'report_review', created_at: 1798761600 }
    return route.fulfill({ json: { items: [item, { ...item, version: 5 }, { ...item, link: '//invalid.example.test/' }], truncated: false } })
  })
  await fixture(page, false, {
    'GET /session/capabilities': () => ({ schema_version: 'session-capabilities/v1', role, default: role === 'viewer' ? 'deny' : 'allow', actions: {}, pages: {} }),
  })
  await page.goto('/inbox')
  await expect(page.getByRole('link', { name: 'Open report' })).toHaveAttribute('href', link)
  expect(reads).toBeGreaterThan(0)
  const before = reads
  role = 'viewer'
  await page.reload()
  await expect(page.getByText('No decisions in the loaded records')).toBeVisible()
  await expect(page.getByRole('link', { name: 'Open report' })).toHaveCount(0)
  expect(reads).toBe(before)
})

test('managed draft blocks every export on a masking error and recovers without exposing raw text', async ({ page }) => {
  const path = `/targets/${a}/assessments`
  const version = { id: b, target_id: a, digest: 'a'.repeat(64), created_at: stamp, finding_count: 1 }
  await page.addInitScript(() => {
    window.__SHAKERSCAN_CAPABILITIES__ = {
      schema: 'shakerscan.workspace-capabilities/v1', mode: 'managed', edition: 'Enterprise',
      features: { targets: { state: 'enabled' } },
      navigation: { '/targets': 'targets', '/investigations': 'targets' }, ui_routes: ['/targets', '/investigations'],
    }
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: async (text: string) => { document.body.dataset.copied = text } },
    })
  })
  const api = await fixture(page, false, {
    'GET /session/capabilities': () => ({
      schema_version: 'session-capabilities/v1', role: 'viewer', default: 'allow', actions: { 'knowledge.decide': false }, pages: {},
    }),
    [`GET ${path}`]: () => ({ snapshots: [version], scans: [], hunts: [], providers: [] }),
    [`GET ${path}/snapshots/${b}`]: () => ({
      ...version, reviews: [], comparison: null, findings: [{
        id: run, title: 'R&D client@example.org', severity: 'high', proof: 'verified', status: 'active',
        fingerprint: 'b'.repeat(64), evidence_digest: 'c'.repeat(64), sources: [], references: [], observations: {},
      }],
    }),
  })
  await page.goto(`/investigations?target=${a}&tab=review`)
  const terms = page.getByLabel(/Custom literal terms/)
  const copy = page.getByRole('button', { name: 'Copy Markdown' })
  const download = page.getByRole('button', { name: 'Download .md' })
  const show = page.getByText(/Preview exported Markdown/)
  await show.click()
  await expect(page.locator('pre')).not.toContainText('client@example.org')
  await terms.fill(Array.from({ length: 65 }, (_, i) => 'term' + i).join('\n'))
  await expect(page.getByText(/Use at most 64/)).toBeVisible()
  await expect(copy).toBeDisabled()
  await expect(download).toBeDisabled()
  await expect(show).toHaveCount(0)
  await expect(page.locator('pre')).toHaveCount(0)
  await terms.fill('R&D')
  await show.click()
  const expected = await page.locator('pre').innerText()
  expect(expected).toContain('Internal draft · Unapproved for client delivery')
  expect(expected).not.toMatch(/R&D|R&amp;D|client@example/)
  await copy.click()
  await expect.poll(() => page.evaluate(() => document.body.dataset.copied)).toBe(expected)
  const pending = page.waitForEvent('download')
  await download.click()
  const file = await pending
  expect(file.suggestedFilename()).toMatch(/^internal-draft-/)
  expect(await readFile(await file.path(), 'utf8')).toBe(expected)
  expect(api.unhandled).toEqual([])
})
