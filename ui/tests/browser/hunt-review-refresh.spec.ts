import { expect, test, type Page } from '@playwright/test'
import type { HuntV2 } from '../../src/lib/huntV2'

import { MOCK_API_ORIGIN, pinMockApiOrigin } from './mock-api-origin'

const hunt = '11111111-1111-4111-8111-111111111111'
const first = '22222222-2222-4222-8222-222222222222'
const later = '33333333-3333-4333-8333-333333333333'
const savedRun: HuntV2 = {
  hunt_id: hunt, target_id: '44444444-4444-4444-8444-444444444444',
  target_kind: 'web', objective: 'Review synthetic saved evidence', status: 'completed',
  budget_profile: 'fast', policy: { active_testing: false }, budget: {}, budget_used: {},
  actions: [], capabilities: [],
}

async function mockHistory(page: Page) {
  let empty = false
  const reads: string[] = []
  await pinMockApiOrigin(page)
  await page.route(`${MOCK_API_ORIGIN}/**`, async route => {
    const path = new URL(route.request().url()).pathname
    // The page also reads its parent run. A health response here crashes the
    // surrounding page before the investigation component can be exercised.
    if (path === `/hunts/${hunt}`) return route.fulfill({ json: savedRun })
    if (path === `/hunts/${hunt}/http-transactions`) return route.fulfill({ json: {
      fidelity: 'complete', fidelity_detail: 'Synthetic empty archive',
      total: 0, archive_total: 0, transactions: [],
    } })
    if (path === `/hunts/${hunt}/query`) {
      const next = route.request().postDataJSON().cursor
      const ids = empty ? [] : next ? [later] : [first]
      return route.fulfill({ json: { hunt_id: hunt, supported: true,
        rows: ids.map(id => ({ node_type: 'authorization_proposal', attributes: { hunt_id: hunt, proposal_id: id } })),
        has_more: !empty && !next, next_cursor: !empty && !next ? 'page-two' : null } })
    }
    if (path.startsWith(`/hunts/${hunt}/authorization-investigations/`)) {
      const id = path.split('/').at(-1)!
      reads.push(id)
      return route.fulfill({ json: { hunt_id: hunt, proposal_id: id, route: `/saved/${id}`,
        explanation: `Saved evidence ${id}`, attempts: [], evidence_needed: [], limitations: [],
        deferral_recorded: false, selected_request_examined: false } })
    }
    // Unrelated widgets may report unavailable, but must never receive a fake
    // successful payload that violates their own response contract.
    return route.fulfill({ status: 404, json: { detail: 'No fixture for this read-only route' } })
  })
  return { reads, clear: () => { empty = true } }
}

test('history refresh reconciles later-page selection and clears empty evidence', async ({ page }) => {
  const errors: string[] = []
  page.on('pageerror', error => errors.push(error.message))
  const state = await mockHistory(page)
  await page.goto(`/hunt?run=${hunt}`)
  const panel = page.getByRole('region', { name: 'Investigation review' })
  const selector = panel.getByLabel('Saved investigation')
  await expect(panel.getByText(`Saved evidence ${first}`, { exact: true })).toBeVisible()
  await panel.getByRole('button', { name: /Load more investigations/ }).click()
  await selector.selectOption(later)
  await expect(panel.getByText(`Saved evidence ${later}`, { exact: true })).toBeVisible()
  await panel.getByRole('button', { name: 'Refresh history', exact: true }).click()
  await expect(selector).toHaveValue(first)
  await expect(panel.getByText(`Saved evidence ${first}`, { exact: true })).toBeVisible()
  await expect(panel.getByText(`Saved evidence ${later}`, { exact: true })).toHaveCount(0)
  const readsBefore = state.reads.length
  await panel.getByRole('button', { name: 'Refresh history', exact: true }).click()
  await expect.poll(() => state.reads.length).toBeGreaterThan(readsBefore)
  state.clear()
  await panel.getByRole('button', { name: 'Refresh history', exact: true }).click()
  await expect(panel.getByText(/No saved authorization proposals/)).toBeVisible()
  await expect(panel.getByText('Latest assessment', { exact: true })).toHaveCount(0)
  await expect(panel.getByText('Reading saved evidence…', { exact: true })).toHaveCount(0)
  expect(errors).toEqual([])
})

test('timeline preserves inspected rows across pages and keeps incomplete outcomes outside folds', async ({ page }) => {
  const actions = ['first', 'second', 'third', 'fourth', 'evidence', 'partial', 'unsuccessful', 'timeout', 'trace'].map(name => ({
    action_id: name, capability_name: name, status: name === 'partial' ? 'partial' : 'completed',
    started_at: '2027-01-01T10:00:00Z', completed_at: '2027-01-01T10:00:05Z',
    result: {
      ok: name !== 'unsuccessful', timed_out: name === 'timeout', partial: name === 'partial',
      observation_count: 1, budget_consumed: {},
      reference_ids: { scan_ids: [], finding_ids: [], candidate_ids: [], evidence_ids: name === 'evidence' ? [later] : [] },
      budget_accounting: { basis: 'exact_settlement', actual: {}, reserved: {}, released: {}, settlement_status: 'succeeded' },
    },
  }))
  await pinMockApiOrigin(page)
  await page.route(`${MOCK_API_ORIGIN}/**`, async route => {
    const { pathname, searchParams } = new URL(route.request().url())
    if (pathname === `/hunts/${hunt}`) {
      const base = { ...savedRun, actions_total: actions.length }
      if (!searchParams.has('actions_limit')) return route.fulfill({ json: { ...base, actions_omitted: true } })
      const more = searchParams.has('actions_after')
      return route.fulfill({ json: {
        ...base, actions: more ? actions.slice(3) : actions.slice(0, 3), actions_has_more: !more,
        actions_next_after: more ? 'trace' : 'third',
      } })
    }
    if (pathname === `/hunts/${hunt}/record`) return route.fulfill({ json: {
      decision_trace: actions.map(row => ({
        action_id: row.action_id, outcome: row.action_id === 'trace' ? { parser_errors: ['Incomplete record'] } : {},
      })),
    } })
    if (pathname === `/hunts/${hunt}/http-transactions`) return route.fulfill({ json: {
      fidelity: 'complete', total: 0, archive_total: 0, transactions: [],
    } })
    return route.fulfill({ status: 404, json: {} })
  })
  await page.goto(`/hunt?run=${hunt}#timeline`)
  const rows = page.getByRole('list', { name: 'Capability actions' })
  const fold = rows.getByRole('button', { name: /Worked for 5s/ })
  await fold.click()
  await rows.getByText('IDs and budget').first().click()
  const ids = rows.getByLabel('Audit identifiers').first()
  await expect(ids).toBeVisible()
  await page.getByRole('button', { name: 'Load more actions' }).click()
  await expect(fold).toContainText('4 routine actions')
  await expect(fold).toHaveAttribute('aria-expanded', 'true')
  await expect(ids).toBeVisible()
  await fold.click()
  await expect(rows.getByText('IDs and budget')).toHaveCount(5)
  const withEvidence = rows.getByRole('listitem').filter({ hasText: '1 evidence object' })
  await expect(withEvidence.getByRole('code')).toHaveText('evidence')
  await withEvidence.getByText('IDs and budget').click()
  await expect(withEvidence.getByText(later, { exact: true })).toBeVisible()
  await expect(rows.getByText('Incomplete record')).toBeVisible()
  await page.getByRole('button', { name: 'Failed or incomplete 4' }).click()
  await expect(rows.locator('code')).toHaveText(['partial', 'unsuccessful', 'timeout', 'trace'])
  await page.getByRole('button', { name: 'All 9' }).click()
  await fold.click()
  await expect(ids).toBeVisible()
})
