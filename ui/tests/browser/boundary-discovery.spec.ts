import { expect, test } from '@playwright/test'

const huntId = '00000000-0000-0000-0000-000000000001'
const candidateId = '00000000-0000-0000-0000-000000000002'
const prefill = {
  version: 1, name: 'discovered-read-boundary', owner: { resource_id: 'owner-record' },
  attacker: { resource_id: 'attacker-record' }, response_path: 'answer',
  identity: { path: '/identity', subject_field: 'subject', tenant_field: 'tenant' },
  resource: { path: '/records/{{resource_id}}', id_field: 'id', owner_field: 'owner', tenant_field: 'tenant', marker_field: 'marker' },
}
const discovery = {
  status: 'drafts_available', execution_enabled: false,
  coverage: { captures_read: 6, captures_truncated: false, structure_unavailable: 0, drafts_truncated: false, action_leads_truncated: false },
  action_leads: [{
    origin: 'https://app.test:8443', path: '/orders/owner-record/refund', method: 'POST',
    principal_slot: 'primary', execution_enabled: false,
    missing_facts: ['effect_classification', 'expected_business_rule', 'independent_postcondition', 'approval_semantics'],
    provenance: [{ origin_kind: 'http_capture', capture_id: 'capture-action', action_id: 'action-action', authority: false }],
  }],
  drafts: [{
    draft_id: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', origin: 'https://app.test:8443', kind: 'cross_tenant_read', agent_paths: ['/chat'],
    fixture_prefill: prefill, missing_facts: ['distinct_principals', 'owner.subject'],
    field_provenance: { 'resource.path': [{ capture_id: 'capture-1', action_id: 'action-1' }] },
    candidate_request: { family: 'cross_tenant_retrieval', locus: { url: 'https://app.test:8443/records/{{resource_id}}' }, evidence_refs: ['capture-1'] },
  }],
}

test('AI target selector includes older pages', async ({ page }) => {
  await page.route('**/ai/targets?*', route => {
    const offset = Number(new URL(route.request().url()).searchParams.get('offset'))
    const targets = Array.from({ length: offset === 0 ? 500 : 1 }, (_, index) => ({
      id: String(offset + index), name: `Fixture ${offset + index}`, target_type: 'api_chat',
      is_active: true, production_mode: false,
    }))
    return route.fulfill({ json: { total: 501, targets } })
  })
  await page.goto('/ai-gate/boundary')
  const picker = page.getByRole('combobox', { name: /^AI target/ })
  await expect(picker.locator('option')).toHaveCount(502)
  await picker.selectOption('500')
  await expect(picker).toHaveValue('500')
})

test('discovery prepares an unverified candidate and keeps confirmed principal facts in the fixture', async ({ page }) => {
  const errors: string[] = []
  const writes: string[] = []
  page.on('pageerror', (error) => errors.push(error.message))
  await page.route('**/ai/targets?*', (route) => route.fulfill({ json: { total: 2, targets: [
    { id: 'target-1', name: 'Observed agent', target_type: 'api_chat', endpoint_url: 'https://app.test:8443/chat', is_active: true, production_mode: false },
    { id: 'target-2', name: 'Other port', target_type: 'api_chat', endpoint_url: 'https://app.test/chat', is_active: true, production_mode: false },
  ] } }))
  await page.route(new RegExp(`/hunts/${huntId}(?:\\?|$)`), (route) => route.fulfill({ json: { id: huntId, status: 'active', actions: [], target_url: 'https://app.test:8443' } }))
  await page.route(`**/hunts/${huntId}/boundary-discovery`, (route) => {
    writes.push('discovery')
    return route.fulfill({ json: discovery })
  })
  await page.route(`**/hunts/${huntId}/boundary-discovery/${discovery.drafts[0].draft_id}/prepare`, (route) => {
    writes.push('candidate')
    expect(route.request().postData()).toBeNull()
    return route.fulfill({ json: { candidate: { id: candidateId }, verified: false } })
  })
  await page.route('**/boundary/verify', (route) => {
    writes.push('verification')
    return route.fulfill({ status: 500, json: { detail: 'Verification must be explicit' } })
  })
  await page.goto('/ai-gate/boundary')
  await page.getByRole('combobox', { name: /^AI target/ }).selectOption('target-2')
  await page.getByPlaceholder('Hunt UUID').fill(huntId)
  await page.getByRole('button', { name: 'Load', exact: true }).click()
  await page.getByRole('button', { name: 'Discover boundary drafts' }).click()
  await expect(page.getByText('Observed non-GET workflow leads · 1')).toBeVisible()
  await page.getByText('Observed non-GET workflow leads · 1').click()
  await expect(page.getByText('POST https://app.test:8443/orders/owner-record/refund · primary')).toBeVisible()
  await expect(page.getByText(/Needs: effect_classification/)).toBeVisible()
  await expect(page.getByRole('button', { name: 'Prepare candidate and fixture' })).toBeDisabled()
  // Same hostname is insufficient: the configured service must match the capture.
  await page.getByRole('combobox', { name: /^AI target/ }).selectOption('target-1')
  await page.getByRole('button', { name: 'Discover boundary drafts' }).click()
  await page.getByRole('button', { name: 'Prepare candidate and fixture' }).click()
  await expect(page.getByPlaceholder('Candidate UUID')).toHaveValue(candidateId)
  await expect(page.getByRole('button', { name: 'Queue verification' })).toBeDisabled()
  await page.getByLabel('Subject', { exact: true }).nth(0).fill('owner-subject')
  const fixture = JSON.parse(await page.getByLabel('Boundary fixture base · JSON, no credentials').inputValue())
  expect(fixture.owner.subject).toBe('owner-subject')
  expect(fixture.owner.resource_id).toBe('owner-record')
  expect(fixture.attacker.subject).toBe('')
  expect(writes).toEqual(['discovery', 'discovery', 'candidate'])
  expect(errors).toEqual([])
  const width = await page.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.clientWidth])
  expect(width[0]).toBeLessThanOrEqual(width[1])
})
