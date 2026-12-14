import { expect, test } from '@playwright/test'

import { mockPageApi, type MockHandler } from './mock-page-api'
import { auditDialog, visitAndAuditPage } from './page-quality'

const now = '2026-12-12T10:00:00Z'
const hostId = '11111111-1111-4111-8111-111111111000'
const httpsId = '11111111-1111-4111-8111-111111111001'
const httpId = '11111111-1111-4111-8111-111111111002'
const altPortId = '11111111-1111-4111-8111-111111111003'
const otherDomainId = '22222222-2222-4222-8222-222222222001'

function makeAsset(id: string, url: string, assetId = hostId) {
  return {
    id,
    asset_id: assetId,
    name: url,
    url,
    locator: url.replace(/^https?:\/\//, ''),
    root_domain: 'mriyaamrclub.com',
    is_active: true,
    environment: 'production',
    connected_device: false,
    origin_count: 0,
    service_count: 0,
    active_findings_count: 0,
    created_at: now,
    updated_at: now,
  }
}

const httpsAsset = makeAsset(httpsId, 'https://mriyaamrclub.com')
const httpAsset = makeAsset(httpId, 'http://mriyaamrclub.com')
const altPortAsset = makeAsset(altPortId, 'https://mriyaamrclub.com:8443')

test('credentials target picker hides alternate port clutter by default, puts https first, and modal supports Select all + endpoint validation', async ({ page }) => {
  const inventoryQueries: URLSearchParams[] = []
  let createCalls = 0

  const routes: Record<string, MockHandler> = {
    '/health': () => ({ status: 'healthy' }),
    '/targets/inventory': (url) => {
      inventoryQueries.push(new URLSearchParams(url.searchParams))
      const excludeAlt = url.searchParams.get('exclude_alt_ports') === 'true'
      const search = (url.searchParams.get('search') || '').toLowerCase()
      // Server returns http before https alphabetically; picker must still surface https first.
      const pool = excludeAlt ? [httpAsset, httpsAsset] : [httpAsset, altPortAsset, httpsAsset]
      const items = search ? pool.filter((item) => item.url.toLowerCase().includes(search)) : pool
      return { items, next_cursor: null, has_more: false, total_kind: 'none', generated_at: now }
    },
    '/credential-profiles/library': () => ({ profiles: [], total: 0 }),
    '/credential-profiles': (_url, req) => {
      if (req.method() === 'POST') {
        createCalls += 1
        return { profile: { id: '33333333-3333-4333-8333-333333333333' } }
      }
      return { profiles: [], total: 0 }
    },
    '/credential-profiles/capabilities': () => ({
      capabilities: [
        { name: 'web.probe', risk_tier: 'read_only', requires_active_approval: false, default: true, description: 'Passive HTTP fingerprint.' },
        { name: 'templates.scan', risk_tier: 'active', requires_active_approval: true, default: false, description: 'Active Nuclei templates.' },
        { name: 'http.replay', risk_tier: 'active', requires_active_approval: true, default: false, description: 'Replay HTTP requests.' },
      ],
      safe_defaults: ['web.probe'],
    }),
  }

  await mockPageApi(page, routes)
  await visitAndAuditPage(page, '/credentials', 600)

  // 1. Search "mriya" in Target picker: sends exclude_alt_ports=true and orders https:// BEFORE http://
  await page.getByLabel('Target', { exact: true }).click()
  const searchInput = page.getByRole('combobox', { name: /Search targets/ })
  await searchInput.fill('mriya')
  const listbox = page.getByRole('listbox')
  const options = listbox.getByRole('option')
  await expect(options.filter({ hasText: 'https://mriyaamrclub.com' })).toBeVisible()
  // The first non-"All targets" option must be the standard https:// origin, not http:// or :8443.
  await expect.poll(() => inventoryQueries.some((q) => q.get('search') === 'mriya' && q.get('exclude_alt_ports') === 'true')).toBe(true)
  const optionTexts = await options.allInnerTexts()
  const nonEmpty = optionTexts.filter((text) => !text.includes('All targets'))
  expect(nonEmpty[0]).toContain('https://mriyaamrclub.com')
  expect(nonEmpty.join('\n')).not.toContain(':8443')

  // Typing ":8443" turns off exclude_alt_ports and surfaces the discovered alternate port cleanly.
  await searchInput.fill(':8443')
  await expect.poll(() => inventoryQueries.some((q) => q.get('search') === ':8443' && q.get('exclude_alt_ports') === null)).toBe(true)
  await expect(options.filter({ hasText: 'https://mriyaamrclub.com:8443' })).toBeVisible()
  await expect(listbox.getByText('Discovered alternate ports')).toBeVisible()
  await page.keyboard.press('Escape')

  // 2. "+ New profile" is clickable even when "All targets" is selected, and modal has Home target + endpoint validation + Select all.
  await page.getByRole('button', { name: 'New profile' }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog).toBeVisible()
  // The panel receives initial focus outside the form's tab order.
  await expect(dialog).toBeFocused()
  const create = dialog.getByRole('button', { name: 'Create profile' })
  await expect(create).toBeEnabled()
  await page.keyboard.press('Shift+Tab')
  await expect(create).toBeFocused()
  await page.keyboard.press('Tab')
  await expect(dialog.getByRole('button', { name: 'Close', exact: true })).toBeFocused()
  const homeTargetTrigger = dialog.getByLabel('Home target')
  await expect(homeTargetTrigger).toBeVisible()

  // Pressing Escape while the Home target dropdown is open closes ONLY the dropdown, never the parent modal.
  await homeTargetTrigger.click()
  await expect(page.getByRole('listbox')).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.getByRole('listbox')).toBeHidden()
  await expect(dialog).toBeVisible()

  await page.getByLabel('Authentication type').selectOption('form_login')
  // Password label is shown instead of generic "Secret" for form_login.
  await expect(page.getByLabel('Password')).toBeVisible()
  await page.getByLabel('Profile name').fill('Member login')
  await page.getByLabel('Username').fill('alice')
  await page.getByLabel('Login / token endpoint').fill('b')

  // Clicking "Select all" checks every capability and reveals the active elevation confirmation right above the list.
  const selectAllBtn = dialog.getByRole('button', { name: 'Select all' })
  await expect(dialog.getByText('1 of 3 selected')).toBeVisible()
  await expect(selectAllBtn).toBeVisible()
  // Regression guard: on desktop viewports, modal fits cleanly with zero vertical clipping and Select all inside bounds.
  if ((page.viewportSize()?.width ?? 1280) >= 1024 && (page.viewportSize()?.height ?? 720) >= 700) {
    await auditDialog(page, dialog, { noVerticalOverflow: true })
    const btnBox = await selectAllBtn.boundingBox()
    const dialogBox = await dialog.boundingBox()
    expect(btnBox).not.toBeNull()
    expect(dialogBox).not.toBeNull()
    expect(btnBox!.y + btnBox!.height).toBeLessThanOrEqual(dialogBox!.y + dialogBox!.height)
  } else {
    await auditDialog(page, dialog)
  }

  await selectAllBtn.click()
  await expect(dialog.getByText('3 of 3 selected')).toBeVisible()
  await expect(dialog.getByText('I explicitly elevate this profile for the selected active capabilities')).toBeVisible()

  // Client-side validation catches missing Home target AND malformed endpoint "b" without hitting the server,
  // and auditDialog proves BOTH invalid controls render real computed red borders (not grey).
  await dialog.getByRole('button', { name: 'Create profile' }).click()
  await expect(dialog.getByText('Choose the target this credential belongs to.')).toBeVisible()
  await expect(dialog.getByText(/Use a same-origin path starting with \//)).toBeVisible()
  const endpointInput = dialog.getByLabel('Login / token endpoint')
  await expect(endpointInput).toHaveAttribute('aria-invalid', 'true')
  await auditDialog(page, dialog, { expectInvalidControls: 2 })
  expect(createCalls).toBe(0)

  // On a constrained viewport where the modal DOES overflow, Modal renders an explicit scroll cue that advances scrollTop.
  const originalViewport = page.viewportSize()
  if (originalViewport && originalViewport.height >= 640) {
    await page.setViewportSize({ width: originalViewport.width, height: 480 })
    const cue = dialog.locator('[data-modal-scroll-cue="true"]')
    await expect(cue).toBeVisible()
    await auditDialog(page, dialog)
    await cue.click()
    await expect.poll(async () => dialog.locator('[data-modal-body="true"]').evaluate((el) => el.scrollTop)).toBeGreaterThan(0)
    await page.setViewportSize(originalViewport)
  }

  // Switching the secret format must clear the previous material.
  await page.getByLabel('Password').fill('fixture-only')
  await page.getByLabel('Authentication type').selectOption('bearer_token')
  await expect(page.getByRole('dialog').getByLabel(/^Secret/)).toHaveValue('')
  await expect(page.getByText('1 of 3 selected')).toBeVisible()
  await page.getByRole('button', { name: 'Select all' }).click()
  const elevation = page.getByRole('checkbox', { name: /I explicitly elevate/ })
  await elevation.check()
  await page.getByRole('checkbox', { name: /http\.replay/ }).uncheck()
  await expect(elevation).not.toBeChecked()
  await page.getByRole('dialog').getByRole('button', { name: 'Cancel' }).click()
  await page.getByRole('button', { name: 'New profile' }).click()
  await expect(page.getByLabel('Profile name')).toHaveValue('')
})

test('ASM supports bulk domain authorization in rollup and reuses standing authorization with one-click improve', async ({ page }) => {
  const bulkRequests: unknown[] = []
  const improveRequests: unknown[] = []
  let domainAuthorized = false

  const targetA = {
    id: httpsId,
    url: 'https://app.mriyaamrclub.com',
    name: 'app.mriyaamrclub.com',
    root_domain: 'mriyaamrclub.com',
    is_root: false,
    discovery_source: 'manual',
    is_active: true,
    total_scans: 2,
    active_findings_count: 1,
    created_at: now,
    asm_coverage: { total: 10, tested: 2, untested: 8, denominator: 10, coverage: 0.2, coverage_basis: 'endpoint_status' },
  }
  const targetB = {
    ...targetA,
    id: otherDomainId,
    url: 'https://api.mriyaamrclub.com',
    name: 'api.mriyaamrclub.com',
    asm_coverage: { total: 6, tested: 0, untested: 6, denominator: 6, coverage: 0, coverage_basis: 'endpoint_status' },
  }

  const routes: Record<string, MockHandler> = {
    '/health': () => ({ status: 'healthy' }),
    '/workers': () => ({ count: 2, workers: [] }),
    '/domains': () => ({ domains: ['mriyaamrclub.com'] }),
    '/targets/grouped': () => ({
      items: [{
        root_domain: 'mriyaamrclub.com',
        root_target: null,
        subdomains: [
          { ...targetA, authorized_for_active_testing: domainAuthorized },
          { ...targetB, authorized_for_active_testing: domainAuthorized },
        ],
        subdomain_count: 2,
        total_count: 2,
      }],
      next_cursor: null,
      has_more: false,
      total: 1,
      total_kind: 'exact',
      generated_at: now,
    }),
    '/targets/authorization/bulk': (_url, req) => {
      bulkRequests.push(req.postDataJSON())
      domainAuthorized = true
      return {
        status: 'ok',
        authorized_count: 2,
        already_authorized_count: 0,
        failed_count: 0,
        remaining_unauthorized: 0,
        target_ids: [httpsId, otherDomainId],
        failed: [],
      }
    },
    [`/targets/${httpsId}`]: () => ({
      ...targetA,
      authorized_for_active_testing: true,
      authorization: { approval_receipt_id: '44444444-4444-4444-8444-444444444444', approved_by: 'operator', standing: true },
    }),
    [`/targets/${httpsId}/asm/endpoints`]: () => ({
      endpoints: [],
      coverage: { total: 10, tested: 2, untested: 8, in_progress: 0, stale: 0, gone: 0, denominator: 10, coverage: 0.2 },
    }),
    [`/targets/${httpsId}/asm/gaps`]: () => ({
      claimable: 8,
      last_attempt_status: {},
      recommendation: { next_action: 'test', label: 'Test next endpoint batch', reason: '8 endpoints are untested.', blockers: [] },
      by_auth_state: {},
      by_param_location: {},
      sample_gaps: [],
    }),
    [`/targets/${httpsId}/asm/activity`]: () => ({ activity: [], timeline: [] }),
    [`/targets/${httpsId}/asm/policy`]: () => ({ enabled: false, config: { batch_size: 25, stale_days: 30, min_interval_minutes: 60, daily_endpoint_cap: 100, recon_interval_hours: 24, max_requests_per_hour_per_domain: 100, exploit_depth: false } }),
    [`/targets/${httpsId}/asm/diff`]: () => ({ total_new: 0, endpoints: [] }),
    '/asm/check-families': () => ({ families: [], default: 'all', asm_focus_allowed: [] }),
    [`/targets/${httpsId}/asm/improve`]: (_url, req) => {
      improveRequests.push(req.postDataJSON() || {})
      return { action: 'test', scan_id: '55555555-5555-4555-8555-555555555555', status: 'queued', batch_size: 8 }
    },
  }

  await mockPageApi(page, routes)
  await visitAndAuditPage(page, '/asm', 600)

  // Rollup shows unauthorized badges and a 1-click bulk Authorize button.
  await expect(page.getByText('Not authorized').first()).toBeVisible()
  await page.getByRole('button', { name: 'Authorize 2 targets' }).click()
  await expect(page.getByRole('dialog')).toBeVisible()
  await page.getByRole('dialog').getByRole('button', { name: 'Authorize 2 targets' }).click()
  await expect(page.getByText('Authorized', { exact: true }).first()).toBeVisible()
  expect(bulkRequests).toHaveLength(1)

  // Opening an authorized target (app.mriyaamrclub.com) shows the green standing-authorization banner and allows 1-click Improve coverage with NO manual receipt!
  await page.getByRole('row', { name: /app\.mriyaamrclub\.com/ }).getByRole('button', { name: 'View' }).click()
  await expect(page.getByTestId('asm-standing-auth-banner')).toBeVisible()
  await expect(page.getByTestId('asm-standing-auth-banner')).toContainText('Standing authorization active')
  const improveBtn = page.getByRole('button', { name: /Test next endpoint batch|Improve coverage/ }).first()
  await expect(improveBtn).toBeEnabled()
  await improveBtn.click()
  await expect.poll(() => improveRequests.length).toBe(1)
  expect((improveRequests[0] as Record<string, unknown>).approval_receipt_id).toBeUndefined()
})

test('one approval sends only reviewed IDs in batches of 500', async ({ page }) => {
  const batches: string[][] = []
  const items = Array.from({ length: 21 }, (_, group) => {
    const root = `group${group}.example`
    const subdomains = Array.from({ length: group === 20 ? 1 : 25 }, (_, index) => ({
      id: `11111111-1111-4111-8111-${String(group * 25 + index).padStart(12, '0')}`,
      name: `app${index}.${root}`, url: `https://app${index}.${root}`, root_domain: root,
      authorized_for_active_testing: false, is_active: true, created_at: now, total_scans: 0,
    }))
    return { root_domain: root, subdomains, root_target: null, subdomain_count: subdomains.length, total_count: subdomains.length }
  })
  await mockPageApi(page, {
    '/health': () => ({ status: 'healthy' }),
    '/workers': () => ({ count: 0, workers: [] }),
    '/domains': () => ({ domains: items.map(item => item.root_domain) }),
    '/targets/grouped': () => ({ items, has_more: false, next_cursor: null, total: 21, total_kind: 'exact', generated_at: now }),
    '/targets/authorization/bulk': (_url, req) => {
      const ids = req.postDataJSON().target_ids as string[]
      batches.push(ids)
      return { status: 'ok', authorized_count: ids.length, already_authorized_count: 0,
        failed_count: 0, remaining_unauthorized: 0, target_ids: ids, failed: [] }
    },
  })
  await page.goto('/asm')
  await page.getByRole('button', { name: 'Authorize 501 targets' }).click()
  await page.getByRole('dialog').getByRole('button', { name: 'Authorize 501 targets' }).click()
  await expect.poll(() => batches.map(batch => batch.length)).toEqual([500, 1])
  expect(batches.flat().sort()).toEqual(items.flatMap(item => item.subdomains.map(row => row.id)).sort())
})

test('saved browser workflow rotation preserves blank workflow, validates invalid JSON, and allows replacement or explicit removal', async ({ page }) => {
  const profile = {
    id: hostId, target_id: httpsId, target_kind: 'web', name: 'Member', auth_kind: 'form_login',
    current_version: 1, record_version: 1, principal_slot: 'primary', status: 'active', is_active: true,
    expires_at: '2035-11-04T06:32:47.888Z',
    allowed_capabilities: [], configuration: { browser_login_configured: true },
  }
  const rotations: Record<string, unknown>[] = []
  await mockPageApi(page, {
    '/health': () => ({ status: 'healthy' }),
    '/targets/inventory': () => ({ items: [httpsAsset], next_cursor: null, has_more: false }),
    '/credential-profiles': () => ({ profiles: [profile], count: 1, total: 1 }),
    [`/credential-profiles/${hostId}/rotate`]: (_url, req) => {
      rotations.push(req.postDataJSON())
      return { profile }
    },
  })
  await page.goto('/credentials')
  const dialog = page.getByRole('dialog')
  const submit = dialog.getByRole('button', { name: 'Rotate credential' })
  const workflow = { version: 1 }

  // 1) Leaving workflow blank preserves the saved workflow (preserve_unchanged: true, browser_login omitted).
  await page.getByRole('button', { name: 'Rotate', exact: true }).click()
  await dialog.getByLabel('Password').fill('fixture-only')
  await dialog.getByLabel('Login / token endpoint').fill('/login')
  await expect(dialog.locator('textarea')).toHaveValue('')
  await submit.click()
  await expect(dialog).toBeHidden()

  // 2) Malformed JSON is rejected client-side; valid replacement JSON is sent.
  await page.getByRole('button', { name: 'Rotate', exact: true }).click()
  await dialog.getByLabel('Password').fill('fixture-only')
  await dialog.locator('textarea').fill('not-json')
  await submit.click()
  await expect(dialog.getByText(/Paste the browser login JSON object/)).toBeVisible()
  expect(rotations).toHaveLength(1)
  await dialog.locator('textarea').fill(JSON.stringify(workflow))
  await submit.click()
  await expect(dialog).toBeHidden()

  // 3) Checking remove sends explicit browser_login: null.
  await page.getByRole('button', { name: 'Rotate', exact: true }).click()
  await dialog.getByLabel('Password').fill('fixture-only')
  await dialog.getByRole('checkbox', { name: /Remove the saved browser/ }).check()
  await submit.click()
  await expect(dialog).toBeHidden()

  for (const request of rotations) {
    expect(request).not.toHaveProperty('expires_at')
    expect(request).not.toHaveProperty('clear_expiry')
  }
  expect(rotations.map(row => row.preserve_unchanged)).toEqual([true, true, true])
  expect(rotations.map(row => row.browser_login)).toEqual([undefined, workflow, null])
})

test('credentials page offers Edit button to update name and login endpoint without re-entering password', async ({ page }) => {
  const profile = {
    id: hostId,
    target_id: httpsId,
    target_kind: 'web',
    name: 'Admin login',
    expires_at: '2035-11-04T06:32:47.888Z',
    auth_kind: 'form_login',
    principal_label: 'admin',
    principal_slot: 'primary',
    current_version: 1,
    record_version: 1,
    status: 'active',
    is_active: true,
    refresh_required: false,
    execution_compatible: true,
    storage_encrypted: true,
    encryption_available: true,
    secret_configured: true,
    secret_values_visible: false,
    rotated_at: now,
    created_at: now,
    updated_at: now,
    allowed_capabilities: ['web.probe', 'http.request'],
    configuration: {
      schema_version: 'credential-secret/v3',
      auth_kind: 'form_login',
      username_configured: true,
      secret_configured: true,
      secondary_secret_configured: false,
      endpoint_configured: true,
      endpoint_url: '/admin',
      endpoint_scope: 'relative_path',
      client_id_configured: false,
      scope_count: 0,
      custom_header_names: [],
      interactive_exchange_required: true,
      secret_values_visible: false,
    },
  }
  const patches: Record<string, unknown>[] = []
  const versions: number[] = []
  let current = { ...profile }

  await mockPageApi(page, {
    '/health': () => ({ status: 'healthy' }),
    '/targets/inventory': () => ({ items: [{ ...httpsAsset, authorized: true, last_scanned_at: now }], next_cursor: null, has_more: false }),
    '/credential-profiles/capabilities': () => ({
      capabilities: [
        { name: 'web.probe', risk_tier: 'read_only', requires_active_approval: false, default: true, description: 'Passive HTTP fingerprint.' },
        { name: 'http.request', risk_tier: 'read_only', requires_active_approval: false, default: true, description: 'HTTP request.' },
        { name: 'templates.scan', risk_tier: 'active', requires_active_approval: true, default: false, description: 'Active templates.' },
      ],
      safe_defaults: ['web.probe', 'http.request'],
    }),
    '/credential-profiles': () => ({ profiles: [current], count: 1, total: 1 }),
    [`/credential-profiles/${hostId}/rotate`]: (_url, req) => {
      versions.push(req.postDataJSON().expected_record_version)
      if (versions.length === 1) return { status: 422, json: { detail: 'Retry this change' } }
      return { profile: current }
    },
    [`/credential-profiles/${hostId}`]: (_url, req) => {
      if (req.method() === 'PATCH') {
        const body = req.postDataJSON() as Record<string, unknown>
        patches.push(body)
        current = {
          ...current,
          name: String(body.name || current.name),
          record_version: current.record_version + 1,
          configuration: {
            ...current.configuration,
            endpoint_url: String(body.endpoint_url || current.configuration.endpoint_url),
          },
        }
        return { profile: current }
      }
      return { profile: current }
    },
  })

  await visitAndAuditPage(page, '/credentials', 600)
  // Card displays the current endpoint_url and an Edit button.
  await expect(page.getByText('/admin')).toBeVisible()
  await page.getByRole('button', { name: 'Edit', exact: true }).click()

  const dialog = page.getByRole('dialog')
  await expect(dialog).toBeVisible()
  await expect(dialog.getByLabel('Profile name')).toHaveValue('Admin login')
  const endpointInput = dialog.getByLabel('Login / token endpoint')
  await expect(endpointInput).toHaveValue('/admin')
  // Encrypted secret fields are optional and start blank when editing metadata/endpoint.
  await expect(dialog.getByLabel('Password')).toHaveValue('')

  // Validation catches malformed endpoint and renders a real red border.
  await endpointInput.fill('bad-endpoint')
  await dialog.getByRole('button', { name: 'Save changes' }).click()
  await expect(endpointInput).toHaveAttribute('aria-invalid', 'true')
  await auditDialog(page, dialog, { expectInvalidControls: 1 })
  expect(patches).toHaveLength(0)

  // Fix endpoint to /login and rename, then save without re-entering password.
  await dialog.getByLabel('Profile name').fill('Admin login (fixed)')
  await endpointInput.fill('/login')
  await dialog.getByRole('button', { name: 'Save changes' }).click()
  await expect(dialog).toBeHidden()

  expect(patches).toHaveLength(1)
  expect(patches[0]).toMatchObject({
    expected_record_version: 1,
    name: 'Admin login (fixed)',
    endpoint_url: '/login',
  })
  expect(patches[0]).not.toHaveProperty('expires_at')
  await expect(page.getByText('/login')).toBeVisible()

  // A committed rename must survive a failed rotation and must not be sent twice.
  await page.getByRole('button', { name: 'Edit', exact: true }).click()
  await dialog.getByLabel('Profile name').fill('Member')
  await dialog.getByLabel('Password').fill('mock-value')
  const save = dialog.getByRole('button', { name: 'Save changes' })
  await save.click()
  await expect(dialog.getByText(/Profile changes saved/)).toBeVisible()
  await save.click()
  await expect(dialog).toBeHidden()
  expect(patches).toHaveLength(2)
  expect(versions).toEqual([3, 3])
})
