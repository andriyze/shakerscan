import { expect, test, type Page } from '@playwright/test'
import { MOCK_API_ORIGIN, pinMockApiOrigin } from './mock-api-origin'

const id = '10000000-0000-4000-8000-000000000001'
const device = { id, name: 'Acceptance printer', primary_locator: '192.168.1.50', device_class: 'printer',
  identity_confidence: 'low', environment: 'internal', active_findings_count: 0, is_active: true,
  created_at: '2026-09-19T00:00:00Z', updated_at: '2026-09-19T00:00:00Z' }

async function deviceApi(page: Page, failure = false) {
  const deletes: string[] = []
  let retired = false
  await pinMockApiOrigin(page)
  await page.route(`${MOCK_API_ORIGIN}/**`, async route => {
    const request = route.request()
    const path = new URL(request.url()).pathname
    if (path === `/devices/${id}` && request.method() === 'DELETE') {
      deletes.push(path)
      if (failure) return route.fulfill({ status: 409, json: { detail: 'Retirement could not be saved' } })
      retired = true
      return route.fulfill({ json: { status: 'deactivated', device_id: id } })
    }
    if (path === '/devices') return route.fulfill({ json: { devices: retired ? [] : [device], total: retired ? 0 : 1 } })
    if (path === `/devices/${id}`) return route.fulfill({ json: { device, interfaces: [], locator_history: [], services: [], scans: [] } })
    if (path === '/devices/readiness') return route.fulfill({ json: { enabled: true, status: 'paused', reason: 'No device worker', remedy: './scanner.sh devices start' } })
    return route.fulfill({ json: { status: 'healthy', workers: [], policies: [], profiles: [], collections: [], runs: [], sessions: [], total: 0 } })
  })
  return deletes
}

test('a local inventory stays separate from saved ports and only opens on its target', async ({ page }) => {
  await deviceApi(page)
  const uploads: string[] = []
  page.on('request', request => {
    if (request.postData()?.includes('Private package')) uploads.push(request.url())
  })
  await page.goto(`/devices/${id}`)
  await page.getByText('Customer software inventory', { exact: true }).click()
  const input = page.getByLabel('Open inventory report')
  const load = (target: string) => input.setInputFiles({
    name: 'inventory.json', mimeType: 'application/json',
    buffer: Buffer.from(JSON.stringify({
      schema: 'shakerscan-software-inventory/v1', evidence_tier: 'customer_supplied', target_id: target,
      input_sha256: 'a'.repeat(64), format: 'cyclonedx', generated_at: '2026-12-01T00:00:00+00:00',
      snapshot: { status: 'available' },
      packages: [{ name: 'Private package', version: '1.2-1', vendor: 'Example', purl: null, cpe: null,
        review_status: 'candidates', candidates_truncated: false,
        candidates: [{ id: 'CVE-2026-1234', match_type: 'heuristic_product' }] }],
    })),
  })
  const table = page.getByRole('table', { name: 'Customer software packages' })
  await load(id)
  await expect(table).toContainText('Private package')
  await expect(table).toContainText('CVE-2026-1234 (name only)')
  await expect(page.getByRole('button', { name: 'Start network scan', exact: true })).toBeDisabled()
  await load('20000000-0000-4000-8000-000000000002')
  await expect(page.getByText('This report belongs to a different target.')).toBeVisible()
  await expect(table).toHaveCount(0)
  await load(id)
  await expect(table).toBeVisible()
  await page.getByRole('button', { name: 'Clear report' }).click()
  await expect(table).toHaveCount(0)
  expect(uploads).toEqual([])
})

test('retirement is available while scanning is paused and requires confirmation', async ({ page }) => {
  const deletes = await deviceApi(page)
  await page.goto('/devices')
  await page.getByRole('button', { name: `Retire ${device.name}`, exact: true }).click()
  const dialog = page.getByRole('dialog', { name: 'Retire connected device?' })
  await expect(dialog).toContainText('Existing scan results and evidence are kept')
  await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
  expect(deletes).toEqual([])
  await page.getByRole('button', { name: `Retire ${device.name}`, exact: true }).click()
  await dialog.getByRole('button', { name: 'Retire device', exact: true }).click()
  await expect(dialog).not.toBeVisible()
  await expect(page.getByRole('button', { name: `Retire ${device.name}`, exact: true })).toHaveCount(0)
  expect(deletes).toEqual([`/devices/${id}`])
})

test('failed retirement remains visible and does not remove the device', async ({ page }) => {
  const deletes = await deviceApi(page, true)
  await page.goto(`/devices/${id}`)
  await page.getByRole('button', { name: `Retire ${device.name}`, exact: true }).click()
  const dialog = page.getByRole('dialog', { name: 'Retire connected device?' })
  await dialog.getByRole('button', { name: 'Retire device', exact: true }).click()
  await expect(dialog.getByRole('alert')).toHaveText('Retirement could not be saved')
  expect(deletes).toEqual([`/devices/${id}`])
  await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
  await expect(page.getByRole('heading', { name: device.name, exact: true })).toBeVisible()
})

test('successful detail-page retirement returns to the active inventory', async ({ page }) => {
  await deviceApi(page)
  await page.goto(`/devices/${id}`)
  await page.getByRole('button', { name: `Retire ${device.name}`, exact: true }).click()
  await page.getByRole('dialog').getByRole('button', { name: 'Retire device', exact: true }).click()
  await expect(page).toHaveURL(/\/devices$/)
  await expect(page.getByRole('button', { name: `Retire ${device.name}`, exact: true })).toHaveCount(0)
})

for (const [status, message] of [['already_exists', 'Already in your inventory'], ['created', 'Added']]) {
  test(`target creation reports ${status} honestly`, async ({ page }) => {
    await pinMockApiOrigin(page)
    await page.route(`${MOCK_API_ORIGIN}/**`, async route => {
      const path = new URL(route.request().url()).pathname
      if (path === '/targets/hosts') return route.fulfill({ json: { status, id, url: 'host://example.test' } })
      if (path === '/targets' && route.request().method() === 'POST') return route.fulfill({ json: { status, id, url: 'https://example.test' } })
      return route.fulfill({ json: { status: 'healthy', workers: [], domains: [], targets: [], total: 0 } })
    })
    await page.goto('/targets')
    await page.getByRole('button', { name: 'Add targets', exact: true }).first().click()
    const dialog = page.getByRole('dialog', { name: 'Add targets' })
    await dialog.getByLabel('What do you want to test?').fill('https://example.test')
    await page.getByRole('button', { name: 'Add target', exact: true }).click()
    await expect(dialog.getByText(message, { exact: true })).toBeVisible()
  })
}

test('target creation accepts an authorized local service on a nonstandard HTTPS port', async ({ page }) => {
  await pinMockApiOrigin(page)
  const submissions: unknown[] = []
  await page.route(`${MOCK_API_ORIGIN}/**`, async route => {
    const path = new URL(route.request().url()).pathname
    if (path === '/targets' && route.request().method() === 'POST') {
      submissions.push(route.request().postDataJSON())
      return route.fulfill({ json: { status: 'created', id, url: 'https://fixture-255:18443' } })
    }
    if (path === '/targets/hosts') return route.fulfill({ json: { status: 'created', id, url: 'host://fixture-255' } })
    return route.fulfill({ json: { status: 'healthy', workers: [], domains: [], targets: [], total: 0 } })
  })
  await page.goto('/targets')
  await page.getByRole('button', { name: 'Add targets', exact: true }).first().click()
  const dialog = page.getByRole('dialog', { name: 'Add targets' })
  await dialog.getByLabel('What do you want to test?').fill('https://fixture-255:18443')
  await page.getByRole('button', { name: 'Add target', exact: true }).click()
  await expect(dialog.getByText('Added', { exact: true })).toBeVisible()
  // The nonstandard HTTPS port is kept exactly as entered: no scheme or port is guessed.
  expect(submissions).toEqual([{ url: 'https://fixture-255:18443', cohort: 'production' }])
})

test('saved product and version render while worker readiness is pending and survive failure', async ({ page }) => {
  let release!: () => void
  const pending = new Promise<void>(resolve => { release = resolve })
  let ready = false
  const writes: string[] = []
  await pinMockApiOrigin(page)
  await page.route(`${MOCK_API_ORIGIN}/**`, async route => {
    const request = route.request(), path = new URL(request.url()).pathname
    if (!['GET', 'OPTIONS'].includes(request.method())) writes.push(path)
    if (path === '/devices/readiness') {
      await pending
      if (!ready) return route.fulfill({ status: 503, json: { detail: 'Unavailable' } })
      return route.fulfill({ json: { enabled: true, status: 'ready' } })
    }
    if (path === `/devices/${id}`) return route.fulfill({ json: {
      device, interfaces: [], scans: [], locator_history: [],
      services: [{ id: 'saved', transport: 'tcp', port: 1234, state: 'open', service_name: 'example',
        product: 'Saved Server', version: '1.2.3', last_seen_at: '2026-12-01T00:00:00Z' }],
    } })
    return route.fulfill({ json: { status: 'healthy', profiles: [], collections: [], policies: [], runs: [], total: 0 } })
  })
  await page.goto(`/devices/${id}`, { waitUntil: 'domcontentloaded' })
  const saved = page.getByText('Saved Server 1.2.3', { exact: true })
  const scan = page.getByRole('button', { name: 'Start network scan', exact: true })
  try {
    await expect(saved).toBeVisible()
    await expect(page.getByText(/Checking network scanning availability/)).toBeVisible()
    await expect(scan).toBeDisabled()
  } finally {
    release()
  }
  await expect(page.getByText(/Network scanning availability could not be checked/)).toBeVisible()
  await expect(saved).toBeVisible()
  await expect(scan).toBeDisabled()
  ready = true
  await expect(scan).toBeEnabled({ timeout: 15_000 })
  expect(writes).toEqual([])
})

test('one failed side request keeps the device page and offers a retry for that part', async ({ page }) => {
  let credentialReads = 0
  await pinMockApiOrigin(page)
  await page.route(`${MOCK_API_ORIGIN}/**`, async route => {
    const path = new URL(route.request().url()).pathname
    if (path === `/devices/${id}/credentials`) {
      credentialReads += 1
      if (credentialReads === 1) return route.fulfill({ status: 502, json: { detail: 'Bad gateway' } })
      return route.fulfill({ json: { profiles: [{ id: 'p-1', name: 'Printer admin', auth_kind: 'web_form', username: 'admin', status: 'active', execution_compatible: true }] } })
    }
    if (path === `/devices/${id}`) return route.fulfill({ json: { device, interfaces: [], locator_history: [], services: [], scans: [] } })
    if (path === '/devices/readiness') return route.fulfill({ json: { enabled: true, status: 'ready' } })
    return route.fulfill({ json: { status: 'healthy', workers: [], policies: [], profiles: [], collections: [], runs: [], sessions: [], total: 0 } })
  })
  await page.goto(`/devices/${id}`)
  await expect(page.getByRole('heading', { name: device.name })).toBeVisible()
  await expect(page.getByText('Could not load connected device')).toHaveCount(0)
  const notice = page.getByTestId('device-partial-load')
  await expect(notice).toContainText('Could not load authentication profiles')
  await expect(page.getByText('Could not load the authentication profiles')).toBeVisible()
  await notice.getByRole('button', { name: 'Retry' }).click()
  await expect(notice).toHaveCount(0)
  await expect(page.getByText('Printer admin')).toBeVisible()
})
