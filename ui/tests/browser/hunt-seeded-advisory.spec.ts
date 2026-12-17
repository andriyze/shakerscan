import { expect, test } from '@playwright/test'
import { MOCK_API_ORIGIN, pinMockApiOrigin } from './mock-api-origin'

const TARGET_ID = '5c7c3dee-a91b-4de7-82c6-fc2353ac8c7d'
const HUNT_ID = '9a1b2c3d-4e5f-4678-9abc-def012345678'

test('HUNT-SEED-001 advisory link pre-fills seeded CVE, shows CLI builder, and submits seed_advisory_ids', async ({ page }) => {
  const posted: Array<Record<string, unknown>> = []
  await pinMockApiOrigin(page)
  await page.route(`${MOCK_API_ORIGIN}/**`, async (route) => {
    const req = route.request()
    const path = new URL(req.url()).pathname
    if (path === '/hunts' && req.method() === 'POST') {
      posted.push(req.postDataJSON())
      return route.fulfill({
        status: 201,
        headers: {
          'x-shakerscan-hunt-contract': 'v2',
          'access-control-expose-headers': 'x-shakerscan-hunt-contract',
        },
        json: {
          hunt_id: HUNT_ID,
          target_id: TARGET_ID,
          target_kind: 'web',
          objective: 'Verify CVE-2025-55182',
          status: 'active',
          budget_profile: 'balanced',
          policy: { active_testing: false },
          budget: { max_http_requests: 1000 },
          budget_used: { http_requests: 0 },
          context_pack: {
            seed_advisories: { present: true, items: [{ cve_id: 'CVE-2025-55182' }],
              intelligence: { snapshot: { snapshot_sha256: 'original' } } },
          },
          actions: [],
          actions_omitted: true,
          actions_total: 1,
        },
      })
    }
    if (path === `/hunts/${HUNT_ID}`) {
      return route.fulfill({
        json: {
          hunt_id: HUNT_ID,
          target_id: TARGET_ID,
          target_kind: 'web',
          objective: 'Verify CVE-2025-55182',
          status: 'active',
          budget_profile: 'balanced',
          policy: { active_testing: false },
          budget: { max_http_requests: 1000 },
          budget_used: { http_requests: 0 },
          context_pack: {
            seed_advisories: { present: true, items: [{ cve_id: 'CVE-2025-55182' }],
              intelligence: { snapshot: { snapshot_sha256: 'original' } } },
          },
          actions: [],
          actions_omitted: true,
          actions_total: 1,
        },
      })
    }
    if (path === '/hunts') return route.fulfill({ json: { hunts: [], total: 0 } })
    if (path === '/targets/inventory') {
      return route.fulfill({
        json: {
          targets: [{
            id: TARGET_ID, asset_id: TARGET_ID, name: 'Shop', url: 'https://shop.example.test',
            locator: 'shop.example.test', environment: 'production', is_active: true,
            connected_device: false, origin_count: 1, service_count: 1,
          }],
          total: 1, offset: 0, limit: 500,
        },
      })
    }
    return route.fulfill({ json: { status: 'healthy', rows: [], profiles: [], requests: [], transactions: [], total: 0, has_more: false } })
  })

  await page.goto(`/hunt?target=${TARGET_ID}&advisory=CVE-2025-55182`, { waitUntil: 'domcontentloaded' })
  await expect(page.getByRole('heading', { name: 'New Hunt' })).toBeVisible()
  await expect(page.getByLabel('Seeded advisories')).toHaveValue('CVE-2025-55182')

  const cliBuilder = page.getByTestId('hunt-cli-builder')
  await expect(cliBuilder).toBeVisible()
  await expect(cliBuilder).toContainText(`shakerscan hunt start --target-id ${TARGET_ID} --target-kind web --seed-advisory CVE-2025-55182`)

  await page.getByRole('button', { name: 'Open agent session' }).click()
  await expect.poll(() => posted.length).toBe(1)
  await expect(page).toHaveURL(url => url.searchParams.get('run') === HUNT_ID && url.searchParams.get('target') === TARGET_ID)
  await expect(page.getByText('Terminal handoff')).toBeVisible()
  await expect(page.getByText(/background traffic before an agent connects/)).toBeVisible()
  expect(posted[0].seed_advisory_ids).toEqual(['CVE-2025-55182'])
  await expect(page.getByText(/CVE-2025-55182/).first()).toBeVisible()
  await page.reload()
  await expect(page.getByText('Terminal handoff')).toBeVisible()
  await page.route(`${MOCK_API_ORIGIN}/exposure/advisories/CVE-2025-55182`, route =>
    route.fulfill({ json: { snapshot: {snapshot_sha256: 'changed'}, records: [{versions:['9.9.9']}] } }))
  await page.getByText('Details', {exact:true}).first().click()
  await page.getByRole('button', {name:/View versions/}).click()
  await expect(page.getByText(/active snapshot has changed/)).toBeVisible()
  await expect(page.getByText('9.9.9')).toHaveCount(0)
  expect(posted).toHaveLength(1)
})

test('an unavailable Hunt link shows its error outside the launcher', async ({ page }) => {
  await pinMockApiOrigin(page)
  await page.route(`${MOCK_API_ORIGIN}/**`, async route => {
    if (new URL(route.request().url()).pathname === '/hunts/missing') {
      return route.fulfill({ status: 404, json: { detail: 'Hunt unavailable' } })
    }
    return route.fulfill({ json: { status: 'healthy', targets: [], hunts: [], total: 0 } })
  })
  await page.goto('/hunt?run=missing')
  await expect(page.getByText(/Could not open this Hunt/)).toBeVisible()
  await expect(page.getByRole('link', { name: 'Back to Hunts' })).toHaveAttribute('href', '/hunt')
  await expect(page.getByText('Terminal handoff')).toHaveCount(0)
})
