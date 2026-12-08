import { expect, test, type Locator, type Page } from '@playwright/test'

import { mockPageApi, uiBuildVersion, type MockHandler } from './mock-page-api'

// Browser contract fixture: the real sidebar over a scripted API that answers only the sidebar's
// health poll; no page data is needed and nothing runs.
let version = ''
test.beforeEach(async ({ page }) => { version = await uiBuildVersion(page) })
const health: Record<string, MockHandler> = { '/health': () => ({ status: 'healthy', scanner_version: version }) }

// The sidebar on a desktop viewport, or the drawer the mobile bar opens.
async function sidebar(page: Page): Promise<Locator> {
  const opener = page.getByLabel('Open navigation')
  if (await opener.isVisible()) {
    await expect(async () => {
      if (!(await page.getByRole('dialog', { name: 'Navigation' }).isVisible())) await opener.click()
      await expect(page.getByRole('dialog', { name: 'Navigation' })).toBeVisible()
    }).toPass({ timeout: 10_000 })
    return page.getByRole('dialog', { name: 'Navigation' })
  }
  return page.locator('aside:visible')
}

// True when nothing is drawn over the middle of the element: it can be seen and clicked.
function uncovered(target: Locator): Promise<boolean> {
  return target.evaluate((element) => {
    const box = element.getBoundingClientRect()
    const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2)
    return Boolean(hit && element.contains(hit))
  })
}

async function shortWindow(page: Page, path: string, routes = health): Promise<Locator> {
  await mockPageApi(page, routes)
  await page.setViewportSize({ width: page.viewportSize()!.width, height: 600 })
  await page.goto(path, { waitUntil: 'domcontentloaded' })
  return sidebar(page)
}

test('NAV-SHORT-001 a short window keeps New Scan, Settings and the links out in view', async ({ page }) => {
  const nav = await shortWindow(page, '/docs')
  // Standalone sidebar omits the old More clutter row.
  await expect(nav.getByRole('navigation').getByRole('button', { name: /^More/ })).toHaveCount(0)
  expect(await nav.getByRole('navigation').evaluate((list) => {
    const side = list.closest('aside')!
    return list.scrollHeight > list.clientHeight || side.scrollHeight > side.clientHeight
  })).toBe(true)

  for (const control of [
    nav.getByRole('link', { name: 'New Scan', exact: true }),
    nav.getByRole('link', { name: 'Settings', exact: true }),
    nav.getByRole('link', { name: 'shakerscan.com', exact: true }),
    nav.getByRole('link', { name: 'ShakerScan on GitHub' }),
  ]) {
    await expect(control).toBeInViewport({ ratio: 1 })
    expect(await uncovered(control)).toBe(true)
  }

  // Every page stays reachable: focusing the last entry of the menu scrolls it clear of the foot.
  const lastLink = nav.getByRole('navigation').getByRole('link').last()
  await lastLink.focus()
  await expect(lastLink).toBeInViewport({ ratio: 1 })
  expect(await uncovered(lastLink)).toBe(true)
  await expect(nav.getByRole('link', { name: 'New Scan', exact: true })).toBeInViewport({ ratio: 1 })
})

test('NAV-SHORT-002 a short window opens with the current page visible in the menu', async ({ page }) => {
  const nav = await shortWindow(page, '/ai-gate')
  const current = nav.getByRole('navigation').getByRole('link', { name: 'AI Gate', exact: true })
  await expect(current).toHaveAttribute('aria-current', 'page')
  await expect(current).toBeInViewport({ ratio: 1 })
  expect(await uncovered(current)).toBe(true)
})

test('NAV-SHORT-003 a build mismatch line leaves the current page visible in the menu', async ({ page }) => {
  const nav = await shortWindow(page, '/ai-gate', {
    '/health': () => ({
      status: 'healthy', scanner_version: version,
      worker_build: { available: true, fleet_uniform: false, expected_count: 2, reported_count: 2, stale_count: 1, pending_count: 0 },
    }),
  })
  await expect(nav.getByRole('status')).toContainText('Build mismatch: ')
  const current = nav.getByRole('navigation').getByRole('link', { name: 'AI Gate', exact: true })
  await expect(current).toBeInViewport({ ratio: 1 })
  expect(await uncovered(current)).toBe(true)
})
