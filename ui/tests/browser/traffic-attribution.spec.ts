import { expect, test } from '@playwright/test'
import { mockPageApi } from './mock-page-api'

test('traffic attribution reports API defaults and tool support without writing settings', async ({ page }) => {
  let enabled: boolean | undefined = true
  const api = await mockPageApi(page, {
    '/health': () => ({ status: 'healthy' }),
    'GET /settings/automation': () => ({
      traffic_attribution: enabled === undefined ? undefined : {
        enabled, header: 'X-ShakerScan-Run', user_agent: 'default', external_tools: ['katana_headless', 'sqlmap'],
      },
    }),
  })
  await page.goto('/settings?section=automation')
  const panel = page.getByRole('region', { name: 'Traffic mode & stealth' })
  await expect(panel).toContainText('Identified · X-ShakerScan-Run')
  await expect(panel.getByRole('switch', { name: 'Toggle Stealth mode' })).toHaveAttribute('aria-checked', 'false')
  for (const text of ['X-ShakerScan-Run: scan:<id>', 'X-ShakerScan-Run: hunt:<id>', 'Katana (headless)', 'sqlmap', 'Playwright', 'nmap']) {
    await expect(panel).toContainText(text)
  }
  await expect(panel.getByRole('button', { name: 'Copy name' })).toBeVisible()
  expect(await panel.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true)
  enabled = false
  await page.getByRole('button', { name: 'Refresh', exact: true }).first().click()
  await expect(panel).toContainText('Stealth mode · Active')
  await expect(panel.getByRole('switch', { name: 'Toggle Stealth mode' })).toHaveAttribute('aria-checked', 'true')
  enabled = undefined
  await page.getByRole('button', { name: 'Refresh', exact: true }).first().click()
  await expect(panel).toContainText('Unavailable')
  await expect(panel).not.toContainText('X-ShakerScan-Run')
  expect(api.requests.filter(r => r.includes('/settings/automation')).every(r => r.startsWith('GET '))).toBe(true)
})
