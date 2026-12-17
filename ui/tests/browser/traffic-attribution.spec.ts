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
  const panel = page.getByRole('region', { name: 'Traffic attribution' })
  await expect(panel).toContainText('Run header · Enabled')
  for (const text of ['X-ShakerScan-Run: scan:<id>', 'X-ShakerScan-Run: hunt:<id>', 'Katana (headless)', 'sqlmap', 'Playwright', 'nmap']) {
    await expect(panel).toContainText(text)
  }
  await expect(panel.getByRole('button', { name: 'Copy name' })).toBeVisible()
  expect(await panel.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true)
  enabled = false
  await page.getByRole('button', { name: 'Refresh', exact: true }).first().click()
  await expect(panel).toContainText('Run header · Disabled')
  enabled = undefined
  await page.getByRole('button', { name: 'Refresh', exact: true }).first().click()
  await expect(panel).toContainText('Run header · Unavailable')
  await expect(panel).not.toContainText('X-ShakerScan-Run')
  expect(api.requests.filter(r => r.includes('/settings/automation')).every(r => r.startsWith('GET '))).toBe(true)
})

test('stealth mode switches the X-ShakerScan headers off and back on through the traffic identity route', async ({ page }) => {
  let mode: 'attributed' | 'stealth' = 'attributed'
  const sent: unknown[] = []
  const status = () => ({
    mode, stealth: mode === 'stealth', enabled: mode === 'attributed', source: 'setting', locked_by_environment: false,
    header: 'X-ShakerScan-Run', user_agent: mode === 'stealth' ? 'browser' : 'default',
    stealth_user_agent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/143.0.0.0 Safari/537.36',
    external_tools: ['nuclei', 'sqlmap'], modes: ['attributed', 'stealth'],
  })
  const api = await mockPageApi(page, {
    '/health': () => ({ status: 'healthy' }),
    'GET /settings/automation': () => ({ traffic_attribution: status() }),
    'PUT /settings/traffic-identity': (_url, request) => {
      const body = request.postDataJSON() as { mode: 'attributed' | 'stealth' }
      sent.push(body)
      mode = body.mode
      return { status: 'updated', settings: status() }
    },
  })
  await page.goto('/settings?section=automation')
  const panel = page.getByRole('region', { name: 'Traffic attribution' })
  const toggle = panel.getByRole('switch', { name: 'Stealth mode' })
  await expect(toggle).toHaveAttribute('aria-checked', 'false')
  await expect(panel).toContainText('Run header · Enabled')
  await toggle.click()
  await expect(toggle).toHaveAttribute('aria-checked', 'true')
  await expect(panel).toContainText('Run header · Disabled')
  await expect(panel).toContainText('User-Agent: Mozilla/5.0')
  await toggle.click()
  await expect(toggle).toHaveAttribute('aria-checked', 'false')
  expect(sent).toEqual([{ mode: 'stealth' }, { mode: 'attributed' }])
  expect(api.requests.filter(r => r.includes('/settings/automation')).every(r => r.startsWith('GET '))).toBe(true)
})

test('an environment lock keeps stealth mode on and the switch disabled', async ({ page }) => {
  await mockPageApi(page, {
    '/health': () => ({ status: 'healthy' }),
    'GET /settings/automation': () => ({
      traffic_attribution: {
        mode: 'stealth', stealth: true, enabled: false, source: 'environment', locked_by_environment: true,
        header: 'X-ShakerScan-Run', user_agent: 'browser', external_tools: [],
      },
    }),
  })
  await page.goto('/settings?section=automation')
  const toggle = page.getByRole('region', { name: 'Traffic attribution' }).getByRole('switch', { name: 'Stealth mode' })
  await expect(toggle).toHaveAttribute('aria-checked', 'true')
  await expect(toggle).toBeDisabled()
})
