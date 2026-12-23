import { expect, test } from '@playwright/test'
import { MOCK_API_ORIGIN, pinMockApiOrigin } from './mock-api-origin'

test('Copy payload refuses invalid AI target JSON and recovers on correction', async ({ page }) => {
  const errors: string[] = []
  page.on('pageerror', error => errors.push(error.message))
  await pinMockApiOrigin(page)
  await page.route(`${MOCK_API_ORIGIN}/**`, route => route.fulfill({
    json: { targets: [], total: 0, scenarios: [], surfaces: [], candidates: [], leads: [],
      summary: { asset_count: 0, candidate_count: 0, coverage_gaps: [], highest_blast_radius_score: 0 } },
  }))
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'clipboard', { value: {
      writeText: async (value: string) => { sessionStorage.setItem('copied', value) },
    } })
  })
  await page.goto('/ai-gate')
  await page.getByRole('button', { name: 'Add Target', exact: true }).first().click()
  await page.getByRole('button', { name: /Advanced request/ }).click()
  const copy = page.getByRole('button', { name: 'Copy payload' })
  for (const [name, bad] of [['Headers template', '{'], ['Request template', '[]'], ['Control metadata', 'no']]) {
    const input = page.getByLabel(new RegExp(name + ' JSON'))
    const original = await input.inputValue()
    await input.fill(bad)
    await expect(copy).toBeDisabled()
    await input.blur()
    await expect(input).toHaveAttribute('aria-invalid', 'true')
    await input.fill(original)
    await expect(copy).toBeEnabled()
    await input.blur()
  }
  expect(await page.evaluate(() => sessionStorage.getItem('copied'))).toBeNull()
  await copy.click()
  await expect.poll(() => page.evaluate(() => sessionStorage.getItem('copied'))).toBeTruthy()
  expect(errors).toEqual([])
})
