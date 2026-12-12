import { expect, test } from '@playwright/test'
import { mockPageApi } from './mock-page-api'

const huntId = 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee'
const targetId = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd'

test('priority links render flat findings with the default grouping preference', async ({ page }) => {
  await mockPageApi(page, {
    '/findings': () => ({
      findings: [{ id: huntId, title: 'Priority fixture', severity: 'high', status: 'active',
        url: 'https://example.test/', target_id: targetId, source: 'scan', tool: 'fixture',
        first_seen_at: new Date().toISOString(), last_seen_at: new Date().toISOString() }],
      total: 1,
    }),
    '/domains': () => ({ domains: [] }),
  })
  await page.goto('/findings?sort_by=priority')
  await expect(page.getByText('Priority fixture', { exact: true })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Group similar' })).toBeDisabled()
})

test('a Hunt Findings deep link keeps the Hunt scope and includes candidates', async ({ page }) => {
  const api = await mockPageApi(page, {
    '/findings': () => ({ findings: [], total: 0 }),
    '/domains': () => ({ domains: [] }),
  })
  await page.goto(`/findings?hunt_id=${huntId}&include_candidates=true`)
  await expect(page.getByText('Hunt eeeeeeee…', { exact: true })).toBeVisible()
  await expect.poll(() => api.requests.filter(request => request.startsWith('GET /findings?')).length).toBeGreaterThan(0)
  for (const request of api.requests.filter(request => request.startsWith('GET /findings?'))) {
    const search = new URLSearchParams(request.split('?')[1])
    expect(search.get('hunt_id')).toBe(huntId)
    expect(search.get('include_candidates')).toBe('true')
    expect(search.has('status')).toBe(false)
    expect(search.has('group_by')).toBe(false)
  }
})

test('Hunt History keeps the newer filter when an older response settles late', async ({ page }) => {
  let releaseActive!: () => void
  const activeHeld = new Promise<void>(resolve => { releaseActive = resolve })
  const api = await mockPageApi(page, {
    '/hunts': async (url) => {
      const status = url.searchParams.get('status')
      if (status === 'active') await activeHeld
      return {
        hunts: [{ hunt_id: huntId, target_id: targetId, target_kind: 'web', status,
          objective: status === 'completed' ? 'Completed fixture' : 'Active fixture' }],
        total: 1,
      }
    },
  })
  await page.goto('/hunt?status=active')
  await expect.poll(() => api.requests.some(request => request.startsWith('GET /hunts?status=active'))).toBe(true)
  const isActive = (request: { url(): string }) => {
    const url = new URL(request.url())
    return url.pathname === '/hunts' && url.searchParams.get('status') === 'active'
  }
  const activeSettled = Promise.race([
    page.waitForEvent('requestfinished', { predicate: isActive }),
    page.waitForEvent('requestfailed', { predicate: isActive }),
  ])
  try {
    await page.getByRole('combobox', { name: 'Status' }).selectOption('completed')
    await expect(page.getByRole('link', { name: 'Completed fixture' })).toBeVisible()
  } finally {
    releaseActive()
  }
  await activeSettled
  await expect(page.getByRole('link', { name: 'Completed fixture' })).toBeVisible()
  await expect(page.getByRole('link', { name: 'Active fixture' })).toHaveCount(0)
})
