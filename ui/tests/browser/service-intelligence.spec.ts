import { expect, test, type Page } from '@playwright/test'
import fixture from './fixtures/service-intelligence.json'
import { MOCK_API_ORIGIN, pinMockApiOrigin } from './mock-api-origin'
import { mockPageApi } from './mock-page-api'

test('Settings separates the advisory database from disabled Zero Wire briefings', async ({ page }) => {
  const sources = { curated_briefings: false, vendor_declared_ranges: true }
  const snapshot = { status: 'available', source: 'builtin', record_count: 23198, snapshot_sha256: 'abc' }
  const id = 'CVE-2026-1234'
  const api = await mockPageApi(page, {
    '/exposure/intel/status': () => ({ in_force: snapshot, sources }),
    '/exposure/briefings': () => ({ snapshot, sources, briefings_available: 4, briefings: [] }),
    '/exposure/advisories': url => {
      const filtered = url.searchParams.get('product') === 'Example'
      const next = url.searchParams.get('offset') === '25'
      return { ...snapshot, unique_cves: 10242, kev_count: 139, total: filtered ? 1 : 26,
        items: Array.from({length: filtered || next ? 1 : 25}, (_, i) => ({
          id: filtered || next ? id : 'CVE-2026-' + (2000+i), severity: 'high', records: 1,
          products: ['Example'], product_count: 1, withheld: 0,
        })) }
    },
    ['/exposure/advisories/' + id]: () => ({snapshot, records: [{range_source:'nvd', versions:['1.1','1.3']}]}),
  })
  await page.goto('/settings?section=intelligence')
  await expect(page.getByText('23,198')).toBeVisible()
  await expect(page.getByText('10,242 unique CVEs')).toBeVisible()
  await expect(page.getByText('4 briefings available')).toBeVisible()
  await expect(page.getByText(/Matching off\./)).toBeVisible()
  expect(api.requests.some(path => path.includes('include_catalog'))).toBe(false)
  await page.getByRole('button', {name:'Next', exact:true}).click()
  await page.getByRole('button', {name: new RegExp(id)}).click()
  await expect(page.getByText('1.1, 1.3')).toBeVisible()
  await page.getByPlaceholder('All products').fill('Example')
  await expect(page.getByText(/Showing 1–1 of 1 CVEs/)).toBeVisible()
})

async function mockServices(page: Page, fail = false) {
  const writes: string[] = []
  await pinMockApiOrigin(page)
  await page.route(`${MOCK_API_ORIGIN}/**`, async (route) => {
    const request = route.request()
    const url = new URL(request.url())
    if (!['GET', 'OPTIONS'].includes(request.method())) writes.push(url.pathname)
    if (url.pathname === '/exposure/services') {
      // 500, not 503: a 503/429 is a busy answer the page retries (busyRetry.mjs) before failing.
      if (fail) return route.fulfill({ status: 500, json: { detail: 'Database is not ready' } })
      if (url.searchParams.get('search')) return route.fulfill({ json: { ...fixture, targets: [], total_targets: 0 } })
      return route.fulfill({ json: fixture })
    }
    if (url.pathname === '/domains') return route.fulfill({ json: { domains: ['example.test'] } })
    return route.fulfill({ json: { status: 'healthy', workers: [], targets: [], devices: [], total: 0 } })
  })
  return writes
}

test('missing and failed details retain the summary until a manual retry succeeds', async ({ page }) => {
  await mockServices(page)
  let attempts = 0
  const summary = structuredClone(fixture)
  Object.assign(summary.targets[0].services[0], {
    cve_candidates: [], candidates_omitted: true, candidate_count: 1,
  })
  await page.route(`${MOCK_API_ORIGIN}/exposure/services**`, route => {
    const url = new URL(route.request().url())
    if (!url.searchParams.has('target_id')) return route.fulfill({ json: summary })
    attempts++
    if (attempts === 1) return route.fulfill({ json: { ...fixture, targets: [] } })
    if (attempts === 2) return route.fulfill({ status: 500, json: { detail: 'Unavailable' } })
    return route.fulfill({ json: fixture })
  })
  await page.goto('/exposure')
  await page.getByRole('button', { name: 'Inspect tcp/443 on Fixture app' }).click()
  const details = page.getByTestId('service-details')
  for (const expected of [1, 2]) {
    await expect(details.getByRole('alert')).toContainText('CVE details unavailable')
    await expect(details.getByRole('tab', { name: /Weaknesses/ })).toContainText('1')
    expect(attempts).toBe(expected)
    await details.getByRole('button', { name: 'Retry details' }).click()
    await expect.poll(() => attempts).toBe(expected + 1)
  }
  await details.getByRole('tab', { name: /Weaknesses/ }).click()
  await expect(details.getByRole('link', { name: 'CVE-2017-17562', exact: true })).toBeVisible()
  expect(attempts).toBe(3)
})

test('service evidence, candidates and activities are separate and never execute on navigation', async ({ page }) => {
  const writes = await mockServices(page)
  await page.goto('/exposure')
  await expect(page.getByRole('heading', { name: 'Exposure', exact: true })).toBeVisible()
  await page.getByRole('button', { name: 'Inspect tcp/443 on Fixture app' }).click()
  const details = page.getByTestId('service-details')
  await expect(details).toContainText('Observation relationship—not a proven attack path')
  await details.getByRole('tab', { name: 'Weaknesses' }).click()
  await expect(details.getByRole('link', { name: 'CVE-2017-17562', exact: true })).toBeVisible()
  const seedHuntLink = details.getByRole('link', { name: 'Prepare Hunt for CVE-2017-17562', exact: true })
  await expect(seedHuntLink).toBeVisible()
  const seedHref = await seedHuntLink.getAttribute('href')
  expect(seedHref).toContain('/hunt?target=')
  expect(seedHref).toContain('advisory=CVE-2017-17562')
  expect(seedHref).not.toContain('active_testing=true')
  await expect(details).toContainText('Candidate')
  await details.getByRole('tab', { name: 'Activities' }).click()
  await expect(details).toContainText('Assess common passwords')
  await expect(details).toContainText('Not implemented')
  const href = await details.getByRole('link', { name: 'Prepare investigation in Hunt' }).getAttribute('href')
  expect(href).toContain('/hunt?target=')
  expect(href).not.toContain('active_testing=true')
  await details.getByRole('tab', { name: 'Evidence / history' }).click()
  await expect(details).toContainText('test-runner')
  await expect(details).toContainText('SHA-256:')
  expect(writes).toEqual([])
  expect(await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth)).toBe(false)
})

test('search and browser history preserve the Services lens without stale details', async ({ page }) => {
  await mockServices(page)
  await page.goto('/exposure')
  await page.getByTestId('listener-row').first().click()
  await expect(page.getByTestId('service-details')).toBeVisible()
  await page.getByRole('button', { name: 'Close details' }).click()
  await expect(page.getByTestId('service-details')).toHaveCount(0)
  await page.getByRole('textbox', { name: 'Search service targets' }).fill('missing')
  await page.getByRole('button', { name: 'Search', exact: true }).click()
  await expect(page).toHaveURL(/service_query=missing/)
  await expect(page.getByTestId('service-details')).toHaveCount(0)
  await expect(page.getByText('No targets on this page', { exact: true })).toBeVisible()
  await page.goBack()
  await expect(page).not.toHaveURL(/service_query=missing/)
  await page.goBack()
  await expect(page.getByTestId('service-details')).toBeVisible()
})

test('source failure remains visible, not a clean empty inventory', async ({ page }) => {
  await mockServices(page, true)
  await page.goto('/exposure')
  await expect(page.getByText('Database is not ready', { exact: true })).toBeVisible()
  await expect(page.getByRole('button', { name: /Retry/i })).toBeVisible()
  await expect(page.getByText('No targets on this page', { exact: true })).toHaveCount(0)
})

test('an old lens link lands on the service view; the removed views are gone', async ({ page }) => {
  await mockServices(page)
  for (const lens of ['triage', 'map', 'paths', 'services']) {
    await page.goto(`/exposure?lens=${lens}`)
    await expect(page.getByRole('button', { name: 'Inspect tcp/443 on Fixture app' })).toBeVisible()
    await expect(page.getByRole('tab', { name: /Triage|Map|Attack paths/ })).toHaveCount(0)
  }
})

test('a candidate shows known exploitation, likelihood and the checks that exist; inconclusive listeners fold away', async ({ page }) => {
  await mockServices(page)
  await page.goto('/exposure')
  // The UDP listener with no answer is folded by default and can be shown.
  await expect(page.getByRole('button', { name: 'Inspect udp/161 on Fixture app' })).toHaveCount(0)
  await page.getByRole('button', { name: 'show 1 inconclusive' }).click()
  await expect(page.getByRole('button', { name: 'Inspect udp/161 on Fixture app' })).toBeVisible()
  await expect(page.getByText('1 known exploited')).toBeVisible()
  await page.getByRole('button', { name: 'Inspect tcp/443 on Fixture app' }).click()
  const details = page.getByTestId('service-details')
  await details.getByRole('tab', { name: 'Weaknesses' }).click()
  await expect(details).toContainText('Known exploited (CISA KEV, added 2022-03-25) · used in ransomware')
  await expect(details).toContainText('EPSS 94.3% (top 0.1%)')
  await expect(details).toContainText('CVSS 9.8')
  await expect(details).toContainText('they run only as part of an authorized Scan')
})

test('verify runs the named check as an ordinary Scan only after the person confirms', async ({ page }) => {
  const writes = await mockServices(page)
  const posted: unknown[] = []
  await page.route(`${MOCK_API_ORIGIN}/scans`, async (route) => {
    if (route.request().method() !== 'POST') return route.fallback()
    posted.push(route.request().postDataJSON())
    return route.fulfill({ json: { scan_id: '99999999-9999-4999-8999-999999999999', status: 'queued' } })
  })
  await page.goto('/exposure')
  // One row per listener, with its severity and the check that exists.
  await expect(page.getByTestId('listener-row')).toHaveCount(1)
  await expect(page.getByText('1 with a check')).toBeVisible()
  await page.getByRole('button', { name: 'Inspect tcp/443 on Fixture app' }).click()
  const details = page.getByTestId('service-details')
  await details.getByRole('tab', { name: 'Weaknesses' }).click()
  const verification = details.getByTestId('candidate-verification')
  await expect(verification).toContainText('Check available')
  await verification.getByRole('button', { name: 'Verify with this check' }).click()
  await expect(verification).toContainText('runs only cve-2017-17562 against https://app.example.test')
  expect(posted).toEqual([])
  await verification.getByRole('button', { name: 'Start verify Scan' }).click()
  await expect(verification.getByRole('status')).toContainText('Verify Scan queued')
  expect(posted).toEqual([{
    target: 'https://app.example.test', budget_profile: 'fast', verify_templates: ['cve-2017-17562'],
    policy: { active_testing: true, preset: 'custom', include_families: ['nuclei_active'] },
  }])
  expect(writes).toEqual([])
})

test('service links use the latest sources while each claim keeps its own observation date', async ({ page }) => {
  await mockServices(page)
  const data = structuredClone(fixture)
  const service = data.targets[0].services[0]
  const component = service.components?.[1]
  if (!component?.claims.version) throw new Error('Expected a versioned fixture component')
  const original = service.evidence[0]
  const earlier = '2026-08-10T10:00:00Z'
  const latest = '2026-09-23T11:00:00Z'
  Object.assign(service, { evidence: [
    { ...original, scan_id: 'old-scan', observed_at: earlier },
    { ...original, scan_id: null, hunt_id: 'old-hunt', observed_at: earlier },
    { ...original, scan_id: 'new-scan', observed_at: latest },
    { ...original, scan_id: null, hunt_id: 'new-hunt', observed_at: latest },
  ] })
  Object.assign(component.claims.product, { observed_at: latest, provider: 'native_protocol_adapters' })
  Object.assign(component.claims.version, { observed_at: earlier, provider: 'nmap', evidence_ref: 'scan:old-scan' })
  component.freshness.version = 'stale'
  await page.route(`${MOCK_API_ORIGIN}/exposure/services**`, route => route.fulfill({ json: data }))
  await page.goto('/exposure')
  await page.getByRole('button', { name: 'Inspect tcp/443 on Fixture app' }).click()
  const details = page.getByTestId('service-details')
  await expect(details.getByRole('link', { name: 'Open latest source scan' })).toHaveAttribute('href', /\/scans\/new-scan$/)
  await expect(details.getByRole('link', { name: 'Open source Hunt' })).toHaveAttribute('href', /run=new-hunt$/)
  await details.getByRole('tab', { name: 'Components' }).click()
  const row = details.getByTestId('service-component').nth(1)
  const product = row.getByTestId('product-evidence')
  const version = row.getByTestId('version-evidence')
  await expect(product.locator('time')).toHaveAttribute('datetime', latest)
  await expect(product).toContainText('native protocol adapters')
  await expect(version.locator('time')).toHaveAttribute('datetime', earlier)
  await expect(version).toContainText('stale')
  await expect(version).toContainText('nmap')
  await expect(version).toContainText('response.header.x-jenkins')
})

test('components behind one listener show their own evidence and their unknowns', async ({ page }) => {
  await mockServices(page)
  await page.goto('/exposure')
  await page.getByRole('button', { name: 'Inspect tcp/443 on Fixture app' }).click()
  const details = page.getByTestId('service-details')
  await details.getByRole('tab', { name: 'Components' }).click()
  const components = details.getByTestId('service-component')
  await expect(components).toHaveCount(3)
  await expect(components.nth(0)).toContainText('Cloudflare')
  await expect(components.nth(0)).toContainText('Edge / proxy')
  await expect(components.nth(1)).toContainText('Jenkins 2.426.3')
  await expect(components.nth(1)).toContainText('/jenkins/')
  await expect(components.nth(1)).toContainText('reported by the product')
  await expect(components.nth(1)).toContainText('recipe web-identity/v1:jenkins@1')
  await expect(components.nth(1)).toContainText('SNI app.example.test')
  await expect(components.nth(1)).toContainText('Version changed 2.401.1 → 2.426.3')
  await expect(components.nth(2)).toContainText('Probable')
  await expect(components.nth(2)).toContainText('inferred, not reported')
  await expect(details).toContainText('Unknown application at /: no identity signal observed.')
  await expect(details).toContainText('Missing evidence for advisory applicability')
  await details.getByRole('tab', { name: 'Weaknesses' }).click()
  await expect(details).toContainText('Unresolved: version not reported')
  expect(await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth)).toBe(false)
})

test('a distribution build lists its upstream candidates as probable and has no severity', async ({ page }) => {
  // Fixture: the GoAhead listener as served, plus an Ubuntu OpenSSH package whose 17 upstream
  // candidates are all unresolved for the distribution's backports.
  const target = fixture.targets[0]
  const ssh = {
    ...target.listener_groups[0], key: 'tcp/22/openssh/10.2p1 Ubuntu 2ubuntu3.8', port: 22, service: 'ssh',
    product: 'OpenSSH', version: '10.2p1 Ubuntu 2ubuntu3.8', max_severity: null, known_exploited: 0,
    candidate_count: 17, distribution_build_candidates: 17, checks_available: 0,
  }
  const served = { ...fixture, targets: [{ ...target, listener_groups: [...target.listener_groups, ssh] }] }
  await pinMockApiOrigin(page)
  await page.route(`${MOCK_API_ORIGIN}/**`, async (route) => {
    const url = new URL(route.request().url())
    if (url.pathname === '/exposure/services') return route.fulfill({ json: served })
    return route.fulfill({ json: { status: 'healthy', workers: [], targets: [], devices: [], domains: [], total: 0 } })
  })
  await page.goto('/exposure')
  const row = page.getByTestId('listener-row').filter({ hasText: 'OpenSSH' })
  await expect(row).toContainText('17 CVE candidates')
  await expect(row.getByTestId('distribution-build-candidates')).toHaveText(' · all probable: distribution build, check vendor backports')
  await expect(row.locator('td').nth(2)).toHaveText('—')
})

test('on a phone the page does not scroll sideways and a target line wraps between words', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockServices(page)
  // The same fixture with an address long enough that the target's summary line has to wrap.
  await page.route(`${MOCK_API_ORIGIN}/exposure/services**`, (route) => route.fulfill({ json: {
    ...fixture,
    targets: fixture.targets.map((target) => ({ ...target, locator: 'https://inventory.app.example.test:8443', source_count: 6 })),
  } }))
  await page.goto('/exposure')
  const line = page.getByText('web · https://inventory.app.example.test:8443 · 6 evidence sources', { exact: true })
  await expect(line).toBeVisible()
  const { lines, brokenWords } = await line.evaluate((element) => {
    const broken: string[] = []
    const tops = new Set<number>()
    for (const word of (element.textContent || '').matchAll(/\S+/g)) {
      const range = document.createRange()
      // The line is rendered as several text nodes; find the word through a tree walk.
      const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT)
      let offset = word.index
      let node = walker.nextNode() as Text | null
      while (node && offset >= node.length) { offset -= node.length; node = walker.nextNode() as Text | null }
      if (!node || offset + word[0].length > node.length) continue
      range.setStart(node, offset)
      range.setEnd(node, offset + word[0].length)
      const wordTops = new Set([...range.getClientRects()].map((box) => Math.round(box.top)))
      wordTops.forEach((top) => tops.add(top))
      if (wordTops.size > 1) broken.push(word[0])
    }
    return { lines: tops.size, brokenWords: broken }
  })
  expect(lines).toBeGreaterThan(1)
  expect(brokenWords).toEqual([])
  // Neither the document nor the scrolling page area is wider than the screen.
  expect(await page.evaluate(() => {
    const main = document.querySelector('main')!
    return document.documentElement.scrollWidth <= document.documentElement.clientWidth && main.scrollWidth <= main.clientWidth
  })).toBe(true)
})

test('exposure defaults to risk order and forwards explicit order and intelligence filters', async ({ page }) => {
  const seen: URLSearchParams[] = []
  await pinMockApiOrigin(page)
  await page.route(`${MOCK_API_ORIGIN}/**`, async (route) => {
    const url = new URL(route.request().url())
    if (url.pathname === '/exposure/services') {
      seen.push(url.searchParams)
      return route.fulfill({ json: fixture })
    }
    if (url.pathname === '/domains') return route.fulfill({ json: { domains: ['example.test'] } })
    return route.fulfill({ json: { status: 'healthy', workers: [], targets: [], devices: [], total: 0 } })
  })
  await page.goto('/exposure')
  await expect(page.getByTestId('service-target').first()).toBeVisible()
  expect(seen.at(-1)?.get('sort')).toBe('risk')
  await expect(page.getByLabel('Service target sort order')).toHaveValue('risk')

  await page.getByLabel('Service target sort order').selectOption('default')
  await expect(page).toHaveURL(/service_sort=default/)
  await expect.poll(() => seen[seen.length - 1]?.get('sort') ?? null).toBeNull()

  await page.getByLabel('Filter by threat intelligence').selectOption('any')
  await expect(page).toHaveURL(/service_intel=any/)
  await expect.poll(() => seen.some((p) => p.getAll('intel').join(',') === 'kev,briefed')).toBe(true)

  await page.getByLabel('Service target sort order').selectOption('risk')
  await expect(page).not.toHaveURL(/service_sort=/)
  await expect.poll(() => seen.at(-1)?.get('sort')).toBe('risk')
})

test('while the server is still ranking, exposure says so and refreshes once ranking completes', async ({ page }) => {
  let calls = 0
  await pinMockApiOrigin(page)
  await page.route(`${MOCK_API_ORIGIN}/**`, async (route) => {
    const url = new URL(route.request().url())
    if (url.pathname === '/exposure/services') {
      calls += 1
      const ranking = calls === 1 ? { state: 'warming', ranked: 750, total: 6000 } : { state: 'complete', ranked: 6000, total: 6000 }
      return route.fulfill({ json: { ...fixture, ranking } })
    }
    if (url.pathname === '/domains') return route.fulfill({ json: { domains: ['example.test'] } })
    return route.fulfill({ json: { status: 'healthy', workers: [], targets: [], devices: [], total: 0 } })
  })
  await page.goto('/exposure')
  const notice = page.getByTestId('ranking-notice')
  await expect(notice).toContainText('Ranking 750 of 6000 assets')
  await expect(notice).toContainText('showing inventory order')
  await expect(page.getByTestId('service-target').first()).toBeVisible()
  await expect(notice).toBeHidden({ timeout: 10_000 })
  expect(calls).toBe(2)
  await expect(page.getByTestId('service-target').first()).toBeVisible()
})

test('Settings distinguishes an unavailable source configuration from a disabled source', async ({ page }) => {
  const snapshot = { status: 'available', source: 'builtin', record_count: 23198, snapshot_sha256: 'abc' }
  await mockPageApi(page, {
    '/exposure/intel/status': () => ({ in_force: snapshot, sources_status: 'unavailable', sources: {} }),
    '/exposure/briefings': () => ({ snapshot, sources: {}, briefings_available: 0, briefings: [] }),
    '/exposure/advisories': () => ({ ...snapshot, total: 0, items: [] }),
  })
  await page.goto('/settings?section=intelligence')
  await expect(page.getByText(/Source settings unavailable/)).toBeVisible()
  await expect(page.getByText(/Matching off\./)).toHaveCount(0)
})
