import test from 'node:test'
import assert from 'node:assert/strict'
import {
  filterBriefings,
  formatBriefingTitle,
  safeBriefingUrl,
  summarizeBriefings,
} from './threatIntelFilter.mjs'

const SAMPLE_BRIEFINGS = [
  {
    id: 'nginx2root',
    source: 'cloudflare_zero_wire',
    published: '2026-11-18',
    action: 'Prioritize patching',
    url: 'https://radar.cloudflare.com/zero-wire/nginx2root',
    cves: [
      {
        id: 'CVE-2026-113425',
        severity: 'high',
        title: 'NGINX mail proxy use-after-free',
        cvss_score: 8.1,
        known_exploited: { date_added: '2026-11-19', ransomware: false },
        epss: { score: 0.42, percentile: 0.97 },
        products: ['nginx'],
        checks: [{ kind: 'nuclei', id: 'nginx-cve-2026-113425', safety: 'probe' }],
      },
      {
        id: 'CVE-2026-118899',
        severity: 'medium',
        title: 'NGINX TLSv1.3 infinite loop',
        cvss_score: 5.3,
        known_exploited: null,
        epss: { score: 0.02, percentile: 0.5 },
        products: ['nginx'],
        checks: [],
      },
    ],
  },
  {
    id: 'citrix-netscaler-command-execution',
    source: 'cloudflare_zero_wire',
    published: '2026-10-19',
    action: 'Prioritize patching',
    url: 'https://radar.cloudflare.com/zero-wire/citrix-netscaler-command-execution',
    cves: [
      {
        id: 'CVE-2026-88771',
        severity: 'critical',
        title: 'Citrix NetScaler command execution',
        cvss_score: 9.8,
        known_exploited: { date_added: '2026-09-27', ransomware: true },
        epss: { score: 0.85, percentile: 0.99 },
        products: ['netscaler_application_delivery_controller'],
        checks: [],
      },
    ],
  },
]

test('summarizeBriefings aggregates unique CVEs, KEV, checks, and severities', () => {
  const summary = summarizeBriefings(SAMPLE_BRIEFINGS)
  assert.equal(summary.briefingsCount, 2)
  assert.equal(summary.cvesCount, 3)
  assert.equal(summary.kevCount, 2)
  assert.equal(summary.withChecksCount, 1)
  assert.equal(summary.productsCount, 2)
  assert.deepEqual(summary.bySeverity, { critical: 1, high: 1, medium: 1, low: 0, unknown: 0 })
})

test('filterBriefings filters by query across CVE ID, title, product, and briefing slug', () => {
  const byCve = filterBriefings(SAMPLE_BRIEFINGS, { query: 'CVE-2026-88771' })
  assert.equal(byCve.length, 1)
  assert.equal(byCve[0].id, 'citrix-netscaler-command-execution')

  const byProduct = filterBriefings(SAMPLE_BRIEFINGS, { query: 'nginx' })
  assert.equal(byProduct.length, 1)
  assert.equal(byProduct[0].cves.length, 2)

  const byTitle = filterBriefings(SAMPLE_BRIEFINGS, { query: 'infinite loop' })
  assert.equal(byTitle.length, 1)
  assert.equal(byTitle[0].cves.length, 1)
  assert.equal(byTitle[0].cves[0].id, 'CVE-2026-118899')
})

test('filterBriefings enforces severity, kevOnly, and withChecksOnly predicates', () => {
  assert.equal(filterBriefings(SAMPLE_BRIEFINGS, { severity: 'critical' }).length, 1)
  const kev = filterBriefings(SAMPLE_BRIEFINGS, { kevOnly: true })
  assert.equal(kev.reduce((acc, b) => acc + b.cves.length, 0), 2)
  const checked = filterBriefings(SAMPLE_BRIEFINGS, { withChecksOnly: true })
  assert.equal(checked.length, 1)
  assert.equal(checked[0].cves[0].id, 'CVE-2026-113425')
})

test('safeBriefingUrl allows only Cloudflare Zero Wire URLs and formatBriefingTitle capitalizes acronyms', () => {
  assert.equal(safeBriefingUrl('https://radar.cloudflare.com/zero-wire/nginx2root'), 'https://radar.cloudflare.com/zero-wire/nginx2root')
  assert.equal(safeBriefingUrl('javascript:alert(1)'), null)
  assert.equal(safeBriefingUrl('https://evil.example/zero-wire/x'), null)
  assert.equal(formatBriefingTitle('php-november-2026-security-release'), 'PHP November 2026 Security Release')
  assert.equal(formatBriefingTitle('microsoft-iis-forms-authentication-bypass'), 'Microsoft IIS Forms Authentication Bypass')
  assert.equal(formatBriefingTitle('f5-big-ip-apm-vdi-rce'), 'F5 Big IP APM VDI RCE')
})

test('filterBriefings keeps 0-CVE briefings when no CVE-specific filter is active', () => {
  const zeroCve = {
    id: 'wordpress-7-1-5-template-part-privilege-escalation',
    source: 'cloudflare_zero_wire',
    published: '2026-11-18',
    action: 'Update affected systems',
    url: 'https://radar.cloudflare.com/zero-wire/wordpress-7-1-5-template-part-privilege-escalation',
    cves: [],
  }
  const list = [...SAMPLE_BRIEFINGS, zeroCve]
  assert.equal(filterBriefings(list).length, 3)
  assert.equal(filterBriefings(list, { query: 'wordpress' }).length, 1)
  assert.equal(filterBriefings(list, { severity: 'critical' }).length, 1)
  assert.equal(filterBriefings(list, { kevOnly: true }).length, 2)
})
