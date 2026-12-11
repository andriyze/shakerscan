/** Pure helpers for filtering and summarizing curated vulnerability briefings (e.g. Cloudflare Zero Wire). */

const BRIEFING_URL_PREFIX = 'https://radar.cloudflare.com/zero-wire/'

export function safeBriefingUrl(url) {
  if (typeof url !== 'string') return null
  const trimmed = url.trim()
  return trimmed.startsWith(BRIEFING_URL_PREFIX) ? trimmed : null
}

export function formatBriefingTitle(id) {
  if (typeof id !== 'string' || !id.trim()) return 'Untitled briefing'
  return id
    .trim()
    .split(/[-_]+/)
    .filter(Boolean)
    .map((word) => {
      const lower = word.toLowerCase()
      if (['php', 'cve', 'ssl', 'tls', 'ssh', 'dns', 'api', 'http', 'rce', 'xss', 'sql',
           'iis', 'adc', 'f5', 'ip', 'apm', 'vdi', 'rsc', 'tcp', 'ipv4', 'sys', 'vpn'].includes(lower)) {
        return lower.toUpperCase()
      }
      return lower.charAt(0).toUpperCase() + lower.slice(1)
    })
    .join(' ')
}

export function summarizeBriefings(briefings) {
  const list = Array.isArray(briefings) ? briefings : []
  const uniqueCves = new Set()
  const uniqueKev = new Set()
  const uniqueWithChecks = new Set()
  const uniqueProducts = new Set()
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 }

  for (const briefing of list) {
    for (const cve of briefing?.cves || []) {
      const cid = String(cve?.id || '').toUpperCase()
      if (!cid) continue
      const isNew = !uniqueCves.has(cid)
      uniqueCves.add(cid)
      if (isNew) {
        const sev = String(cve?.severity || '').toLowerCase()
        if (sev in bySeverity) bySeverity[sev] += 1
        else bySeverity.unknown += 1
      }
      if (cve?.known_exploited) uniqueKev.add(cid)
      if (Array.isArray(cve?.checks) && cve.checks.length > 0) uniqueWithChecks.add(cid)
      for (const product of cve?.products || []) {
        if (product) uniqueProducts.add(String(product))
      }
    }
  }

  return {
    briefingsCount: list.length,
    cvesCount: uniqueCves.size,
    kevCount: uniqueKev.size,
    withChecksCount: uniqueWithChecks.size,
    productsCount: uniqueProducts.size,
    bySeverity,
  }
}

export function filterBriefings(briefings, options = {}) {
  const list = Array.isArray(briefings) ? briefings : []
  const query = String(options.query || '').trim().toLowerCase()
  const severity = String(options.severity || 'all').toLowerCase()
  const kevOnly = Boolean(options.kevOnly)
  const withChecksOnly = Boolean(options.withChecksOnly)

  const filtered = []
  for (const briefing of list) {
    const briefingId = String(briefing?.id || '').toLowerCase()
    const briefingAction = String(briefing?.action || '').toLowerCase()
    const briefingMatchesQuery = !query || briefingId.includes(query) || briefingAction.includes(query)

    const matchingCves = (briefing?.cves || []).filter((cve) => {
      if (severity !== 'all' && String(cve?.severity || '').toLowerCase() !== severity) {
        return false
      }
      if (kevOnly && !cve?.known_exploited) {
        return false
      }
      if (withChecksOnly && (!Array.isArray(cve?.checks) || cve.checks.length === 0)) {
        return false
      }
      if (!query || briefingMatchesQuery) {
        return true
      }
      const cveId = String(cve?.id || '').toLowerCase()
      const title = String(cve?.title || '').toLowerCase()
      const products = (cve?.products || []).map((p) => String(p).toLowerCase())
      const checks = (cve?.checks || []).map((c) => String(c?.id || '').toLowerCase())
      return (
        cveId.includes(query) ||
        title.includes(query) ||
        products.some((p) => p.includes(query)) ||
        checks.some((c) => c.includes(query))
      )
    })

    const rawCves = Array.isArray(briefing?.cves) ? briefing.cves : []
    if (matchingCves.length > 0 || (rawCves.length === 0 && severity === 'all' && !kevOnly && !withChecksOnly && briefingMatchesQuery)) {
      filtered.push({ ...briefing, cves: matchingCves })
    }
  }
  return filtered
}
