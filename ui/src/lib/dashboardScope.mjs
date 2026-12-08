/**
 * Dashboard decisions that must never turn missing data into an all-clear.
 *
 * - postureState: exposure for the selected cohort is shown only when it was read for that
 *   cohort; a failed read with nothing to show is "unavailable", never zeros.
 * - coverageScope: the coverage card sums one page of domains with a bounded number of members
 *   each; whenever either bound cut something off, the card says what it covers.
 * - cohortScopingNote: recent scans and activity are matched to a cohort through the bounded
 *   exposure page; above that page the match is approximate and the card says so.
 */

/**
 * @param {{ enabled: boolean, exposure: object | null | undefined, failed: boolean }} input
 * @returns {'disabled' | 'loading' | 'unavailable' | 'ready'}
 */
export function postureState({ enabled, exposure, failed }) {
  if (!enabled) return 'disabled'
  if (exposure && exposure.metrics) return 'ready'
  return failed ? 'unavailable' : 'loading'
}

/** Members a group returned versus the members it has. */
function groupTruncated(group) {
  if (!group || typeof group !== 'object') return false
  if (group.subdomains_truncated === true) return true
  const shown = Array.isArray(group.subdomains) ? group.subdomains.length : 0
  const count = Number(group.subdomain_count)
  return Number.isFinite(count) && count > shown
}

/**
 * @param {{ groups: object[], hasMore: boolean, total: string | null }} input
 * @returns {{ show: boolean, domains: number, hasMore: boolean, truncatedGroups: number, total: string | null, text: string | null }}
 */
export function coverageScope({ groups, hasMore, total }) {
  const list = Array.isArray(groups) ? groups : []
  const truncatedGroups = list.filter(groupTruncated).length
  const parts = []
  if (hasMore) parts.push(`Across the ${list.length.toLocaleString()} domains with the most findings${total ? `, of ${total}` : ''}.`)
  if (truncatedGroups) {
    parts.push(`${truncatedGroups.toLocaleString()} domain${truncatedGroups === 1 ? ' has' : 's have'} more subdomains than counted here.`)
  }
  return {
    show: parts.length > 0, domains: list.length, hasMore: Boolean(hasMore), truncatedGroups, total: total || null,
    text: parts.length ? parts.join(' ') : null,
  }
}

/**
 * @param {{ view: string, exposure: { assets?: unknown[], total?: number, metrics?: { asset_count?: number } } | null | undefined }} input
 * @returns {string | null}
 */
export function cohortScopingNote({ view, exposure }) {
  if (view === 'all' || !exposure) return null
  const shown = Array.isArray(exposure.assets) ? exposure.assets.length : 0
  const total = Number(exposure.total ?? exposure.metrics?.asset_count ?? 0)
  if (!Number.isFinite(total) || total <= shown) return null
  return `Cohort matching uses the ${shown.toLocaleString()} highest-ranked of ${total.toLocaleString()} assets; rows for other assets in this cohort may be missing. All cohorts shows everything.`
}

export const COHORT_VIEWS = ['operational', 'production', 'staging', 'non_operational', 'all']
const COHORT_MEMBERS = {
  operational: ['production', 'staging', 'unclassified'],
  production: ['production'],
  staging: ['staging'],
  non_operational: ['lab', 'demo', 'calibration', 'internal'],
}
const COHORT_LABELS = { production: 'production', staging: 'staging', unclassified: 'unclassified', lab: 'lab',
  demo: 'demo', calibration: 'calibration', internal: 'internal' }

/** The dashboard scope a URL names (`?cohort=`); anything else is the default, operational. */
export function parseCohortView(value) {
  return COHORT_VIEWS.includes(value) ? value : 'operational'
}

/**
 * When the chosen scope holds no assets but other cohorts do, say so instead of showing an empty
 * install ("No scan results yet. Add a target…"). Counts come from the server: `cohort_counts`
 * (assets per cohort, over every asset) and the dashboard's install-wide open findings, which all
 * lie outside an empty scope. Null when the scope has assets, the install is empty, or the scope
 * is "all".
 */
export function outOfScopeSummary({ view, exposure, installFindings }) {
  if (view === 'all' || !exposure) return null
  const scoped = Number(exposure.metrics?.asset_count ?? exposure.total ?? 0)
  if (scoped > 0) return null
  const counts = exposure.cohort_counts || {}
  const members = new Set(COHORT_MEMBERS[view] || [])
  const elsewhere = Object.entries(counts)
    .filter(([cohort, count]) => !members.has(cohort) && Number(count) > 0)
    .sort((a, b) => Number(b[1]) - Number(a[1]))
  const assets = elsewhere.reduce((sum, [, count]) => sum + Number(count), 0)
  if (!assets) return null
  const findings = Math.max(0, Number(installFindings) || 0)
  const where = elsewhere.map(([cohort, count]) => `${Number(count).toLocaleString('en-US')} ${COHORT_LABELS[cohort] || cohort}`).join(', ')
  const plural = (n, word) => `${n.toLocaleString('en-US')} ${word}${n === 1 ? '' : 's'}`
  return {
    assets, findings, where,
    text: `Nothing in this scope yet. ${plural(assets, 'target')}${findings ? ` and ${plural(findings, 'open finding')}` : ''} `
      + `${assets + findings === 1 ? 'is' : 'are'} in other cohorts (${where}).`,
  }
}

/** What each Dashboard cohort scope is called in its select. */
export const COHORT_VIEW_LABELS = {
  operational: 'Operational + unclassified',
  production: 'Production only',
  staging: 'Staging only',
  non_operational: 'Lab / demo / calibration / internal',
  all: 'All cohorts',
}

/** How many results the cohort filter hides from a list, said in the filter's own name. */
export function hiddenResultsNote({ view, total, shown }) {
  if (view === 'all') return null
  const hidden = Math.max(0, Number(total || 0) - Number(shown || 0))
  if (!hidden) return null
  return {
    hidden,
    text: `The ${COHORT_VIEW_LABELS[view] || view} filter hides ${hidden.toLocaleString('en-US')} result${hidden === 1 ? '' : 's'}.`,
  }
}

/**
 * Whether a cohort scope can leave anything out: false when every asset the server counts
 * (`cohort_counts`, over every asset) is a member of the scope, as on an install with no lab,
 * demo, calibration or internal targets. Rows the dashboard matches to a cohort through the
 * bounded exposure page are then all in scope, and no "filter hides N" note may contradict the
 * scope's own counts. Unknown counts (the exposure not read yet) keep the scope filtering.
 */
export function scopeExcludes({ view, counts }) {
  if (view === 'all') return false
  if (!counts || typeof counts !== 'object') return true
  const members = new Set(COHORT_MEMBERS[view] || [])
  return Object.entries(counts).some(([cohort, count]) => !members.has(cohort) && Number(count) > 0)
}

const PRIORITY_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }

/**
 * Actions in the findings list's order, most severe first; items of one priority keep the order
 * they came in (the server's own order within a priority).
 */
export function rankActions(items) {
  return (Array.isArray(items) ? items : [])
    .map((item, index) => ({ item, index }))
    .sort((a, b) => ((PRIORITY_RANK[a.item?.priority] ?? 5) - (PRIORITY_RANK[b.item?.priority] ?? 5)) || (a.index - b.index))
    .map(({ item }) => item)
}

/**
 * The open critical and high findings of a scope, as the Top actions' first item: what the
 * findings list puts first. Null when there are none.
 */
export function severeFindingsAction({ critical, high }) {
  const c = Math.max(0, Number(critical) || 0)
  const h = Math.max(0, Number(high) || 0)
  if (!c && !h) return null
  const href = c && h
    ? '/findings?status=active&severity=critical,high'
    : c
      ? '/findings?status=active&severity=critical'
      : '/findings?status=active&severity=high'
  return {
    id: 'deploy-gate-blockers', priority: c ? 'critical' : 'high', category: 'Findings',
    title: 'Fix open critical and high findings',
    detail: `${c.toLocaleString('en-US')} critical and ${h.toLocaleString('en-US')} high open finding${c + h === 1 ? '' : 's'} in this scope.`,
    href, action_label: 'Review findings', count: c + h,
  }
}

/**
 * Timeline kinds that are always work on one target (api/operations/router.py). One that has
 * lost its target link (a historical command result whose scan is gone) cannot be placed in a
 * cohort, so a scoped view leaves it out instead of showing it everywhere.
 */
const TARGET_WORK_KINDS = new Set([
  'command_result', 'campaign_action', 'scan', 'schedule', 'evidence_instance', 'refuter_review', 'export_event',
])

/**
 * Whether an activity event with neither target id nor target URL is install-wide, and so shown
 * in every cohort view. Target work is never install-wide.
 * @param {{ kind?: string | null }} event
 * @returns {boolean}
 */
export function isInstallWideActivity(event) {
  return !TARGET_WORK_KINDS.has(String(event?.kind || ''))
}
