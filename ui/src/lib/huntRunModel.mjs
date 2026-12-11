// Pure presentation logic for one Hunt run: tabs, decisions waiting on the operator,
// budget use against limits, requests grouped under the action that sent them.

export const RUN_TABS = ['results', 'requests', 'timeline', 'details', 'ssh']

const LIVE = new Set(['active', 'awaiting_planner'])

export function huntIsLive(hunt) {
  return LIVE.has(String(hunt?.status || '')) && !hunt?.completed_at
}

/** A finished run opens on its results; a live one on its requests. A #hash picks a tab. */
export function defaultRunTab(hunt, hash = '') {
  const requested = String(hash || '').replace(/^#/, '')
  if (RUN_TABS.includes(requested)) return requested
  return huntIsLive(hunt) ? 'requests' : 'results'
}

// Budget limits are named max_*; settled usage uses the counter's own name.
const USAGE_KEY = {
  max_capability_calls: 'agent_actions',
  max_http_requests: 'http_requests',
  max_state_changing_requests: 'state_changing_requests',
  max_verifier_write_requests: 'verifier_write_requests',
  max_active_actions: 'active_actions',
  max_browser_actions: 'browser_actions',
  max_candidates: 'candidates',
  max_verifications: 'verifications',
  max_oob_interactions: 'oob_interactions',
  max_hosts: 'hosts_attempted',
  max_tcp_ports: 'tcp_ports_attempted',
  max_udp_ports: 'udp_ports_attempted',
  max_device_fragility_points: 'device_fragility_points',
}

/**
 * Each budget dimension with its settled use. A zero limit is a disabled dimension, listed
 * separately so it does not read as "0 of 0 used".
 */
export function budgetUsage(hunt, labels = {}, nowMs = Date.now()) {
  const limits = hunt?.budget || {}
  const used = hunt?.budget_used || {}
  const rows = []
  const disabled = []
  for (const [name, rawLimit] of Object.entries(limits)) {
    const limit = Number(rawLimit)
    if (!Number.isFinite(limit)) continue
    const label = String(labels[name] || name.replace(/^max_/, '').replaceAll('_', ' ')).replace(/^Maximum /, '')
    if (limit <= 0) { disabled.push(label); continue }
    let value
    if (name === 'max_duration_seconds') {
      const start = Date.parse(hunt?.created_at || '')
      const end = hunt?.completed_at ? Date.parse(hunt.completed_at) : nowMs
      value = Number.isFinite(start) && Number.isFinite(end) && end >= start ? Math.round((end - start) / 1000) : 0
    } else {
      value = Number(used[USAGE_KEY[name] ?? name.replace(/^max_/, '')] || 0)
    }
    rows.push({ name, label, used: value, limit, ratio: Math.min(1, value / limit) })
  }
  rows.sort((a, b) => b.ratio - a.ratio || a.label.localeCompare(b.label))
  // Verifier writes are shown beside the state-changing ceiling: both bound writes to the target.
  const verifier = rows.findIndex(row => row.name === 'max_verifier_write_requests')
  if (verifier >= 0 && rows.some(row => row.name === 'max_state_changing_requests')) {
    const [row] = rows.splice(verifier, 1)
    rows.splice(rows.findIndex(item => item.name === 'max_state_changing_requests') + 1, 0, row)
  }
  return { rows, disabled: disabled.sort() }
}

/** The budget limit a stop reason such as `budget_exhausted:hosts_attempted` ran out of. */
export function exhaustedDimension(hunt) {
  const counter = String(hunt?.stop_reason || '').match(/^budget_exhausted:([a-z_]+)/)?.[1]
  if (!counter) return null
  if ((counter === 'tool_wall_seconds' || counter === 'duration_seconds') && (!hunt?.budget || 'max_duration_seconds' in hunt.budget)) {
    return 'max_duration_seconds'
  }
  if (counter in USAGE_KEY) return counter
  const limit = Object.entries(USAGE_KEY).find(([, used]) => used === counter)?.[0]
  return limit || (`max_${counter}` in (hunt?.budget || {}) ? `max_${counter}` : null)
}

/** Decisions only the operator can make, in the order they block progress. */
export function pendingDecisions(hunt, shellPlans = []) {
  const decisions = []
  for (const plan of shellPlans) {
    if (plan?.status === 'proposed') decisions.push({ kind: 'ssh_plan', id: plan.plan_id })
  }
  if (hunt?.status === 'budget_exhausted' && !hunt?.completed_at) {
    decisions.push({ kind: 'budget', id: 'budget', reason: String(hunt?.stop_reason || '').replace(/^budget_exhausted:?/, '').replaceAll('_', ' ') })
  }
  // Permission requests a refused action is waiting on. Read-only here: a person approves them in
  // a terminal (`shakerscan approve <id>`); the page never needs to.
  if (!hunt?.completed_at) {
    for (const request of hunt?.pending_permission_requests || []) {
      if (!request?.id) continue
      decisions.push({
        kind: 'permission', id: String(request.id), title: String(request.title || request.kind || 'Permission request'),
        command: String(request.approve_command || `shakerscan approve ${request.id}`),
      })
    }
  }
  return decisions
}

const DECIDED_STATUSES = new Set(['granted', 'denied', 'expired', 'withdrawn'])
const DECISION_VIA_TEXT = {
  terminal_stepup: 'in a terminal with step-up',
  approver_session: 'in an approver session',
  preauthorization: 'by pre-authorization',
  ui_session: 'in the browser',
  local_confirm: 'in a terminal',
}

/**
 * Permission requests that are no longer pending, newest decision first, with who decided, how
 * and when. Once decided a request leaves `pending_permission_requests`; this keeps it readable.
 */
export function decidedPermissionRequests(rows) {
  return (rows || [])
    .filter(row => row?.id && DECIDED_STATUSES.has(String(row.status || '')))
    .map(row => ({
      id: String(row.id),
      title: String(row.title || row.kind || 'Permission request'),
      status: String(row.status),
      decidedBy: row.decided_by ? String(row.decided_by) : null,
      via: row.decision_via ? (DECISION_VIA_TEXT[row.decision_via] || String(row.decision_via).replaceAll('_', ' ')) : null,
      decidedAt: String(row.status) === 'expired'
        ? (row.expires_at ? String(row.expires_at) : row.decided_at ? String(row.decided_at) : null)
        : (row.decided_at ? String(row.decided_at) : null),
    }))
    .sort((left, right) => String(right.decidedAt || '').localeCompare(String(left.decidedAt || '')))
}

/** Requests keyed by the action that sent them; requests with no recorded action stay separate. */
export function requestsByAction(rows) {
  const byAction = new Map()
  const unlinked = []
  for (const row of rows || []) {
    const actionId = row?.hunt_action_id
    if (!actionId) { unlinked.push(row); continue }
    if (!byAction.has(actionId)) byAction.set(actionId, [])
    byAction.get(actionId).push(row)
  }
  return { byAction, unlinked }
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const CVE_RE = /^CVE-[0-9]{4}-[0-9]{4,19}$/i
const HUNT_KINDS = new Set(['web', 'api', 'network', 'device'])
const HUNT_BUDGETS = new Set(['fast', 'balanced', 'thorough'])
export const MAX_SEED_ADVISORIES = 10
export const MAX_SEED_FINDINGS = 20

/** Parse comma/whitespace-separated CVE identifiers into unique uppercase valid/invalid lists. */
export function parseSeedAdvisoryInput(raw) {
  const tokens = String(raw || '').split(/[\s,]+/).map(item => item.trim()).filter(Boolean)
  const valid = []
  const invalid = []
  for (const token of tokens) {
    const normalized = token.toUpperCase()
    if (CVE_RE.test(normalized)) {
      if (!valid.includes(normalized)) valid.push(normalized)
    } else if (!invalid.includes(token)) {
      invalid.push(token)
    }
  }
  return { valid, invalid }
}

/**
 * Build a copy-safe `shakerscan hunt start ...` CLI command for a target and optional seeds.
 * Accepts only strictly validated UUIDs, CVE IDs, target kinds, and budget profiles so untrusted
 * text can never inject shell metacharacters.
 */
export function seededHuntStartCommand(options = {}) {
  const targetId = typeof options.targetId === 'string' && UUID_RE.test(options.targetId.trim())
    ? options.targetId.trim().toLowerCase()
    : ''
  if (!targetId) return 'shakerscan agent'
  const parts = ['shakerscan hunt start', `--target-id ${targetId}`]
  const kind = String(options.targetKind || '').trim().toLowerCase()
  if (HUNT_KINDS.has(kind)) parts.push(`--target-kind ${kind}`)
  const budget = String(options.budgetProfile || '').trim().toLowerCase()
  if (HUNT_BUDGETS.has(budget) && budget !== 'balanced') parts.push(`--budget-profile ${budget}`)
  const advisories = Array.isArray(options.seedAdvisoryIds) ? options.seedAdvisoryIds : []
  const seenAdv = new Set()
  for (const item of advisories) {
    const cve = String(item || '').trim().toUpperCase()
    if (CVE_RE.test(cve) && !seenAdv.has(cve) && seenAdv.size < MAX_SEED_ADVISORIES) {
      seenAdv.add(cve)
      parts.push(`--seed-advisory ${cve}`)
    }
  }
  const findings = Array.isArray(options.seedFindingIds) ? options.seedFindingIds : []
  const seenFind = new Set()
  for (const item of findings) {
    const fid = String(item || '').trim().toLowerCase()
    if (UUID_RE.test(fid) && !seenFind.has(fid) && seenFind.size < MAX_SEED_FINDINGS) {
      seenFind.add(fid)
      parts.push(`--seed-finding ${fid}`)
    }
  }
  if (options.activeTesting) parts.push('--active-testing')
  if (options.networkDiscovery) parts.push('--network-discovery')
  if (options.allowStateChangingHttp) parts.push('--allow-state-changing-http')
  if (options.allowOobInteractions) parts.push('--allow-oob-interactions')
  return parts.join(' ')
}

/**
 * The Hunt target kind of a target read (`GET /targets/{id}/asset`), as the launcher derives it:
 * a connected device, a host (`host://`) or a web origin. Null when the read does not say.
 */
export function huntKindForTargetDetail(detail, targetId) {
  const target = detail?.target
  if (!target) return null
  const id = String(targetId || '').trim().toLowerCase()
  // The id may name one of the asset's web origins rather than the asset itself.
  if ((detail.origins || []).some((origin) => String(origin?.id || '').toLowerCase() === id)) return 'web'
  if (target.connected_device) return 'device'
  const locator = String(target.url || target.locator || '')
  if (/^host:\/\//i.test(locator)) return 'network'
  if (/^https?:\/\//i.test(locator)) return 'web'
  return null
}

/**
 * The terminal command a managed workspace shows for a seeded Hunt link, or null when it would not
 * run: `hunt start` needs a target id and its kind (the CLI refuses a start without
 * `--target-kind`), and a seeded launch needs at least one seed.
 */
export function seededHuntLaunchCommand({ targetId, targetKind, seedAdvisoryIds = [], seedFindingIds = [] } = {}) {
  if (!UUID_RE.test(String(targetId || '').trim())) return null
  if (!HUNT_KINDS.has(String(targetKind || '').trim().toLowerCase())) return null
  const command = seededHuntStartCommand({ targetId, targetKind, seedAdvisoryIds, seedFindingIds })
  return /--seed-(advisory|finding) /.test(command) ? command : null
}

/** The link parameters that preselect the Hunt launcher; other parameters (history sort, page, search) are not. */
export const HUNT_DEEP_LINK_PARAMS = ['target', 'target_id', 'advisory', 'advisories', 'seed_advisory', 'finding', 'seed_finding', 'objective']

/**
 * Read a Hunt page link. `key` changes only when a deep-link parameter does, so the page reacts to
 * a new link and not to the history list writing its sort or search into the URL. The launcher
 * opens for a `target` or a seed; `target_id` alone is a history filter and opens nothing.
 */
export function huntDeepLink(params) {
  const getAll = (name) => (params && typeof params.getAll === 'function' ? params.getAll(name) : [])
  const get = (name) => getAll(name)[0] || ''
  const key = HUNT_DEEP_LINK_PARAMS.map((name) => `${name}=${getAll(name).join(',')}`).join('&')
  const advisories = parseSeedAdvisoryInput(['advisory', 'advisories', 'seed_advisory'].flatMap(getAll).join(', '))
    .valid.slice(0, MAX_SEED_ADVISORIES)
  const findings = Array.from(new Set(['finding', 'seed_finding'].flatMap(getAll)
    .flatMap((entry) => entry.split(/[\s,]+/))
    .map((entry) => entry.trim().toLowerCase())
    .filter((entry) => UUID_RE.test(entry)))).slice(0, MAX_SEED_FINDINGS)
  const targetId = get('target') || get('target_id')
  const openLauncher = !get('run') && Boolean(get('target') || advisories.length > 0 || findings.length > 0)
  return { key, targetId, advisories, findings, objective: get('objective'), openLauncher }
}

/** What to paste into the terminal so a coding agent picks this Hunt up. */
export function agentHandoff(hunt) {
  const id = String(hunt?.hunt_id || '')
  const seedAdvisories = (hunt?.context_pack?.seed_advisories?.items || [])
    .map(item => String(item?.cve_id || '').trim().toUpperCase())
    .filter(cve => CVE_RE.test(cve))
  const seedFindings = (hunt?.context_pack?.seed_findings?.items || [])
    .map(item => String(item?.id || '').trim())
    .filter(fid => UUID_RE.test(fid))
  const focus = []
  if (seedAdvisories.length > 0) focus.push(`seeded advisories (${seedAdvisories.join(', ')})`)
  if (seedFindings.length > 0) focus.push(`seeded finding${seedFindings.length === 1 ? '' : 's'} (${seedFindings.join(', ')})`)
  const suffix = focus.length > 0 ? ` Start from the ${focus.join(' and ')} in its briefing.` : ''
  return {
    command: 'shakerscan agent',
    prompt: `Drive ShakerScan Hunt ${id}. Read it with \`shakerscan hunt get ${id} --no-actions\`, then work toward its objective using only the capabilities it allows, and finish with a debrief.${suffix}`,
  }
}

/**
 * From the Hunt record export: what each action was called with and why it failed, keyed by
 * action ID. The record is the server's masked decision trace, never model chain-of-thought.
 */
export function actionOutcomes(record) {
  const byAction = new Map()
  for (const entry of record?.decision_trace || []) {
    if (!entry?.action_id) continue
    const outcome = entry.outcome || {}
    const errors = [outcome.error, ...(Array.isArray(outcome.parser_errors) ? outcome.parser_errors : []), outcome.reason, outcome.detail]
      .filter(value => typeof value === 'string' && value.trim())
    byAction.set(entry.action_id, {
      input: entry.decision?.input && typeof entry.decision.input === 'object' ? entry.decision.input : null,
      errors: [...new Set(errors.map(value => value.trim()))],
    })
  }
  return byAction
}

/** Call arguments as short key/value pairs; nested values are compact JSON, long values clipped. */
export function callArguments(input, maxValue = 160) {
  if (!input || typeof input !== 'object') return []
  return Object.entries(input)
    .filter(([, value]) => value !== null && value !== undefined && value !== '')
    .map(([key, value]) => {
      const text = typeof value === 'string' ? value : JSON.stringify(value)
      return { key, value: text.length > maxValue ? `${text.slice(0, maxValue - 1)}…` : text, full: text }
    })
}

// Stop reasons a person should read as a sentence, not a code.
const STOP_REASON_TEXT = {
  permission_authority_unrepaired:
    'Stopped on upgrade: this Hunt\'s granted permissions could not be rebuilt after a revocation, so it was ' +
    'cancelled rather than left running on permissions nobody granted. Start a new Hunt to continue.',
}

const STOP_REASON_LABEL = {
  permission_authority_unrepaired: 'cancelled on upgrade: permissions could not be rebuilt',
}

export function huntStopReasonText(reason) {
  const code = String(reason || '')
  return STOP_REASON_TEXT[code] || code.replaceAll('_', ' ')
}

// The short form, for a list row.
export function huntStopReasonLabel(reason) {
  const code = String(reason || '')
  return STOP_REASON_LABEL[code] || code.replaceAll('_', ' ')
}
