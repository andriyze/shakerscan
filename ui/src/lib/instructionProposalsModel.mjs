// Pending instruction and saved-action proposals as the target page shows them. Proposal text is
// untrusted (a Hunt wrote it): everything here returns plain strings and data for React to render
// as text, never markup.

export const RETAINED_PROPOSER = 'hunt:retained-checks'
export const REVIEW_ANCHOR = 'pending-proposals'
export const REVIEW_COMMAND = 'shakerscan knowledge review'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

/** The pending proposals of one kind ('instructions' or 'saved_action'). */
export function pendingOfKind(proposals, kind) {
  return (Array.isArray(proposals) ? proposals : [])
    .filter((item) => item && item.status === 'pending' && (item.kind || 'instructions') === kind)
}

/**
 * A saved-action proposal's recipe, read from the exact text the reviewer accepts (the engine's
 * review text is the recipe as JSON). Null when it is not a recipe (a deletion, or unreadable).
 */
export function proposedRecipe(proposal) {
  if (!proposal || proposal.kind !== 'saved_action' || proposal.action_operation === 'delete') return null
  try {
    const recipe = JSON.parse(String(proposal.methodology ?? ''))
    if (!recipe || typeof recipe !== 'object' || !Array.isArray(recipe.steps)) return null
    const steps = recipe.steps.filter((step) => step && typeof step === 'object' && typeof step.capability === 'string')
      .map((step) => ({ capability: step.capability, input: step.input && typeof step.input === 'object' ? step.input : {} }))
    return { name: String(recipe.name ?? ''), instructions: String(recipe.instructions ?? ''), steps }
  } catch {
    return null
  }
}

const shown = (value) => (typeof value === 'string' ? value : JSON.stringify(value))

/** One step in words: an HTTP-shaped step as "GET origin/path", any other as capability and inputs. */
export function stepSummary(step) {
  const input = step?.input && typeof step.input === 'object' ? step.input : {}
  const { method, origin, path, ...rest } = input
  if (typeof path === 'string' && (typeof method === 'string' || typeof origin === 'string')) {
    const where = `${typeof origin === 'string' ? origin : ''}${path}`
    const extra = Object.entries(rest).map(([key, value]) => `${key}=${shown(value)}`)
    return [typeof method === 'string' ? method : '', where, ...extra].filter(Boolean).join(' ')
  }
  const values = Object.entries(input).map(([key, value]) => `${key}=${shown(value)}`)
  return values.length ? values.join(' ') : 'no input'
}

/** Steps proposed across these saved-action proposals. */
export function proposedStepCount(proposals) {
  return pendingOfKind(proposals, 'saved_action').reduce((total, item) => total + (proposedRecipe(item)?.steps.length ?? 0), 0)
}

/** "1 pending · 5 steps" for saved actions, "2 pending" for instructions, '' when none. */
export function pendingBadgeText(proposals, kind) {
  const pending = pendingOfKind(proposals, kind)
  if (!pending.length) return ''
  const steps = kind === 'saved_action' ? proposedStepCount(pending) : 0
  return `${pending.length} pending${steps ? ` · ${steps} step${steps === 1 ? '' : 's'}` : ''}`
}

/** Who proposed it, in words. */
export function proposerLabel(proposal) {
  const by = String(proposal?.proposed_by ?? '')
  if (by === RETAINED_PROPOSER) return 'Checks retained from finished Hunts'
  if (by.startsWith('hunt:')) return 'Proposed by a Hunt'
  if (by.startsWith('operator:')) return 'Proposed by an operator'
  return 'Proposed'
}

/** The Hunt that proposed it, when it names one. */
export function sourceHuntId(proposal) {
  const id = proposal?.hunt_id
  return typeof id === 'string' && UUID.test(id) ? id : null
}

/** Evidence references the proposal names (record ids only). */
export function evidenceRefs(proposal) {
  return (Array.isArray(proposal?.evidence_refs) ? proposal.evidence_refs : []).filter((ref) => typeof ref === 'string' && UUID.test(ref))
}

/** Which card holds the page's review anchor: the first kind with a pending proposal. */
export function anchorKind(proposals) {
  if (pendingOfKind(proposals, 'instructions').length) return 'instructions'
  if (pendingOfKind(proposals, 'saved_action').length) return 'saved_action'
  return null
}

/** Accepting names the digest of the text the reviewer saw; the engine refuses any other text. */
export function acceptBody(proposal) {
  return { note: null, methodology_sha256: String(proposal?.methodology_sha256 ?? '') }
}

/** Pending proposals per target, most first, for the review list. */
export function pendingByTarget(proposals) {
  const groups = new Map()
  for (const item of Array.isArray(proposals) ? proposals : []) {
    if (!item || item.status !== 'pending' || typeof item.target_id !== 'string' || !UUID.test(item.target_id)) continue
    const group = groups.get(item.target_id) || {
      targetId: item.target_id, name: String(item.target_name || item.target_url || item.target_id), count: 0, steps: 0, instructions: 0,
    }
    group.count += 1
    if ((item.kind || 'instructions') === 'instructions') group.instructions += 1
    else group.steps += proposedRecipe(item)?.steps.length ?? 0
    groups.set(item.target_id, group)
  }
  return [...groups.values()].sort((a, b) => b.count - a.count || a.name.localeCompare(b.name))
}

/** The target page's review link for one target. */
export const reviewHref = (targetId) => `/targets/${encodeURIComponent(targetId)}/asset#${REVIEW_ANCHOR}`

/** A finish's review_url, only in the one shape the engine writes (a target page's review anchor). */
export function safeReviewUrl(value) {
  const text = typeof value === 'string' ? value : ''
  const found = text.match(/^\/targets\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\/asset#pending-proposals$/i)
  return found ? reviewHref(found[1]) : null
}

/**
 * Which target UUID owns the instructions, saved actions, learned knowledge and pending proposals
 * shown on /targets/<id>/asset. GET /targets/<service_id>/asset resolves a linked service UUID to
 * its host asset in data.target.id, while proposals and instructions are keyed by exact target UUID.
 */
export function reviewTarget(routeId, data) {
  const host = data?.target
  if (!host || typeof host.id !== 'string' || !host.id) return null
  const requested = typeof data?.requested_target_id === 'string' && UUID.test(data.requested_target_id)
    ? data.requested_target_id
    : (typeof routeId === 'string' && UUID.test(routeId) ? routeId : host.id)
  const origin = (Array.isArray(data?.origins) ? data.origins : [])
    .find((item) => item && item.id === requested && item.id !== host.id) || null
  if (origin) {
    return {
      id: origin.id,
      name: String(origin.name || origin.url || origin.id),
      isServiceOrigin: true,
      originUrl: typeof origin.url === 'string' ? origin.url : null,
    }
  }
  if (typeof data?.requested_target_id === 'string' && UUID.test(data.requested_target_id) && data.requested_target_id !== host.id) {
    return {
      id: data.requested_target_id,
      name: String(host.name || host.locator || data.requested_target_id),
      isServiceOrigin: true,
      originUrl: null,
    }
  }
  return {
    id: host.id,
    name: String(host.name || host.locator || host.id),
    isServiceOrigin: false,
    originUrl: null,
  }
}
