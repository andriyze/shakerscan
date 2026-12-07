// Paged Hunt Timeline state. A live run is re-read every few seconds without its action history,
// while the Timeline holds the pages the operator has loaded. Actions are inserted as `reserved` or
// `running` and settled later, so each poll re-reads the loaded pages that still hold an unsettled
// row and replaces rows by action id; pages the operator loaded are never dropped.

/** Action states the server still settles (api/hunt/activity.py IN_FLIGHT_STATES). */
export const IN_FLIGHT_ACTION_STATES = new Set(['reserved', 'running'])

export const isInFlightAction = (action) => IN_FLIGHT_ACTION_STATES.has(action?.status)

/**
 * Replace rows by action id in their current position and append rows not seen before.
 * A settled row is never replaced by an older unsettled copy of itself.
 */
export function mergeActionRows(existing, incoming) {
  if (!incoming || incoming.length === 0) return existing
  const position = new Map(existing.map((row, index) => [row.action_id, index]))
  let next = existing
  const appended = []
  for (const row of incoming) {
    const index = position.get(row.action_id)
    if (index === undefined) {
      position.set(row.action_id, existing.length + appended.length)
      appended.push(row)
      continue
    }
    const current = next[index]
    if (current === row || (!isInFlightAction(current) && isInFlightAction(row))) continue
    if (next === existing) next = existing.slice()
    next[index] = row
  }
  return appended.length > 0 ? [...next, ...appended] : next
}

/**
 * The page offsets a poll must re-read: every loaded page holding an unsettled row and, once the
 * operator has reached the end of the history, the tail page so new actions appear.
 */
export function refreshOffsets(loaded, { pageSize, hasMore, total }) {
  const offsets = new Set()
  loaded.forEach((row, index) => {
    if (isInFlightAction(row)) offsets.add(Math.floor(index / pageSize) * pageSize)
  })
  if (!hasMore && total > loaded.length) {
    offsets.add(loaded.length)
  }
  return [...offsets].sort((a, b) => a - b)
}

/**
 * One poll's refresh of the loaded Timeline. `fetchPage(offset)` answers a paged Hunt read
 * (`actions`, `actions_total`). Returns the merged rows, the total and whether more remain.
 */
export async function refreshLoadedActions(loaded, { fetchPage, pageSize, hasMore, total }) {
  const offsets = refreshOffsets(loaded, { pageSize, hasMore, total })
  if (offsets.length === 0) {
    const nextTotal = Math.max(total, loaded.length)
    return { actions: loaded, total: nextTotal, hasMore: loaded.length < nextTotal }
  }
  const pages = await Promise.all(offsets.map((offset) => fetchPage(offset)))
  let actions = loaded
  let nextTotal = total
  for (const page of pages) {
    actions = mergeActionRows(actions, page.actions || [])
    if (typeof page.actions_total === 'number') nextTotal = page.actions_total
  }
  nextTotal = Math.max(nextTotal, actions.length)
  return { actions, total: nextTotal, hasMore: actions.length < nextTotal }
}

/**
 * When the masked decision record must be re-read: new actions or a change in any action's
 * status (the poll's outcome summary counts every action, loaded or not).
 */
export function timelineRecordKey(hunt) {
  const total = hunt?.actions_total ?? (hunt?.actions || []).length
  const statuses = hunt?.outcome_summary?.action_statuses
  const parts = statuses ? Object.keys(statuses).sort().map((status) => `${status}:${statuses[status]}`) : []
  if (!statuses && Array.isArray(hunt?.actions)) {
    const counts = {}
    for (const action of hunt.actions) counts[action.status] = (counts[action.status] || 0) + 1
    for (const status of Object.keys(counts).sort()) parts.push(`${status}:${counts[status]}`)
  }
  return `${total}|${parts.join(',')}`
}
