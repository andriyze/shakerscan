// Paged Hunt Timeline state. A live run is re-read every few seconds without its action history,
// while the Timeline holds the pages the operator has loaded. Actions are inserted as `reserved` or
// `running` and settled later, so each poll re-reads the loaded pages that still hold an unsettled
// row and replaces rows by action id; pages the operator loaded are never dropped.

/** Action states the server still settles (api/hunt/activity.py IN_FLIGHT_STATES). */
export const IN_FLIGHT_ACTION_STATES = new Set(['reserved', 'running'])

export const isInFlightAction = (action) => IN_FLIGHT_ACTION_STATES.has(action?.status)

/**
 * Replace rows by action id in their current position and add rows not seen before.
 * A settled row is never replaced by an older unsettled copy of itself.
 *
 * Without `after`, new rows are appended. With `after` (the action id a cursor page was read
 * after, or null for the first page), `incoming` is a contiguous run of the server's order, so a
 * new row is placed right after the row before it in that run: an action that committed late
 * lands in its place in the history instead of at the end.
 */
export function mergeActionRows(existing, incoming, after) {
  if (!incoming || incoming.length === 0) return existing
  const ordered = after !== undefined
  const position = new Map(existing.map((row, index) => [row.action_id, index]))
  let next = existing
  const appended = []
  // Rows to insert after an existing row (by its id); `null` is the start of the history.
  const inserts = new Map()
  let previous = ordered ? (after === null ? null : position.has(after) ? after : undefined) : undefined
  for (const row of incoming) {
    const index = position.get(row.action_id)
    if (index === undefined) {
      if (previous === undefined) {
        position.set(row.action_id, existing.length + appended.length)
        appended.push(row)
      } else {
        if (!inserts.has(previous)) inserts.set(previous, [])
        inserts.get(previous).push(row)
        position.set(row.action_id, -1)
      }
      continue
    }
    if (ordered && index >= 0) previous = row.action_id
    if (index < 0 || index >= existing.length) continue
    const current = next[index]
    if (current === row || (!isInFlightAction(current) && isInFlightAction(row))) continue
    if (next === existing) next = existing.slice()
    next[index] = row
  }
  if (inserts.size === 0) return appended.length > 0 ? [...next, ...appended] : next
  const result = [...(inserts.get(null) || [])]
  for (const row of next) {
    result.push(row)
    const following = inserts.get(row.action_id)
    if (following) result.push(...following)
  }
  return appended.length > 0 ? [...result, ...appended] : result
}

/**
 * Return the further settled resume point between `current` and `candidate` in `rows`.
 * Both cursors name server-confirmed settled boundaries; when concurrent reads overlap, the
 * later one in the merged history is always valid and prevents the cursor from stalling.
 */
export function advanceSettledCursor(rows, current, candidate) {
  if (!candidate) return current ?? null
  if (!current || current === candidate) return candidate
  const currentIndex = rows.findIndex((row) => row.action_id === current)
  const candidateIndex = rows.findIndex((row) => row.action_id === candidate)
  if (candidateIndex < 0) return current
  return candidateIndex > currentIndex ? candidate : current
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
 * Cursor reads of the Timeline (servers that answer `actions_next_after`).
 *
 * `fetchAfter(after)` answers one paged Hunt read after action `after` (null: the first page):
 * `actions`, `actions_total`, `actions_has_more` and `actions_next_after`, the server's settled
 * resume point. Every row up to that point is final, so the history is read again from it rather
 * than from the last row shown: a row stamped earlier that commits after a later row was served
 * is still returned. The rows past it may be re-read; they are merged by action id.
 *
 * `settled` is the resume point held so far. It only moves on a read that started at it, so a
 * read chained past unsettled rows (to make progress) never advances it over a gap.
 * Reads stop at the end of the history, after `minNew` new rows, or after `maxPages` reads.
 */
export async function readActionsAfter(loaded, { fetchAfter, settled = null, continuation = null, minNew = Infinity, maxPages = 20 }) {
  let actions = loaded
  let resume = settled
  // Load more follows visible rows even when settlement is pinned for many pages.
  // Polls always replay from the safe boundary to catch late commits.
  const loadingMore = Number.isFinite(minNew)
  let from = continuation ?? (loadingMore && maxPages > 1 ? loaded.at(-1)?.action_id ?? settled : settled)
  let next = null
  let total = loaded.length
  const seen = new Set()
  for (let reads = 0; reads < maxPages; reads += 1) {
    const page = await fetchAfter(from)
    const rows = page.actions || []
    for (const row of rows) seen.add(row.action_id)
    actions = mergeActionRows(actions, rows, from)
    if (typeof page.actions_total === 'number') total = page.actions_total
    if (from === resume && typeof page.actions_next_after === 'string') resume = page.actions_next_after
    const last = rows.at(-1)?.action_id
    if (!page.actions_has_more || !last) {
      // At the tail with rows still missing: replay the gap in bounded chunks.
      if (loadingMore && reads === 0 && !continuation && from !== resume && actions.length < total) {
        from = resume
        continue
      }
      break
    }
    if (actions.length - loaded.length >= minNew) {
      next = last
      break
    }
    from = last
    if (reads === maxPages - 1) next = last
  }
  total = Math.max(total, actions.length)
  return { actions, settled: resume, continuation: actions.length < total ? next : null, total, hasMore: actions.length < total, seen }
}

/**
 * One poll's refresh of a cursor-read Timeline: once the operator has reached the end, the history
 * after the settled resume point (new and late-committed actions, and unsettled rows), then each
 * loaded unsettled row not covered by that read, read from the row before it.
 */
export async function refreshActionsByCursor(loaded, { fetchAfter, settled = null, continuation = null, replayPending = false, hasMore, total, maxPages = 20 }) {
  let actions = loaded
  let resume = settled
  let nextTotal = Math.max(total, loaded.length)
  let covered = new Set()
  // A capped poll can leave a backlog even when the operator had reached
  // the end. Continue that read on the next tick, then replay from resume.
  let next = null
  const following = !hasMore || Boolean(continuation) || replayPending
  if (following) {
    const tail = await readActionsAfter(actions, { fetchAfter, settled: resume, continuation, maxPages })
    next = tail.continuation
    covered = tail.seen
    actions = tail.actions
    resume = tail.settled
    nextTotal = tail.total
  }
  for (let index = 0; index < actions.length; index += 1) {
    const row = actions[index]
    if (!isInFlightAction(row) || covered.has(row.action_id)) continue
    const after = index > 0 ? actions[index - 1].action_id : null
    const page = await fetchAfter(after)
    for (const item of page.actions || []) covered.add(item.action_id)
    actions = mergeActionRows(actions, page.actions || [], after)
    if (typeof page.actions_total === 'number') nextTotal = page.actions_total
  }
  nextTotal = Math.max(nextTotal, actions.length)
  // A row may have committed behind our continuation while we read the tail.
  // Keep polling from the safe boundary until the missing rows are accounted for.
  const missing = actions.length < nextTotal
  return {
    actions, settled: resume, continuation: missing ? next : null,
    replayPending: following && missing && !next, total: nextTotal, hasMore: missing,
  }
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
