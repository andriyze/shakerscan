'use client'

import { pathSegment } from '@/lib/apiPath.mjs'
import { useEffect, useMemo, useRef, useState } from 'react'
import Link from '@/components/WorkspaceLink'
import { ChevronDown, ChevronRight } from 'lucide-react'
import { Button, Card } from '@/components/ui'
import { API_URL } from '@/lib/api'
import { fetchRetryingBusy } from '@/lib/busyRetry.mjs'
import { getHuntV2, type HuntV2 } from '@/lib/huntV2'
import { actionOutcomes, callArguments, requestsByAction, type ActionOutcome } from '@/lib/huntRunModel.mjs'
import { advanceSettledCursor, mergeActionRows, readActionsAfter, refreshActionsByCursor, refreshLoadedActions, timelineRecordKey } from '@/lib/huntTimelineModel.mjs'
import { formatFoldDuration, groupTimelineActions, INCOMPLETE_STATUSES, needsTimelineReview, timelineReviewTotal } from '@/lib/huntTimelineFold'
import { RequestRow, useExpandedSet, type HuntArchive, type HuntTransaction } from './HuntRequestsPanel'
import { formatHuntDuration, huntActionStatusClass } from './huntFormat'

type HuntAction = NonNullable<HuntV2['actions']>[number]

const formatBudget = (entries: Array<[string, number]>) => entries
  .map(([dimension, amount]) => `${amount} ${dimension.replaceAll('_', ' ')}`)
  .join(' · ')

function unsettledText(basis: string): string {
  return basis === 'legacy_reported_charge'
    ? 'Legacy reported charge: reservation versus actual was not retained.'
    : 'No durable reservation existed; displayed usage is reported execution data, not an exact settlement.'
}

function ActionEntry({ action, outcome, requests, expanded, onToggle, requestRows, budgetOpen, onBudgetToggle }: {
  action: HuntAction; outcome: ActionOutcome | null | undefined; requests: HuntTransaction[]; expanded: boolean; onToggle: () => void
  requestRows: ReturnType<typeof useExpandedSet>; budgetOpen: boolean; onBudgetToggle: () => void
}) {
  const args = callArguments(outcome?.input)
  const review = action.status === 'completed' && needsTimelineReview(action, Boolean(outcome?.errors.length))
  const references = action.result.reference_ids
  const evidence = references.evidence_ids ?? []
  const accounting = action.result.budget_accounting
  const actualBudget = Object.entries(accounting.actual)
  const reservedBudget = Object.entries(accounting.reserved)
  const releasedBudget = Object.entries(accounting.released).filter(([, amount]) => amount > 0)
  const legacyBudget = Object.entries(action.result.budget_consumed)
  return (
    <li className="px-4 py-3">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <code className="text-sm text-blue-300">{action.capability_name}</code>
        <span className={`rounded-sm px-1.5 py-0.5 text-[11px] ${huntActionStatusClass(action.status)}`}>
          {action.status.replaceAll('_', ' ')}
        </span>
        {review && <span className="text-xs text-amber-300">Review required</span>}
        <span className="text-xs text-gray-500">
          {action.result.observation_count} observations
          {evidence.length > 0 && ` · ${evidence.length} evidence object${evidence.length === 1 ? '' : 's'}`}
          {action.started_at && action.completed_at ? ` · ${formatHuntDuration(action.started_at, action.completed_at) || '0s'}` : ''}
        </span>
        {requests.length > 0 && (
          <button type="button" onClick={onToggle} aria-expanded={expanded}
            className="ml-auto inline-flex items-center gap-1 rounded-md bg-blue-500/10 px-2 py-0.5 text-xs text-blue-200 hover:bg-blue-500/20">
            {expanded ? <ChevronDown className="h-3 w-3" aria-hidden="true" /> : <ChevronRight className="h-3 w-3" aria-hidden="true" />}
            {requests.length} request{requests.length === 1 ? '' : 's'}
          </button>
        )}
      </div>
      {args.length > 0 && (
        <dl className="mt-1.5 flex flex-wrap gap-x-3 gap-y-1 font-mono text-[11px]" aria-label="Called with">
          {args.map(arg => <div key={arg.key} className="min-w-0 max-w-full">
            <dt className="inline text-gray-500">{arg.key}=</dt>
            <dd className="inline break-all text-gray-200" title={arg.full !== arg.value ? arg.full : undefined}>{arg.value}</dd>
          </div>)}
        </dl>
      )}
      {outcome && outcome.errors.length > 0 && (
        <div className={`mt-1.5 rounded-md border px-2.5 py-1.5 text-xs ${INCOMPLETE_STATUSES.has(action.status) ? 'border-red-500/30 bg-red-500/5 text-red-200' : 'border-amber-500/30 bg-amber-500/5 text-amber-200'}`}>
          {outcome.errors.map(error => <p key={error} className="break-words">{error}</p>)}
        </div>
      )}
      {accounting.basis === 'settlement_failed' && (
        <p className="mt-1 text-xs text-red-300">Budget settlement failed; no released amount is asserted. Review the action receipt.</p>
      )}
      {(references.scan_ids.length > 0 || references.finding_ids.length > 0) && (
        <div className="mt-2 flex flex-wrap gap-3">
          {references.scan_ids.map((scanId) => (
            <Link key={scanId} href={`/scans/${scanId}`} className="text-xs text-blue-300 hover:text-blue-200">Open scan {scanId.slice(0, 8)}</Link>
          ))}
          {references.finding_ids.map((findingId) => (
            <Link key={findingId} href={`/findings/${findingId}`} className="text-xs text-blue-300 hover:text-blue-200">Open finding {findingId.slice(0, 8)}</Link>
          ))}
        </div>
      )}
      {expanded && requests.length > 0 && (
        <ol className="mt-2 divide-y divide-gray-800/70 overflow-hidden rounded-lg border border-gray-800 bg-gray-950/50" aria-label={`Requests sent by ${action.capability_name}`}>
          {requests.map((row, index) => <RequestRow key={row.id} row={row} index={index} showCapability={false}
            expanded={requestRows.open.has(row.id)} onToggle={() => requestRows.toggle(row.id)} />)}
        </ol>
      )}
      <details open={budgetOpen} onToggle={event => {
        if (event.currentTarget.open !== budgetOpen) onBudgetToggle()
      }} className="mt-1.5 text-xs text-gray-500">
        <summary className="w-fit cursor-pointer text-[11px] text-gray-600 hover:text-gray-300">IDs and budget</summary>
        {(accounting.basis === 'no_reservation' || accounting.basis === 'legacy_reported_charge') && <p className="mt-2 text-amber-300/80">{unsettledText(accounting.basis)}</p>}
        {accounting.basis === 'legacy_reported_charge' && legacyBudget.length > 0 && <p className="mt-1">Reported charge: {formatBudget(legacyBudget)}</p>}
        {(accounting.basis === 'exact_settlement' || accounting.basis === 'conservative_settlement' || accounting.basis === 'refused_before_execution') && (
          <div className="mt-2 space-y-1">
            <p>Settled charge: {actualBudget.length > 0 ? formatBudget(actualBudget) : 'none'}</p>
            <p>
              Charge basis: {accounting.charge_basis === 'not_charged'
                ? 'refused before any request reached the target; nothing was charged'
                : accounting.basis === 'conservative_settlement' || accounting.charge_basis === 'conservative_full_reservation'
                ? 'conservative upper bound; measured consumption was unavailable'
                : 'capability-reported settlement'}
            </p>
            {reservedBudget.length > 0 && <p>Temporarily reserved: {formatBudget(reservedBudget)}</p>}
            {releasedBudget.length > 0 && <p>Released after settlement: {formatBudget(releasedBudget)}</p>}
          </div>
        )}
        {action.started_at && <p className="mt-1">Started {new Date(action.started_at).toLocaleString()}{action.completed_at ? ` · finished ${new Date(action.completed_at).toLocaleString()}` : ''}</p>}
        <dl className="mt-2 space-y-1" aria-label="Audit identifiers">
          <div><dt className="inline">Action: </dt><dd className="inline break-all font-mono">{action.action_id}</dd></div>
          <div><dt className="inline">Receipt: </dt><dd className="inline break-all font-mono">{action.receipt_id || 'not recorded'}</dd></div>
          {evidence.map(id => <div key={id}><dt className="inline">Evidence: </dt><dd className="inline break-all font-mono">{id}</dd></div>)}
          <div><dt className="inline">Input digest: </dt><dd className="inline break-all font-mono">{action.input_digest || 'not recorded'}</dd></div>
        </dl>
      </details>
    </li>
  )
}

const ACTIONS_PAGE_SIZE = 100

/** Every capability call in order, each with the requests it sent nested under it. */
export function HuntTimeline({ hunt, archive }: { hunt: HuntV2; archive: HuntArchive }) {
  const lazy = Boolean(hunt.actions_omitted)
  const expectedTotal = hunt.actions_total ?? (hunt.actions || []).length
  const [loadedActions, setLoadedActions] = useState<HuntAction[]>(() => (lazy ? [] : (hunt.actions || [])))
  const [actionsTotal, setActionsTotal] = useState<number>(expectedTotal)
  const [loadingActions, setLoadingActions] = useState<boolean>(lazy && expectedTotal > 0)
  const [actionsError, setActionsError] = useState<string | null>(null)
  const hasMore = lazy && loadedActions.length < actionsTotal
  const loadedHuntIdRef = useRef<string | null>(lazy ? null : hunt.hunt_id)
  const loadedActionsRef = useRef<HuntAction[]>(loadedActions)
  loadedActionsRef.current = loadedActions
  const actionsTotalRef = useRef<number>(actionsTotal)
  actionsTotalRef.current = actionsTotal
  const expectedTotalRef = useRef<number>(expectedTotal)
  expectedTotalRef.current = expectedTotal
  // Serialize timeline reads (live polls and "Load more") so they cannot interleave out of order;
  // additional polls arriving while one is queued coalesce into a single follow-up pass.
  const syncRef = useRef<{ tail: Promise<void>; pollQueued: boolean }>({
    tail: Promise.resolve(),
    pollQueued: false,
  })
  const supportsActionCursor = useRef(false)
  // The server's settled resume point: every action up to it is loaded and final.
  const settledAfterRef = useRef<string | null>(null)
  const pollAfterRef = useRef<string | null>(null)
  const replayPendingRef = useRef(false)
  const loadMoreAfterRef = useRef<string | null>(null)

  // One paged read after an action (null: the first page); notes whether the server answers cursors.
  async function fetchActionsAfter(huntId: string, after: string | null) {
    const page = await getHuntV2(huntId, { actionsLimit: ACTIONS_PAGE_SIZE, actionsAfter: after ?? undefined })
    if (after === null && loadedHuntIdRef.current === huntId) {
      supportsActionCursor.current = 'actions_next_after' in page
    }
    return page
  }

  // Non-lazy Hunt reads carry all actions inline; reflect updates directly.
  useEffect(() => {
    if (lazy) return
    const rows = hunt.actions || []
    loadedHuntIdRef.current = hunt.hunt_id
    setLoadedActions(rows)
    setActionsTotal(rows.length)
    setLoadingActions(false)
    setActionsError(null)
  }, [lazy, hunt.hunt_id, hunt.actions])

  // A slim Hunt read omits its actions: the Timeline reads them in pages. Every later read of the
  // run (a live poll, a budget change) re-reads the loaded rows that are still reserved or running
  // and replaces them by id, and once the operator has reached the end re-reads the history from
  // the server's settled resume point, so new actions and any that committed late appear.
  // Loaded pages are never dropped.
  useEffect(() => {
    if (!lazy) return
    const huntId = hunt.hunt_id
    if (loadedHuntIdRef.current !== huntId) {
      loadedHuntIdRef.current = huntId
      loadedActionsRef.current = []
      actionsTotalRef.current = 0
      supportsActionCursor.current = false
      settledAfterRef.current = null
      loadMoreAfterRef.current = null
      pollAfterRef.current = null
      replayPendingRef.current = false
      setLoadedActions([])
      setActionsTotal(expectedTotalRef.current)
      setLoadingActions(expectedTotalRef.current > 0)
      setActionsError(null)
    }
    const sync = syncRef.current
    if (sync.pollQueued) return
    sync.pollQueued = true
    sync.tail = sync.tail.then(async () => {
      sync.pollQueued = false
      const readHuntId = loadedHuntIdRef.current
      if (!readHuntId) return
      const loaded = loadedActionsRef.current
      const total = expectedTotalRef.current
      try {
        const fetchAfter = (after: string | null) => fetchActionsAfter(readHuntId, after)
        const hasMoreLoaded = loaded.length < actionsTotalRef.current
        // The first page, then each poll: by cursor from the settled resume point when the
        // server answers one (late-committed actions are not skipped), else by offset.
        const result = loaded.length === 0 && total === 0
          ? { actions: loaded, total: 0, hasMore: false }
          : loaded.length === 0
          ? await readActionsAfter(loaded, { fetchAfter, settled: null, maxPages: 1 })
          : supportsActionCursor.current
            ? await refreshActionsByCursor(loaded, {
              fetchAfter, settled: settledAfterRef.current, continuation: pollAfterRef.current,
              replayPending: replayPendingRef.current, hasMore: hasMoreLoaded, total,
            })
            : await refreshLoadedActions(loaded, {
              fetchPage: (offset) => getHuntV2(readHuntId, { actionsLimit: ACTIONS_PAGE_SIZE, actionsOffset: offset }),
              pageSize: ACTIONS_PAGE_SIZE,
              hasMore: hasMoreLoaded,
              total,
            })
        if (loadedHuntIdRef.current !== readHuntId) return
        const same = loadedActionsRef.current === loaded
        const cursorMode = 'settled' in result
        const merged = same
          ? result.actions
          : mergeActionRows(loadedActionsRef.current, result.actions, cursorMode ? null : undefined)
        if (cursorMode) {
          // First-page pagination belongs to Load more until the operator reaches the end.
          replayPendingRef.current = 'replayPending' in result && result.replayPending === true
          pollAfterRef.current = loaded.length > 0 && 'continuation' in result && typeof result.continuation === 'string'
            ? result.continuation : null
          const candidate = (result as { settled: string | null }).settled
          settledAfterRef.current = same
            ? candidate
            : advanceSettledCursor(merged, settledAfterRef.current, candidate)
        }
        loadedActionsRef.current = merged
        actionsTotalRef.current = Math.max(result.total, merged.length)
        setLoadedActions(merged)
        setActionsTotal(actionsTotalRef.current)
        setActionsError(null)
      } catch (cause) {
        if (loadedHuntIdRef.current === readHuntId) setActionsError(cause instanceof Error ? cause.message : 'Failed to load actions')
      } finally {
        // Only the first page read shows as loading; a poll's refresh never blocks "Load more".
        if (loaded.length === 0 && loadedHuntIdRef.current === readHuntId) setLoadingActions(false)
      }
    })
    // Each read of the run is a new object; that is the refresh signal.
  }, [lazy, hunt])

  async function loadMoreActions() {
    if (loadingActions || !hasMore) return
    const requestHuntId = hunt.hunt_id
    setLoadingActions(true)
    setActionsError(null)
    const sync = syncRef.current
    const step = sync.tail.then(async () => {
      try {
        if (loadedHuntIdRef.current !== requestHuntId) return
        const loaded = loadedActionsRef.current
        if (loaded.length >= actionsTotalRef.current) return
        if (supportsActionCursor.current) {
          // A manual page can continue through unsettled rows independently of polling.
          const result = await readActionsAfter(loaded, {
            fetchAfter: (after) => fetchActionsAfter(requestHuntId, after),
            settled: settledAfterRef.current,
            continuation: loadMoreAfterRef.current,
            minNew: ACTIONS_PAGE_SIZE,
          })
          if (loadedHuntIdRef.current !== requestHuntId) return
          loadMoreAfterRef.current = result.continuation
          const same = loadedActionsRef.current === loaded
          const next = same ? result.actions : mergeActionRows(loadedActionsRef.current, result.actions, null)
          settledAfterRef.current = same
            ? result.settled
            : advanceSettledCursor(next, settledAfterRef.current, result.settled)
          loadedActionsRef.current = next
          actionsTotalRef.current = Math.max(result.total, next.length)
          setLoadedActions(next)
          setActionsTotal(actionsTotalRef.current)
          return
        }
        const page = await getHuntV2(requestHuntId, { actionsLimit: ACTIONS_PAGE_SIZE, actionsOffset: loaded.length })
        if (loadedHuntIdRef.current !== requestHuntId) return
        const next = mergeActionRows(loadedActionsRef.current, page.actions || [])
        loadedActionsRef.current = next
        actionsTotalRef.current = Math.max(page.actions_total ?? next.length, next.length)
        setLoadedActions(next)
        setActionsTotal(actionsTotalRef.current)
      } catch (cause) {
        if (loadedHuntIdRef.current === requestHuntId) {
          setActionsError(cause instanceof Error ? cause.message : 'Failed to load more actions')
        }
      } finally {
        if (loadedHuntIdRef.current === requestHuntId) setLoadingActions(false)
      }
    })
    sync.tail = step.catch(() => {})
    await step
  }

  const actions = loadedActions
  const { byAction, unlinked } = useMemo(() => requestsByAction(archive.rows), [archive.rows])
  const expanded = useExpandedSet()
  const unlinkedRows = useExpandedSet()
  const [outcomes, setOutcomes] = useState<Map<string, ActionOutcome> | null>(null)
  const [recordError, setRecordError] = useState<string | null>(null)
  const [failedOnly, setFailedOnly] = useState(false)
  const [foldRoutine, setFoldRoutine] = useState(true)
  // Key open content by action, not by the current bounds of a fold. Pagination and
  // live updates can extend, prepend to, split or merge an already inspected group.
  const [openMembers, setOpenMembers] = useState<Set<string>>(new Set())
  const requestRows = useExpandedSet()
  const budgets = useExpandedSet()
  function setFoldOpen(members: HuntAction[], open: boolean) {
    setOpenMembers(previous => {
      const next = new Set(previous)
      for (const member of members) {
        if (open) next.add(member.action_id)
        else next.delete(member.action_id)
      }
      return next
    })
  }
  function renderAction(action: HuntAction) {
    const id = action.action_id
    return <ActionEntry key={id} action={action} outcome={outcomes?.get(id)} requests={byAction.get(id) || []}
      expanded={expanded.open.has(id)} onToggle={() => { expanded.toggle(id); setFoldOpen([action], true) }}
      requestRows={requestRows} budgetOpen={budgets.open.has(id)}
      onBudgetToggle={() => { budgets.toggle(id); setFoldOpen([action], true) }} />
  }
  const { failed, groups } = useMemo(() => {
    const hasTraceErrors = (action: HuntAction) => Boolean(outcomes?.get(action.action_id)?.errors.length)
    return {
      failed: actions.filter(action => needsTimelineReview(action, hasTraceErrors(action))),
      groups: outcomes && !recordError ? groupTimelineActions(actions, { hasTraceErrors }) : [],
    }
  }, [actions, outcomes, recordError])
  const failedCount = failed.length
  const failedTotal = timelineReviewTotal(failed, lazy ? hunt.outcome_summary : undefined)
  const filtering = failedOnly && failedTotal > 0
  const hasFolds = !filtering && groups.some(segment => segment.kind === 'fold')

  // The record export is the server's masked decision trace: the arguments each call was made with
  // and the reason it failed. It is re-read when the run gains actions or any action's status
  // changes (the outcome summary counts every action), not on each "Load more".
  const recordKey = timelineRecordKey(hunt)
  useEffect(() => {
    if (expectedTotal === 0) {
      setOutcomes(new Map())
      setRecordError(null)
      return
    }
    let cancelled = false
    fetchRetryingBusy(`${API_URL}/hunts/${pathSegment(hunt.hunt_id)}/record?include_http_archive=false`, { cache: 'no-store' })
      .then(async response => {
        if (!response.ok) throw new Error(`Call details unavailable (${response.status})`)
        return response.json()
      })
      .then(record => { if (!cancelled) { setOutcomes(actionOutcomes(record)); setRecordError(null) } })
      .catch(cause => { if (!cancelled) setRecordError(cause instanceof Error ? cause.message : 'Call details unavailable') })
    return () => { cancelled = true }
  }, [hunt.hunt_id, expectedTotal, recordKey])
  return (
    <Card className="p-0">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-gray-800 p-4">
        <div>
          <h2 className="font-medium text-white">Timeline</h2>
          <p className="mt-1 text-xs text-gray-500">Every capability call: what it was called with, why it failed, and the requests it sent. Canonical receipts and content-safe outcomes stay under each call's IDs.</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {hasFolds && (
            <button
              type="button"
              aria-pressed={foldRoutine}
              onClick={() => setFoldRoutine(value => !value)}
              className={`rounded-md px-2 py-1 text-xs ${foldRoutine ? 'bg-blue-500/15 text-blue-200' : 'text-gray-400 hover:bg-gray-800'}`}
            >
              {foldRoutine ? 'Folded routine steps' : 'Flat list'}
            </button>
          )}
          {failedTotal > 0 && <div role="group" aria-label="Filter actions" className="flex gap-1 text-xs">
            <button type="button" aria-pressed={!filtering} onClick={() => setFailedOnly(false)} className={`rounded-md px-2 py-1 ${!filtering ? 'bg-blue-500/15 text-blue-200' : 'text-gray-400 hover:bg-gray-800'}`}>All {hasMore ? `${actions.length} of ${actionsTotal}` : actions.length}</button>
            <button type="button" aria-pressed={filtering} onClick={() => setFailedOnly(true)} className={`rounded-md px-2 py-1 ${filtering ? 'bg-red-500/15 text-red-200' : 'text-gray-400 hover:bg-gray-800'}`}>Failed or incomplete {failedTotal > failedCount ? `${failedCount} of ${failedTotal}` : failedCount}</button>
          </div>}
          {failedTotal === 0 && <span className="text-xs text-gray-500">{actionsTotal} action{actionsTotal === 1 ? '' : 's'}</span>}
        </div>
      </div>
      {actionsError && <p role="alert" className="border-b border-gray-800 px-4 py-2 text-xs text-red-300">{actionsError}</p>}
      {recordError && <p role="status" className="border-b border-gray-800 px-4 py-2 text-xs text-amber-300">{recordError}; showing outcomes without call arguments.</p>}
      {loadingActions && actions.length === 0 ? (
        <p className="p-6 text-center text-sm text-gray-500">Loading capability actions…</p>
      ) : actions.length === 0 ? (
        <p className="p-6 text-center text-sm text-gray-500">No capability actions were recorded.</p>
      ) : (
        <ol className="divide-y divide-gray-800" aria-label="Capability actions">
          {filtering ? failed.map(renderAction) : !foldRoutine || !hasFolds ? actions.map(renderAction) : groups.map(segment => {
            if (segment.kind === 'action') return renderAction(segment.action)
            const isOpen = segment.actions.some(action => openMembers.has(action.action_id))
            return (
              <li key={segment.id} className="bg-gray-950/40">
                <button
                  type="button"
                  aria-expanded={isOpen}
                  onClick={() => setFoldOpen(segment.actions, !isOpen)}
                  className="flex w-full flex-wrap items-center gap-x-2.5 gap-y-1 px-4 py-2.5 text-left text-xs text-gray-300 hover:bg-gray-900/70"
                >
                  {isOpen ? <ChevronDown className="h-3.5 w-3.5 shrink-0 text-gray-400" aria-hidden="true" /> : <ChevronRight className="h-3.5 w-3.5 shrink-0 text-gray-400" aria-hidden="true" />}
                  <span className="font-medium text-gray-200">Worked for {formatFoldDuration(segment.totalDurationMs)}</span>
                  <span className="text-gray-400">· {segment.count} routine actions · {segment.totalObservations} observations</span>
                  <span className="font-mono text-[11px] text-gray-500">({segment.capabilitySummary})</span>
                </button>
                {isOpen && (
                  <ol className="divide-y divide-gray-800/80 border-t border-gray-800/80 pl-3" aria-label="Expanded routine actions">
                    {segment.actions.map(renderAction)}
                  </ol>
                )}
              </li>
            )
          })}
        </ol>
      )}
      {hasMore && (
        <div className="flex items-center justify-between border-t border-gray-800 px-4 py-3 text-xs text-gray-400">
          <span>Showing {actions.length} of {actionsTotal} actions</span>
          <Button size="sm" variant="secondary" disabled={loadingActions} onClick={() => void loadMoreActions()}>
            {loadingActions ? 'Loading…' : 'Load more actions'}
          </Button>
        </div>
      )}
      {unlinked.length > 0 && (
        <details className="border-t border-gray-800 px-4 py-3">
          <summary className="cursor-pointer text-xs text-gray-400">{unlinked.length} request{unlinked.length === 1 ? '' : 's'} not linked to a recorded action</summary>
          <ol className="mt-2 divide-y divide-gray-800/70 overflow-hidden rounded-lg border border-gray-800">
            {unlinked.map((row, index) => <RequestRow key={row.id} row={row} index={index}
              expanded={unlinkedRows.open.has(row.id)} onToggle={() => unlinkedRows.toggle(row.id)} />)}
          </ol>
        </details>
      )}
      {archive.rows.length < archive.total && (
        <p className="border-t border-gray-800 px-4 py-2.5 text-xs text-gray-500">Request counts cover the first {archive.rows.length} of {archive.total} recorded requests.</p>
      )}
    </Card>
  )
}
