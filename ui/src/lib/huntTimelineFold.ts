/**
 * Chronological work-trace folding for Hunt capability timelines.
 *
 * Contiguous bursts of settled, successful, non-finding-producing routine actions
 * collapse behind a single expandable "Worked for Xs · N routine actions" bar, while
 * failures, in-flight actions, and actions with scans, findings, candidates or evidence stay visible.
 */

export interface FoldableTimelineAction {
  action_id: string
  capability_name: string
  status: string
  started_at?: string | null
  completed_at?: string | null
  result: {
    ok: boolean | null
    partial: boolean
    timed_out: boolean
    budget_accounting?: { basis: string; settlement_status: string }
    observation_count: number
    reference_ids: {
      scan_ids: string[]
      finding_ids: string[]
      candidate_ids: string[]
      evidence_ids?: string[]
    }
  }
}

export type TimelineSegment<T extends FoldableTimelineAction = FoldableTimelineAction> =
  | { kind: 'action'; action: T }
  | {
      kind: 'fold'
      id: string
      actions: T[]
      count: number
      totalDurationMs: number
      totalObservations: number
      capabilitySummary: string
    }

export const INCOMPLETE_STATUSES = new Set(['failed', 'blocked', 'rejected', 'cancelled', 'timed_out', 'partial'])

export function needsTimelineReview(action: FoldableTimelineAction, traceErrors = false): boolean {
  if (INCOMPLETE_STATUSES.has(action.status) || traceErrors) return true
  if (action.status !== 'completed') return false
  const result = action.result
  const accounting = result?.budget_accounting
  return result?.ok !== true || result.partial !== false || result.timed_out !== false
    || accounting?.basis === 'settlement_failed' || accounting?.settlement_status === 'failed'
    || accounting?.basis === 'refused_at_admission' || accounting?.basis === 'refused_before_execution'
}

// The v3 summary distinguishes a completed dispatch from a successful result.
// Count the full history, then add detail-only issues seen in the loaded receipts.
export function timelineReviewTotal(
  loadedIssues: readonly FoldableTimelineAction[],
  summary?: { schema_version: string; action_statuses: Record<string, number>; successful_calls?: number },
): number {
  if (!summary?.action_statuses) return loadedIssues.length
  const statuses = summary.action_statuses
  const byStatus = Object.entries(statuses).reduce((sum, [status, count]) =>
    sum + (INCOMPLETE_STATUSES.has(status) ? count : 0), 0)
  const unsuccessful = summary.schema_version === 'hunt-outcome-summary/v3' && typeof summary.successful_calls === 'number'
    ? Math.max(0, (statuses.completed ?? 0) - summary.successful_calls) : 0
  const completedIssues = loadedIssues.filter(row => row.status === 'completed' && row.result?.ok !== true).length
  const extra = loadedIssues.filter(row => !INCOMPLETE_STATUSES.has(row.status)
    && (row.status !== 'completed' || row.result?.ok === true)).length
  return Math.max(loadedIssues.length, byStatus + Math.max(unsuccessful, completedIssues) + extra)
}

export function isRoutineFoldableAction(action: FoldableTimelineAction, traceErrors = false): boolean {
  if (action.status !== 'completed' || needsTimelineReview(action, traceErrors)) return false
  const refs = action.result.reference_ids
  return refs?.finding_ids?.length === 0 && refs.scan_ids?.length === 0 && refs.candidate_ids?.length === 0
    && (refs.evidence_ids === undefined || refs.evidence_ids?.length === 0)
}

function summarizeCapabilities(actions: readonly FoldableTimelineAction[]): string {
  const counts = new Map<string, number>()
  for (const action of actions) {
    counts.set(action.capability_name, (counts.get(action.capability_name) ?? 0) + 1)
  }
  const sorted = Array.from(counts.entries()).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
  const top = sorted.slice(0, 3).map(([name, count]) => `${name} ×${count}`)
  if (sorted.length > 3) {
    top.push(`+${sorted.length - 3} more`)
  }
  return top.join(', ')
}

function computeFoldDurationMs(actions: readonly FoldableTimelineAction[]): number {
  // Count active time once, even if actions overlap or return out of order. Idle gaps
  // (e.g. while waiting for an operator) do not count as time worked.
  const intervals: [number, number][] = []
  for (const action of actions) {
    if (!action.started_at || !action.completed_at) continue
    const start = Date.parse(action.started_at)
    const end = Date.parse(action.completed_at)
    if (end > start) intervals.push([start, end])
  }
  let total = 0
  let through = Number.NEGATIVE_INFINITY
  for (const [start, end] of intervals.sort((a, b) => a[0] - b[0])) {
    total += Math.max(0, end - Math.max(start, through))
    through = Math.max(through, end)
  }
  return total
}

export function formatFoldDuration(durationMs: number): string {
  if (!Number.isFinite(durationMs) || durationMs <= 0) return '0s'
  const totalSeconds = Math.max(1, Math.round(durationMs / 1000))
  const minutes = Math.floor(totalSeconds / 60)
  const seconds = totalSeconds % 60
  if (minutes === 0) return `${seconds}s`
  const hours = Math.floor(minutes / 60)
  const remMinutes = minutes % 60
  if (hours === 0) return seconds > 0 ? `${minutes}m ${seconds}s` : `${minutes}m`
  return remMinutes > 0 ? `${hours}h ${remMinutes}m` : `${hours}h`
}

export function groupTimelineActions<T extends FoldableTimelineAction>(
  actions: readonly T[],
  options: { foldThreshold?: number; hasTraceErrors?: (action: T) => boolean } = {},
): TimelineSegment<T>[] {
  const threshold = Math.max(2, options.foldThreshold ?? 3)
  const segments: TimelineSegment<T>[] = []
  let buffer: T[] = []

  const flush = () => {
    if (buffer.length === 0) return
    if (buffer.length >= threshold) {
      segments.push({
        kind: 'fold',
        id: `fold:${buffer[0].action_id}`,
        actions: buffer,
        count: buffer.length,
        totalDurationMs: computeFoldDurationMs(buffer),
        totalObservations: buffer.reduce((sum, item) => sum + (item.result?.observation_count ?? 0), 0),
        capabilitySummary: summarizeCapabilities(buffer),
      })
    } else {
      for (const action of buffer) {
        segments.push({ kind: 'action', action })
      }
    }
    buffer = []
  }

  for (const action of actions) {
    if (isRoutineFoldableAction(action, options.hasTraceErrors?.(action))) {
      buffer.push(action)
    } else {
      flush()
      segments.push({ kind: 'action', action })
    }
  }
  flush()
  return segments
}
