/**
 * Chronological work-trace folding for Hunt capability timelines.
 *
 * Contiguous bursts of settled, successful, non-finding-producing routine actions
 * collapse behind a single expandable "Worked for Xs · N routine actions" bar, while
 * failures, in-flight actions, and actions that produced findings or scans stay visible.
 */

export interface FoldableTimelineAction {
  action_id: string
  capability_name: string
  status: string
  started_at?: string | null
  completed_at?: string | null
  result: {
    observation_count: number
    reference_ids: {
      scan_ids: string[]
      finding_ids: string[]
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

const ALWAYS_VISIBLE_STATUSES = new Set([
  'reserved',
  'running',
  'failed',
  'blocked',
  'rejected',
  'cancelled',
  'timed_out',
])

export function isRoutineFoldableAction(action: FoldableTimelineAction): boolean {
  if (ALWAYS_VISIBLE_STATUSES.has(action.status)) return false
  const refs = action.result?.reference_ids
  if ((refs?.finding_ids?.length ?? 0) > 0 || (refs?.scan_ids?.length ?? 0) > 0) return false
  return action.status === 'completed' || action.status === 'partial'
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
  let minStart = Number.POSITIVE_INFINITY
  let maxEnd = Number.NEGATIVE_INFINITY
  let sumMs = 0
  for (const action of actions) {
    const start = action.started_at ? Date.parse(action.started_at) : Number.NaN
    const end = action.completed_at ? Date.parse(action.completed_at) : Number.NaN
    if (Number.isFinite(start) && Number.isFinite(end) && end >= start) {
      minStart = Math.min(minStart, start)
      maxEnd = Math.max(maxEnd, end)
      sumMs += end - start
    }
  }
  if (Number.isFinite(minStart) && Number.isFinite(maxEnd) && maxEnd >= minStart) {
    return maxEnd - minStart
  }
  return sumMs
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
  options: { foldThreshold?: number } = {},
): TimelineSegment<T>[] {
  const threshold = Math.max(2, options.foldThreshold ?? 3)
  const segments: TimelineSegment<T>[] = []
  let buffer: T[] = []

  const flush = () => {
    if (buffer.length === 0) return
    if (buffer.length >= threshold) {
      segments.push({
        kind: 'fold',
        id: `fold:${buffer[0].action_id}:${buffer[buffer.length - 1].action_id}`,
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
    if (isRoutineFoldableAction(action)) {
      buffer.push(action)
    } else {
      flush()
      segments.push({ kind: 'action', action })
    }
  }
  flush()
  return segments
}
