export interface TimelineActionRow { action_id: string; status: string }
export const IN_FLIGHT_ACTION_STATES: Set<string>
export function isInFlightAction(action: { status?: string } | null | undefined): boolean
export function mergeActionRows<T extends TimelineActionRow>(existing: T[], incoming: T[] | null | undefined, after?: string | null): T[]
export function advanceSettledCursor<T extends TimelineActionRow>(rows: T[], current: string | null | undefined, candidate: string | null | undefined): string | null
export function refreshOffsets<T extends TimelineActionRow>(loaded: T[], options: { pageSize: number; hasMore: boolean; total: number }): number[]
export function refreshLoadedActions<T extends TimelineActionRow>(loaded: T[], options: {
  fetchPage: (offset: number) => Promise<{ actions?: T[] | null; actions_total?: number | null }>
  pageSize: number
  hasMore: boolean
  total: number
}): Promise<{ actions: T[]; total: number; hasMore: boolean }>
export interface TimelineCursorPage<T> {
  actions?: T[] | null
  actions_total?: number | null
  actions_has_more?: boolean | null
  actions_next_after?: string | null
}
export function readActionsAfter<T extends TimelineActionRow>(loaded: T[], options: {
  fetchAfter: (after: string | null) => Promise<TimelineCursorPage<T>>
  settled?: string | null
  continuation?: string | null
  minNew?: number
  maxPages?: number
}): Promise<{ actions: T[]; settled: string | null; continuation: string | null; total: number; hasMore: boolean; seen: Set<string> }>
export function refreshActionsByCursor<T extends TimelineActionRow>(loaded: T[], options: {
  fetchAfter: (after: string | null) => Promise<TimelineCursorPage<T>>
  settled?: string | null
  continuation?: string | null
  replayPending?: boolean
  hasMore: boolean
  total: number
  maxPages?: number
}): Promise<{ actions: T[]; settled: string | null; continuation: string | null; replayPending: boolean; total: number; hasMore: boolean }>
export function timelineRecordKey(hunt: {
  actions_total?: number | null
  actions?: Array<{ status: string }> | null
  outcome_summary?: { action_statuses?: Record<string, number> } | null
} | null | undefined): string
