export interface TimelineActionRow { action_id: string; status: string }
export const IN_FLIGHT_ACTION_STATES: Set<string>
export function isInFlightAction(action: { status?: string } | null | undefined): boolean
export function mergeActionRows<T extends TimelineActionRow>(existing: T[], incoming: T[] | null | undefined): T[]
export function refreshOffsets<T extends TimelineActionRow>(loaded: T[], options: { pageSize: number; hasMore: boolean; total: number }): number[]
export function refreshLoadedActions<T extends TimelineActionRow>(loaded: T[], options: {
  fetchPage: (offset: number) => Promise<{ actions?: T[] | null; actions_total?: number | null }>
  pageSize: number
  hasMore: boolean
  total: number
}): Promise<{ actions: T[]; total: number; hasMore: boolean }>
export function timelineRecordKey(hunt: {
  actions_total?: number | null
  actions?: Array<{ status: string }> | null
  outcome_summary?: { action_statuses?: Record<string, number> } | null
} | null | undefined): string
