export type PostureState = 'disabled' | 'loading' | 'unavailable' | 'ready'
export function postureState(input: { enabled: boolean; exposure: { metrics?: unknown } | null | undefined; failed: boolean }): PostureState
export interface CoverageScope {
  show: boolean
  domains: number
  hasMore: boolean
  truncatedGroups: number
  total: string | null
  text: string | null
}
export function coverageScope(input: {
  groups: ReadonlyArray<{ subdomains?: unknown[]; subdomain_count?: number; subdomains_truncated?: boolean }>
  hasMore: boolean
  total: string | null
}): CoverageScope
export function cohortScopingNote(input: {
  view: string
  exposure: { assets?: unknown[]; total?: number; metrics?: { asset_count?: number } } | null | undefined
}): string | null
export type CohortView = 'operational' | 'production' | 'staging' | 'non_operational' | 'all'
export const COHORT_VIEWS: ReadonlyArray<CohortView>
export function parseCohortView(value: unknown): CohortView
export interface OutOfScopeSummary { assets: number; findings: number; where: string; text: string }
export function outOfScopeSummary(input: {
  view: string
  exposure: { total?: number; metrics?: { asset_count?: number }; cohort_counts?: Record<string, number> } | null | undefined
  installFindings: number | null | undefined
}): OutOfScopeSummary | null
export const COHORT_VIEW_LABELS: Readonly<Record<CohortView, string>>
export interface HiddenResultsNote { hidden: number; text: string }
export function hiddenResultsNote(input: { view: string; total: number; shown: number }): HiddenResultsNote | null
export function scopeExcludes(input: { view: string; counts: Record<string, number> | null | undefined }): boolean
export function rankActions<T extends { priority?: string }>(items: ReadonlyArray<T> | null | undefined): T[]
export function severeFindingsAction(input: { critical: number | null | undefined; high: number | null | undefined }): {
  id: string; priority: string; category: string; title: string; detail: string; href: string; action_label: string; count: number
} | null
export function isInstallWideActivity(event: { kind?: string | null }): boolean
