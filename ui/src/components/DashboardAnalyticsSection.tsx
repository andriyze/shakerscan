'use client'

import Link from '@/components/WorkspaceLink'
import { Card, Skeleton } from '@/components/ui'
import type { EstateAnalyticsSummary } from '@/lib/api'
import { AlertTriangle, CheckCircle2, Compass, Layers, ShieldAlert, TrendingUp } from 'lucide-react'

const SEV_BADGE: Record<string, string> = {
  critical: 'bg-red-500/20 text-red-300 border-red-500/30',
  high: 'bg-orange-500/20 text-orange-300 border-orange-500/30',
  medium: 'bg-amber-500/20 text-amber-300 border-amber-500/30',
  low: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
  info: 'bg-gray-700/60 text-gray-300 border-gray-600/40',
}

const GRADE_BAR: Record<string, string> = {
  A: 'bg-emerald-500/80',
  B: 'bg-teal-500/80',
  C: 'bg-amber-500/80',
  D: 'bg-orange-500/80',
  F: 'bg-red-500/80',
}

const BAND_BAR: Record<string, string> = {
  strong: 'bg-emerald-500/80',
  adequate: 'bg-cyan-500/80',
  limited: 'bg-amber-500/80',
  weak: 'bg-orange-500/80',
  none: 'bg-gray-600',
}

function targetLabel(name?: string | null, url?: string | null): string {
  if (name && name.trim()) return name.trim()
  if (!url) return 'Unknown target'
  return url.replace(/^https?:\/\//i, '').replace(/\/$/, '')
}

export function DashboardAnalyticsSection({
  analytics,
  loading,
  error = false,
  onRetry,
  cohortView,
}: {
  analytics: EstateAnalyticsSummary | null
  loading: boolean
  error?: boolean
  onRetry?: () => void
  cohortView: string
}) {
  if (loading && !analytics && !error) {
    return (
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2" aria-label="Estate analytics loading">
        <Skeleton className="h-64 w-full rounded-xl" />
        <Skeleton className="h-64 w-full rounded-xl" />
      </div>
    )
  }
  if (error && !analytics) {
    return (
      <Card className="border-amber-500/30 bg-amber-500/[0.04] p-4" data-testid="dashboard-analytics-error">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-sm text-amber-200">
            <AlertTriangle className="h-4 w-4 text-amber-400" aria-hidden="true" />
            <span>Could not load estate priority analytics.</span>
          </div>
          {onRetry && (
            <button
              type="button"
              onClick={onRetry}
              className="rounded-lg border border-amber-500/40 px-2.5 py-1 text-xs font-medium text-amber-200 hover:bg-amber-500/15"
            >
              Retry
            </button>
          )}
        </div>
      </Card>
    )
  }
  if (!analytics) return null

  const hasAnySignal =
    analytics.top_priority_findings.length > 0
    || analytics.systemic_issues.length > 0
    || analytics.coverage_matrix.total_active_targets > 0
    || analytics.hunts_summary.total_hunts > 0
  if (!hasAnySignal) return null

  const grades = analytics.posture_distribution.risk_grades
  const gradedCount = grades.A + grades.B + grades.C + grades.D + grades.F
  const gradeTotal = Math.max(1, gradedCount)
  const bands = analytics.posture_distribution.assurance_bands
  const bandedCount = bands.strong + bands.adequate + bands.limited + bands.weak + bands.none
  const bandTotal = Math.max(1, bandedCount)

  const trend = analytics.trend.slice(-14)
  const maxTrend = Math.max(1, ...trend.map((d) => Math.max(d.opened, d.resolved)))
  const totalOpened = trend.reduce((acc, d) => acc + d.opened, 0)
  const totalResolved = trend.reduce((acc, d) => acc + d.resolved, 0)
  const totalRegressed = trend.reduce((acc, d) => acc + (d.regressed || 0), 0)
  const priorityHref = cohortView && cohortView !== 'all'
    ? `/findings?status=active&sort_by=priority&cohort=${encodeURIComponent(cohortView)}`
    : '/findings?status=active&sort_by=priority'

  return (
    <section className="space-y-6" aria-label="Estate analytics summary">
      {/* Row 1: Top Priority Broken Now + Systemic Issues */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <Card className="p-5">
          <div className="mb-3 flex items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-4.5 w-4.5 text-red-400" aria-hidden="true" />
              <h2 className="text-base font-semibold text-white">Top priority broken now</h2>
            </div>
            <Link href={priorityHref} className="text-xs font-medium text-blue-300 hover:underline">
              View all →
            </Link>
          </div>
          {analytics.top_priority_findings.length === 0 ? (
            <p className="py-6 text-center text-sm text-gray-500">
              No active broken findings in this cohort.
            </p>
          ) : (
            <ul className="divide-y divide-gray-800/80">
              {analytics.top_priority_findings.slice(0, 6).map((item) => (
                <li key={item.id} className="flex items-start justify-between gap-3 py-2.5 first:pt-0 last:pb-0">
                  <div className="min-w-0 flex-1">
                    <Link
                      href={`/findings/${item.id}`}
                      className="block truncate text-sm font-medium text-gray-100 hover:text-blue-300"
                    >
                      {item.title}
                    </Link>
                    <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-gray-500">
                      <Link href={`/targets/${item.target_id}/asset`} className="truncate hover:text-gray-300">
                        {targetLabel(item.target_name, item.target_url)}
                      </Link>
                      {item.cwe && <span>· {item.cwe}</span>}
                      {item.exposure_class === 'public' && <span className="text-amber-300">· Public</span>}
                      {item.resurfaced_count > 0 && <span className="text-orange-300">· Resurfaced ×{item.resurfaced_count}</span>}
                      {item.known_exploited && <span className="font-semibold text-red-300">· KEV</span>}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-1.5">
                    {item.proof_state === 'verified' && (
                      <span className="rounded-full border border-emerald-500/30 bg-emerald-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-emerald-300">
                        Proven
                      </span>
                    )}
                    <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${SEV_BADGE[item.severity] || SEV_BADGE.info}`}>
                      {item.severity}
                    </span>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Card>

        <Card className="p-5">
          <div className="mb-3 flex items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Layers className="h-4.5 w-4.5 text-amber-400" aria-hidden="true" />
              <h2 className="text-base font-semibold text-white">Systemic issues across estate</h2>
            </div>
            <Link
              href={`/findings?status=active${cohortView && cohortView !== 'all' ? `&cohort=${encodeURIComponent(cohortView)}` : ''}`}
              className="text-xs font-medium text-blue-300 hover:underline"
            >
              Grouped findings →
            </Link>
          </div>
          {analytics.systemic_issues.length === 0 ? (
            <p className="py-6 text-center text-sm text-gray-500">
              No recurring cross-target issues detected.
            </p>
          ) : (
            <ul className="divide-y divide-gray-800/80">
              {analytics.systemic_issues.slice(0, 6).map((issue) => (
                <li key={issue.title_key} className="flex items-center justify-between gap-3 py-2.5 first:pt-0 last:pb-0">
                  <div className="min-w-0 flex-1">
                    <Link
                      href={`/findings?status=active&search=${encodeURIComponent(issue.title)}${cohortView && cohortView !== 'all' ? `&cohort=${encodeURIComponent(cohortView)}` : ''}`}
                      className="block truncate text-sm font-medium text-gray-100 hover:text-blue-300"
                    >
                      {issue.title}
                    </Link>
                    <p className="mt-0.5 text-xs text-gray-500">
                      {issue.affected_targets} {issue.affected_targets === 1 ? 'target' : 'targets'} · {issue.finding_count} open
                      {issue.verified_count > 0 ? ` · ${issue.verified_count} proven` : ''}
                      {issue.cwe ? ` · ${issue.cwe}` : ''}
                    </p>
                  </div>
                  <span className={`shrink-0 rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${SEV_BADGE[issue.severity] || SEV_BADGE.info}`}>
                    {issue.severity}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      {/* Row 2: Observed Posture vs Examination Strength + Hunt Activity & Velocity */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <Card className="p-5">
          <div className="mb-4 flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <CheckCircle2 className="h-4.5 w-4.5 text-cyan-400" aria-hidden="true" />
              <h2 className="text-base font-semibold text-white">Observed risk vs examination strength</h2>
            </div>
            <span className="text-xs text-gray-500">
              {analytics.coverage_matrix.total_active_targets.toLocaleString()} active {analytics.coverage_matrix.total_active_targets === 1 ? 'target' : 'targets'}
            </span>
          </div>
          <div className="grid grid-cols-1 gap-5 sm:grid-cols-2">
            <div>
              <div className="mb-2 flex items-center justify-between gap-2">
                <p className="text-xs font-medium uppercase tracking-wide text-gray-400">Observed risk grades</p>
                <span className="text-[11px] tabular-nums text-gray-500">{gradedCount.toLocaleString()} graded</span>
              </div>
              <div className="space-y-1.5">
                {(['A', 'B', 'C', 'D', 'F'] as const).map((g) => (
                  <div key={g} className="flex items-center gap-2 text-xs">
                    <span className="w-4 font-mono font-semibold text-gray-300">{g}</span>
                    <div className="h-2 flex-1 overflow-hidden rounded-full bg-gray-800">
                      <div
                        className={`h-full rounded-full ${GRADE_BAR[g]}`}
                        style={{ width: `${Math.round((grades[g] / gradeTotal) * 100)}%` }}
                      />
                    </div>
                    <span className="w-12 text-right tabular-nums text-gray-400">{grades[g].toLocaleString()}</span>
                  </div>
                ))}
              </div>
            </div>
            <div>
              <div className="mb-2 flex items-center justify-between gap-2">
                <p className="text-xs font-medium uppercase tracking-wide text-gray-400">Assurance bands</p>
                <span className="text-[11px] tabular-nums text-gray-500">{bandedCount.toLocaleString()} scanned</span>
              </div>
              <div className="space-y-1.5">
                {(['strong', 'adequate', 'limited', 'weak', 'none'] as const).map((b) => (
                  <div key={b} className="flex items-center gap-2 text-xs">
                    <span className="w-16 capitalize text-gray-300">{b}</span>
                    <div className="h-2 flex-1 overflow-hidden rounded-full bg-gray-800">
                      <div
                        className={`h-full rounded-full ${BAND_BAR[b]}`}
                        style={{ width: `${Math.round((bands[b] / bandTotal) * 100)}%` }}
                      />
                    </div>
                    <span className="w-12 text-right tabular-nums text-gray-400">{bands[b].toLocaleString()}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
          <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-gray-800/80 pt-3 text-xs">
            <span className="rounded-md bg-gray-800/80 px-2 py-1 text-gray-300">
              Scan + Hunt: <strong className="tabular-nums text-white">{analytics.coverage_matrix.scan_and_hunt.toLocaleString()}</strong>
            </span>
            {analytics.coverage_matrix.never_scanned > 0 && (
              <span className="rounded-md bg-gray-800/80 px-2 py-1 text-gray-300">
                Never scanned: <strong className="tabular-nums text-white">{analytics.coverage_matrix.never_scanned.toLocaleString()}</strong>
              </span>
            )}
            {analytics.posture_distribution.not_examined_count > 0 && (
              <span
                className="rounded-md bg-gray-800/80 px-2 py-1 text-gray-300"
                title="Completed scans where the application was unreachable or not observed"
              >
                Unreached scans: <strong className="tabular-nums text-white">{analytics.posture_distribution.not_examined_count.toLocaleString()}</strong>
              </span>
            )}
            {analytics.posture_distribution.unreachable_count > 0 && (
              <Link
                href="/targets?liveness=unreachable_any"
                className="inline-flex items-center gap-1 rounded-md border border-amber-500/30 bg-amber-500/10 px-2 py-1 font-medium text-amber-200 hover:bg-amber-500/20"
              >
                <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                {analytics.posture_distribution.unreachable_count.toLocaleString()} unreachable
              </Link>
            )}
            {analytics.coverage_matrix.archived_count > 0 && (
              <Link
                href="/targets?archived=only"
                className="ml-auto text-gray-400 hover:text-gray-200 hover:underline"
              >
                {analytics.coverage_matrix.archived_count.toLocaleString()} archived
              </Link>
            )}
          </div>
        </Card>

        <Card className="p-5">
          <div className="mb-4 flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Compass className="h-4.5 w-4.5 text-purple-400" aria-hidden="true" />
              <h2 className="text-base font-semibold text-white">Hunts &amp; {analytics.window_days}-day velocity</h2>
            </div>
            <Link href="/hunt" className="text-xs font-medium text-blue-300 hover:underline">
              All hunts →
            </Link>
          </div>
          <div className="grid grid-cols-3 gap-2 text-center">
            <div className="rounded-lg border border-gray-800 bg-gray-900/60 p-2.5">
              <p className="text-lg font-semibold tabular-nums text-white">{analytics.hunts_summary.active_count.toLocaleString()}</p>
              <p className="text-[11px] text-gray-400">Active hunts</p>
            </div>
            <div className="rounded-lg border border-gray-800 bg-gray-900/60 p-2.5">
              <p className="text-lg font-semibold tabular-nums text-emerald-300">{analytics.hunts_summary.verified_by_hunt_count.toLocaleString()}</p>
              <p className="text-[11px] text-gray-400">Proven by Hunt</p>
            </div>
            <div className="rounded-lg border border-gray-800 bg-gray-900/60 p-2.5">
              <p className="text-lg font-semibold tabular-nums text-amber-300">{analytics.hunts_summary.open_candidates_count.toLocaleString()}</p>
              <p className="text-[11px] text-gray-400">Open leads</p>
            </div>
          </div>
          <div className="mt-4">
            <div className="mb-1.5 flex items-center justify-between text-xs text-gray-400">
              <span className="inline-flex items-center gap-1">
                <TrendingUp className="h-3.5 w-3.5 text-gray-500" aria-hidden="true" />
                Last 14d opened vs resolved
              </span>
              <span className="tabular-nums">
                <span className="text-red-300">+{totalOpened.toLocaleString()} opened</span> · <span className="text-emerald-300">-{totalResolved.toLocaleString()} resolved</span>
                {totalRegressed > 0 && <span className="text-orange-300"> · {totalRegressed.toLocaleString()} regressed</span>}
              </span>
            </div>
            {trend.length > 0 && totalOpened === 0 && totalResolved === 0 ? (
              <div className="flex h-12 items-center justify-center rounded-lg bg-gray-950/60 px-3 text-xs text-gray-500" aria-label="14-day finding trend">
                No findings opened or resolved in the last 14 days
              </div>
            ) : (
              <>
                <div className="flex h-12 items-end gap-1 rounded-lg bg-gray-950/60 p-2" aria-label="14-day finding trend">
                  {trend.map((day) => {
                    const regressedLabel = day.regressed ? `, ${day.regressed} regressed` : ''
                    return (
                      <div key={day.date} className="flex h-full flex-1 items-end gap-0.5" title={`${day.date}: ${day.opened} opened, ${day.resolved} resolved${regressedLabel}`}>
                        <div
                          className="w-1/2 rounded-t bg-red-500/70"
                          style={{ height: `${Math.max(day.opened > 0 ? 12 : 0, Math.round((day.opened / maxTrend) * 100))}%` }}
                        />
                        <div
                          className="w-1/2 rounded-t bg-emerald-500/70"
                          style={{ height: `${Math.max(day.resolved > 0 ? 12 : 0, Math.round((day.resolved / maxTrend) * 100))}%` }}
                        />
                      </div>
                    )
                  })}
                </div>
                {trend.length >= 2 && (
                  <div className="mt-1 flex items-center justify-between text-[10px] tabular-nums text-gray-500">
                    <span>{trend[0].date}</span>
                    <span>{trend[trend.length - 1].date}</span>
                  </div>
                )}
              </>
            )}
          </div>
        </Card>
      </div>
    </section>
  )
}
