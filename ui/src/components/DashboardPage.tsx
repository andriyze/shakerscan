'use client'
import { featureEnabled, navigationAllowed } from '@/lib/workspaceCapabilities'
import { WorkspaceFeature } from '@/components/WorkspaceBoundary'

import { Suspense, useCallback, useMemo, useRef, useState } from 'react'
import { pluralize, workerCapacityLabel, workerCountLabel } from '@/lib/labels'
import Link from '@/components/WorkspaceLink'
import { AlertTriangle, Archive, ArrowRight, CheckCircle2, CircleHelp, Compass, Globe, ListTodo, Lock, Minus, Plus, RadioTower, ScanLine, Server, ShieldAlert, Target, Trash2, Workflow } from 'lucide-react'
import {
  clearQueue, formatDate, getDashboard, getEstateAnalytics, getExposureAssets, getGradeColor, getGungnirStatus,
  getMissionTimeline, getQueueStats, getTargetsGroupedPage, getWorkers, scaleWorkers, startGungnir,
  stopGungnir, type DashboardActionItem, type DashboardResponse, type EstateAnalyticsSummary, type ExposureAssetsResponse,
  type GroupedDomain, type GroupedTargetsAsmSummary, type GungnirStatus, type QueueStats,
  type Scan, type TimelineEvent, type WorkerStats, type TargetCohort,
} from '@/lib/api'
import { DashboardAnalyticsSection } from './DashboardAnalyticsSection'
import { isAbortError } from '@/lib/fetchLayer.mjs'
import { totalLabel, type ListV1Page } from '@/lib/listPage.mjs'
import { usePoll } from '@/lib/usePoll'
import { cohortScopingNote, coverageScope as describeCoverageScope, hiddenResultsNote, isInstallWideActivity, outOfScopeSummary, parseCohortView, postureState, rankActions, scopeExcludes, severeFindingsAction, type CoverageScope, type HiddenResultsNote, type OutOfScopeSummary, type PostureState } from '@/lib/dashboardScope.mjs'
import { useUrlFilters } from '@/lib/useUrlFilters'
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  ErrorState,
  LastUpdated,
  ScanStatusBadge,
  Skeleton,
  useToast,
} from '@/components/ui'
import { ChangesStrip } from '@/app/exposure/ChangesStrip'
import { boundedDisplayText } from '@/lib/targetChoices'
import { assuranceClass, scanAssurance } from '@/lib/assurance.mjs'
import { isDiscoveryRun } from '@/lib/discoveryRun.mjs'
import { OBSERVED_GRADE_TITLE, PROVISIONAL_GRADE_TITLE, observedGrade } from '@/lib/observedGrade.mjs'
import { capabilityReason } from '@/lib/sessionCapabilities.mjs'
import { useCan, useSessionCapabilities } from '@/lib/useSessionCapabilities'

// The server caches /dashboard for 15 s: polling it faster only re-reads the same answer.
const DASHBOARD_REFRESH_MS = 15000
const QUEUE_REFRESH_MS = 15000
const WORKERS_REFRESH_MS = 30000
const GUNGNIR_REFRESH_MS = 60000
const OVERVIEW_REFRESH_MS = 60000
// Exposure metrics and cohort counts come from the server over the full asset set (the list/v1
// page's summary); recent_scans_by_cohort and /timeline?cohort=... scope rows server-side, so one
// row suffices instead of downloading 200 full assets every 60 s.
const EXPOSURE_PAGE = 1
// Coverage card reads server-aggregated asm_summary over the whole cohort (limit=1 avoids pulling
// 1,000+ targets every 60 s just to render a 3-row summary).
const COVERAGE_GROUPS = 1
const COVERAGE_MEMBERS = 1

const FOCUS_RING = 'focus:outline-hidden focus-visible:ring-2 focus-visible:ring-blue-500'
type CohortView = 'operational' | 'production' | 'staging' | 'non_operational' | 'all'

export default function DashboardPage() {
  return <Suspense fallback={null}><DashboardContent /></Suspense>
}

function DashboardContent() {
  const toast = useToast()
  const [data, setData] = useState<DashboardResponse | null>(null)
  const [queue, setQueue] = useState<QueueStats | null>(null)
  const [workers, setWorkers] = useState<WorkerStats | null>(null)
  const [gungnir, setGungnir] = useState<GungnirStatus | null>(null)
  // The exposure answer remembers the cohort it was asked for: a cohort switch in flight shows
  // the loading state, never the previous cohort's numbers (or numbers recomputed in the browser).
  const [exposure, setExposure] = useState<{ view: CohortView; body: ExposureAssetsResponse } | null>(null)
  // The cohort whose exposure read failed: a failure belongs to that cohort only, so switching
  // cohorts never carries it over (and never leaves zeros standing in for unavailable data).
  const [exposureFailedView, setExposureFailedView] = useState<CohortView | null>(null)
  const [groupsState, setGroupsState] = useState<{ view: CohortView; page: (ListV1Page<GroupedDomain> & { asm_summary?: GroupedTargetsAsmSummary }) | null } | null>(null)
  const [timelineState, setTimelineState] = useState<{ view: CohortView; events: TimelineEvent[] } | null>(null)
  const [analyticsState, setAnalyticsState] = useState<{ view: CohortView; summary: EstateAnalyticsSummary | null } | null>(null)
  const [analyticsFailedView, setAnalyticsFailedView] = useState<CohortView | null>(null)
  const [overviewFailedView, setOverviewFailedView] = useState<CohortView | null>(null)
  const [dashboardLoading, setDashboardLoading] = useState(true)
  const [dashboardError, setDashboardError] = useState<string | null>(null)
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null)
  const [refreshing, setRefreshing] = useState(false)
  const [showClearQueue, setShowClearQueue] = useState(false)
  const [clearRetests, setClearRetests] = useState(false)
  const [clearingQueue, setClearingQueue] = useState(false)
  const [queueError, setQueueError] = useState<string | null>(null)
  const [workersError, setWorkersError] = useState<string | null>(null)
  const [scaling, setScaling] = useState(false)
  const [gungnirActionLoading, setGungnirActionLoading] = useState(false)
  // What the switch is being changed to, for its label while the request is open.
  const [gungnirChangingTo, setGungnirChangingTo] = useState<'on' | 'off' | null>(null)
  // The scope lives in the URL (?cohort=), so reload, Back and shared links keep it.
  const { filters: scopeFilters, setFilter: setScopeFilter } = useUrlFilters<{ cohort?: string }>()
  const cohortView: CohortView = parseCohortView(scopeFilters.cohort)
  const setCohortView = useCallback((view: CohortView) => setScopeFilter('cohort', view === 'operational' ? undefined : view), [setScopeFilter])

  const dashboardLoadedOnce = useRef(false)
  const workersVisible = featureEnabled('worker_status') || featureEnabled('worker_admin')
  const gungnirVisible = featureEnabled('ct_monitor')
  // A gateway may keep the monitor's switch for some roles only: then the switch is locked for
  // this session and pressing it says why (session-capabilities/v1 ct_monitor.toggle).
  const canToggleGungnir = useCan('ct_monitor.toggle')
  const gungnirLockedReason = capabilityReason(useSessionCapabilities(), 'ct_monitor.toggle')

  // Each loader throws on failure (after recording it) so the poll loop backs off; an abort is
  // the page moving on and records nothing.
  const fetchDashboard = useCallback(async (signal?: AbortSignal) => {
    try {
      const dashboardData = await getDashboard(signal)
      if (signal?.aborted) return
      setData(dashboardData)
      setDashboardError(null)
      setLastUpdated(new Date())
      dashboardLoadedOnce.current = true
    } catch (err) {
      if (isAbortError(err)) return
      console.error('Failed to load dashboard:', err)
      if (!dashboardLoadedOnce.current) {
        setDashboardError('Failed to load dashboard. Is the API running?')
      }
      throw err
    } finally {
      if (!signal?.aborted) setDashboardLoading(false)
    }
  }, [])

  const fetchQueueStats = useCallback(async (signal?: AbortSignal) => {
    try {
      const queueData = await getQueueStats(signal)
      if (signal?.aborted) return
      setQueue(queueData)
      setQueueError(null)
    } catch (err) {
      if (isAbortError(err)) return
      setQueueError('Queue status unavailable')
      throw err
    }
  }, [])

  const fetchWorkers = useCallback(async (signal?: AbortSignal) => {
    if (!featureEnabled('worker_status') && !featureEnabled('worker_admin')) return
    try {
      const workerData = await getWorkers(signal)
      if (signal?.aborted) return
      setWorkers(workerData)
      setWorkersError(workerData?.error || null)
    } catch (err) {
      if (isAbortError(err)) return
      setWorkers(null)
      setWorkersError('Workers unavailable')
      throw err
    }
  }, [])

  const fetchGungnirStatus = useCallback(async (signal?: AbortSignal) => {
    if (!featureEnabled('ct_monitor')) return
    try {
      const gungnirData = await getGungnirStatus(signal)
      if (!signal?.aborted) setGungnir(gungnirData)
    } catch (err) {
      if (isAbortError(err)) return
      console.error('Failed to fetch gungnir status:', err)
      throw err
    }
  }, [])

  // Exposure is per cohort: switching cohorts restarts this loop (aborting the old read).
  const fetchExposure = useCallback(async (signal?: AbortSignal) => {
    if (!featureEnabled('exposure')) return
    const view = cohortView
    try {
      const body = await getExposureAssets({ limit: EXPOSURE_PAGE, cohort: view }, signal)
      if (signal?.aborted) return
      setExposure({ view, body })
      setExposureFailedView((current) => current === view ? null : current)
    } catch (err) {
      if (isAbortError(err)) return
      setExposureFailedView(view)
      throw err
    }
  }, [cohortView])

  // Server-scoped coverage summary and cohort-filtered timeline: lean 1-group asm_summary fetch
  // instead of downloading 1,000+ targets on every refresh. Tag results with the requested cohort
  // so switching cohorts never leaves stale coverage or activity from the previous cohort on screen.
  const fetchOverview = useCallback(async (signal?: AbortSignal) => {
    const view = cohortView
    const cohortParam = view === 'all' ? undefined : view
    const [groupsResult, timelineResult, analyticsResult] = await Promise.allSettled([
      featureEnabled('asm')
        ? getTargetsGroupedPage({
          limit: COVERAGE_GROUPS, member_limit: COVERAGE_MEMBERS, sort: '-active_findings_count',
          count: 'none', cohort: cohortParam, summary: 'asm',
        }, signal)
        : Promise.resolve(null),
      featureEnabled('timeline')
        ? getMissionTimeline({ limit: 12, cohort: cohortParam }, signal)
        : Promise.resolve({ events: [] }),
      getEstateAnalytics({ cohort: view, window_days: 14 }, signal),
    ])
    if (signal?.aborted) return
    if (groupsResult.status === 'fulfilled') setGroupsState({ view, page: groupsResult.value })
    if (timelineResult.status === 'fulfilled') setTimelineState({ view, events: timelineResult.value.events || [] })
    if (analyticsResult.status === 'fulfilled') {
      setAnalyticsState({ view, summary: analyticsResult.value })
      setAnalyticsFailedView((current) => current === view ? null : current)
    } else if (!isAbortError(analyticsResult.reason)) {
      // Preserve previously loaded analytics for this view on transient poll failure so
      // EstateInventoryStrip does not vanish; still surface the retry banner for this view.
      setAnalyticsState((current) => current?.view === view && current.summary ? current : { view, summary: null })
      setAnalyticsFailedView(view)
    }
    const failed = [groupsResult, timelineResult, analyticsResult].find((result) => result.status === 'rejected')
    if (failed && failed.status === 'rejected' && !isAbortError(failed.reason)) {
      if (failed !== analyticsResult) {
        setOverviewFailedView(view)
      }
      throw failed.reason
    }
    setOverviewFailedView((current) => current === view ? null : current)
  }, [cohortView])

  usePoll(fetchDashboard, { intervalMs: DASHBOARD_REFRESH_MS })
  usePoll(fetchQueueStats, { intervalMs: QUEUE_REFRESH_MS })
  usePoll(fetchWorkers, { intervalMs: WORKERS_REFRESH_MS, enabled: workersVisible })
  usePoll(fetchGungnirStatus, { intervalMs: GUNGNIR_REFRESH_MS, enabled: gungnirVisible })
  const exposurePoll = usePoll(fetchExposure, { intervalMs: OVERVIEW_REFRESH_MS, deps: [cohortView] })
  const overviewPoll = usePoll(fetchOverview, { intervalMs: OVERVIEW_REFRESH_MS, deps: [cohortView] })

  const settle = (work: Promise<unknown>) => work.then(() => true, () => false)

  const handleClearQueue = async () => {
    setClearingQueue(true)
    try {
      const res = await clearQueue(clearRetests)
      toast.success(`Cleared ${res.cleared} pending job(s)${clearRetests ? ` + ${res.retest_cleared} retest job(s)` : ''}`)
      await settle(fetchQueueStats())
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to clear queue')
    } finally {
      setClearingQueue(false)
      setShowClearQueue(false)
    }
  }

  const handleManualRefresh = async () => {
    if (refreshing) return
    setRefreshing(true)
    exposurePoll.refresh()
    overviewPoll.refresh()
    const [ok] = await Promise.all([
      settle(fetchDashboard()),
      settle(fetchWorkers()), settle(fetchQueueStats()),
    ])
    setRefreshing(false)
    if (!ok) {
      toast.error('Failed to refresh dashboard')
    }
  }

  const handleScale = async (count: number) => {
    if (scaling) return
    setScaling(true)
    try {
      await scaleWorkers(count)
      await settle(fetchWorkers())
      toast.success(`Scaled workers to ${count}`)
    } catch (err) {
      console.error('Failed to scale workers:', err)
      toast.error(err instanceof Error ? err.message : 'Failed to scale workers')
    } finally {
      setScaling(false)
    }
  }

  const handleGungnirToggle = async () => {
    if (gungnirActionLoading) return
    setGungnirActionLoading(true)
    const wasRunning = Boolean(gungnir?.running)
    setGungnirChangingTo(wasRunning ? 'off' : 'on')
    try {
      if (wasRunning) {
        await stopGungnir()
      } else {
        await startGungnir()
      }
      await settle(fetchGungnirStatus())
      toast.success(wasRunning ? 'Gungnir CT monitor stopped' : 'Gungnir CT monitor started')
    } catch (err) {
      console.error('Failed to toggle gungnir:', err)
      toast.error(err instanceof Error ? err.message : 'Failed to toggle Gungnir CT monitor')
      // The switch shows what the monitor is doing now, not what was asked.
      await settle(fetchGungnirStatus())
    } finally {
      setGungnirActionLoading(false)
      setGungnirChangingTo(null)
    }
  }

  // A session that may not change the monitor: pressing the switch says why, in view (the
  // reason used to be in the hover text only, which a keyboard or touch screen never shows).
  const explainGungnirLock = () => {
    const reason = (gungnirLockedReason || 'this session cannot turn the CT monitor on or off').trim()
    toast.info(reason.charAt(0).toUpperCase() + reason.slice(1))
  }

  const queuePending = queue ? queue.pending : '--'
  const queueRunning = queue ? queue.running : '--'
  const workPending = queue ? (queue.work_pending ?? queue.pending) : '--'
  const workRunning = queue ? (queue.work_running ?? queue.running) : '--'
  const workerCount = workers?.count
  const workersKnown = workerCount !== undefined && workerCount >= 0
  const executionCapacity = workers?.execution_capacity
  const fleetEnabled = workers?.fleet?.enabled === true
  const localAvailable = executionCapacity?.local_available ?? (workers?.current_count ?? workerCount ?? 0)
  const remoteAvailable = fleetEnabled ? (executionCapacity?.remote_available ?? 0) : 0
  const totalAvailable = fleetEnabled ? (executionCapacity?.total_available ?? localAvailable) : localAvailable
  const maxWorkers = workers?.max_allowed && workers.max_allowed > 0 ? workers.max_allowed : 20
  const staleCount = workers?.stale_workers?.length ?? 0
  const pendingWorkerCount = workers?.pending_count
    ?? Math.max(0, (workerCount ?? 0) - (workers?.current_count ?? 0) - staleCount)
  const unavailableWorkerCount = (workers?.workers || []).filter((worker) => worker.status !== 'running').length
  // Server counts over every asset; never recomputed from the bounded page in the browser.
  const cohortCounts = useMemo(() => exposure?.body.cohort_counts || {}, [exposure])
  const scopedExposure = exposure && exposure.view === cohortView ? exposure.body : null
  const posture: PostureState = postureState({
    enabled: featureEnabled('exposure'), exposure: scopedExposure, failed: exposureFailedView === cohortView,
  })
  const exposureLoading = posture === 'loading'
  const groupsPage = groupsState && groupsState.view === cohortView ? groupsState.page : null
  const analyticsSummary = analyticsState && analyticsState.view === cohortView ? analyticsState.summary : null
  const analyticsLoading = !analyticsState || analyticsState.view !== cohortView
  const timeline = useMemo(
    () => (timelineState && timelineState.view === cohortView ? timelineState.events : []),
    [timelineState, cohortView],
  )
  const overviewLoading = overviewFailedView !== cohortView && (
    (featureEnabled('asm') && (!groupsState || groupsState.view !== cohortView))
    || (featureEnabled('timeline') && (!timelineState || timelineState.view !== cohortView))
  )
  // Server-side cohort scoping (recent_scans_by_cohort + /timeline?cohort=... + asm_summary)
  // covers the whole cohort; only show the client-side bounded-page scoping note on older engines.
  const cohortNote = data?.recent_scans_by_cohort
    ? null
    : cohortScopingNote({ view: cohortView, exposure: scopedExposure })
  // An empty scope on a populated install is not an empty install: never offer "Add a target".
  const outOfScope: OutOfScopeSummary | null = posture === 'ready'
    ? outOfScopeSummary({ view: cohortView, exposure: scopedExposure, installFindings: data?.metrics?.active_findings })
    : null
  const showAllCohorts = useCallback(() => setCohortView('all'), [setCohortView])
  const groupedTargets = useMemo(() => groupsPage?.items || [], [groupsPage])
  const scopedTargets = useMemo(() => scopeTargetGroups(groupedTargets, cohortView), [groupedTargets, cohortView])
  // Cohort membership for recent scans and activity comes from the exposure page for this cohort
  // (its asset ids are target ids). That page is bounded (EXPOSURE_PAGE, risk-ranked), so above
  // that many assets in one cohort a recent row can be left out of a scoped view. The server
  // should label /dashboard recent_scans and /timeline events with the target's cohort; until it
  // does, this is the bounded approximation (the "All cohorts" view is always complete).
  const scopedTargetIds = useMemo(() => new Set([
    ...(scopedExposure?.assets || []).map((asset) => asset.id),
    ...scopedTargets.flatMap((domain) => [domain.root_target, ...domain.subdomains].filter(Boolean).map((target) => target!.id)),
  ]), [scopedExposure, scopedTargets])
  const scopedUrls = useMemo(() => new Set((scopedExposure?.assets || []).flatMap((asset) => [asset.url, asset.root_domain].filter((value): value is string => Boolean(value)).map(normalizeScopeLocator))), [scopedExposure])
  const coverage = useMemo(() => {
    const summary = groupsPage?.asm_summary
    if (summary) {
      return {
        tested: summary.tested,
        remaining: summary.untested,
        denominator: summary.total,
        coverage: summary.coverage,
        targetsCount: summary.targets_with_inventory,
        targets: summary.most_untested.map((item) => ({
          id: item.id,
          url: item.url,
          tested: item.tested,
          denominator: item.total,
          remaining: item.untested,
          coverage: item.total ? item.tested / item.total : 0,
        })),
      }
    }
    const local = buildCoverageRollup(scopedTargets)
    return { ...local, targetsCount: local.targets.length }
  }, [groupsPage, scopedTargets])
  // Server asm_summary covers every target in the cohort; only show bounded-scope note on older
  // engines that fell back to client-side rollup.
  const coverageScope = useMemo<CoverageScope>(() => (
    groupsPage?.asm_summary
      ? { show: false, text: '', domains: 0, hasMore: false, truncatedGroups: 0, total: null }
      : describeCoverageScope({
        groups: groupedTargets, hasMore: Boolean(groupsPage?.has_more), total: totalLabel(groupsPage),
      })
  ), [groupedTargets, groupsPage])
  // Server-scoped timeline and recent_scans_by_cohort cover the entire cohort without truncating
  // at 200 assets; fall back to client-side scoping only when talking to an older engine.
  const rowView: CohortView = scopeExcludes({ view: cohortView, counts: exposure ? cohortCounts : null }) ? cohortView : 'all'
  const meaningfulActivity = useMemo(
    () => timeline.filter((event) => isMeaningfulActivity(event) && (
      rowView === 'all'
      || Boolean(event.target_id || event.target_url)
      || (!event.target_id && !event.target_url && isInstallWideActivity(event))
    )).slice(0, 5),
    [timeline, rowView],
  )
  const recentScans = useMemo(() => {
    if (cohortView === 'all') return data?.recent_scans || []
    const byCohort = data?.recent_scans_by_cohort?.[cohortView]
    if (byCohort) return byCohort
    return (data?.recent_scans || []).filter((scan) => rowMatchesCohort(scan.target_id, scan.target_url, rowView, scopedTargetIds, scopedUrls))
  }, [cohortView, data, rowView, scopedTargetIds, scopedUrls])
  const scopedActions = useMemo(
    () => cohortView === 'all' ? (data?.action_center || []) : buildCohortActions(scopedExposure),
    [cohortView, data, scopedExposure],
  )

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 xl:flex-row xl:items-start xl:justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Dashboard</h1>
          <p className="text-gray-400 mt-1">What changed, what is proven, and what needs attention</p>
        </div>
        <div className="flex w-full flex-wrap items-center gap-2 xl:w-auto xl:justify-end">
          <div className="flex h-10 items-center gap-2 rounded-lg border border-gray-800 bg-gray-900 px-2.5" aria-label="Scan and work queue">
            <ListTodo className="h-4 w-4 shrink-0 text-gray-500" aria-hidden="true" />
            {queueError ? (
              <span className="flex items-center gap-1.5 text-xs text-red-300" title={queueError}>
                <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" /> Queue unavailable
              </span>
            ) : (
              <>
                <Link
                  href="/scans?status=pending"
                  title={`${queuePending} pending scans`}
                  className={`flex items-center gap-1.5 rounded-sm text-xs text-gray-300 hover:text-white ${FOCUS_RING}`}
                >
                  <span className={`h-2 w-2 rounded-full bg-amber-400 ${queuePending !== '--' && queuePending > 0 ? 'animate-pulse' : ''}`} />
                  <span className="font-medium tabular-nums">{queuePending}</span>
                  <span className="text-gray-500">scans pending</span>
                </Link>
                <Link
                  href="/scans?status=running"
                  title={`${queueRunning} running scans`}
                  className={`flex items-center gap-1.5 rounded-sm text-xs text-gray-300 hover:text-white ${FOCUS_RING}`}
                >
                  <span className={`h-2 w-2 rounded-full bg-blue-500 ${queueRunning !== '--' && queueRunning > 0 ? 'animate-pulse' : ''}`} />
                  <span className="font-medium tabular-nums">{queueRunning}</span>
                  <span className="text-gray-500">{queueRunning === 1 ? 'scan running' : 'scans running'}</span>
                </Link>
                {(workPending !== queuePending || workRunning !== queueRunning) && (
                  <span
                    className="hidden rounded-sm bg-gray-800 px-1.5 py-0.5 text-[10px] font-medium text-gray-300 lg:inline"
                    title={`${workPending} queued and ${workRunning} running worker jobs, including parallel shards`}
                  >
                    {workRunning} work unit{workRunning === 1 ? '' : 's'} running
                  </span>
                )}
              </>
            )}
            <WorkspaceFeature name="worker_admin"><button
              type="button"
              onClick={() => { setClearRetests(false); setShowClearQueue(true) }}
              aria-label="Emergency clear pending jobs"
              title="Emergency clear pending jobs"
              className={`ml-1 flex h-7 items-center justify-center gap-1 rounded-sm border border-red-950/70 px-2 text-red-400/80 transition-colors hover:bg-red-500/10 hover:text-red-300 ${FOCUS_RING}`}
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span className="text-[10px]">Emergency clear</span>
            </button></WorkspaceFeature>
          </div>

          <WorkspaceFeature name="worker_status"><div
            id="workers"
            className="flex h-10 items-center gap-2 rounded-lg border border-gray-800 bg-gray-900 px-2.5"
            title={workersError || workerCapacityLabel({
              fleetEnabled,
              totalAvailable,
              localAvailable,
              remoteAvailable,
            })}
          >
            <Server className="h-4 w-4 shrink-0 text-gray-500" aria-hidden="true" />
            <span className="min-w-6 text-center text-sm font-medium tabular-nums text-white">
              {workersKnown ? totalAvailable : 'Unknown'}
            </span>
            <span className="text-xs text-gray-500">{fleetEnabled ? 'ready across fleet' : 'ready to scan'}</span>
            {fleetEnabled && (
              <span className="rounded-sm bg-gray-800 px-1.5 py-0.5 text-[10px] font-medium text-gray-300" title={workerCountLabel(workerCount ?? 0)}>
                {localAvailable} local
              </span>
            )}
            {staleCount > 0 && (
              <span className="rounded-sm bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium text-amber-300" title="Workers running an outdated build">
                {staleCount} stale
              </span>
            )}
            {pendingWorkerCount > 0 && (
              <span className="rounded-sm bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium text-amber-300" title="Running worker processes that have not reported a current build identity yet">
                {pendingWorkerCount} starting
              </span>
            )}
            {unavailableWorkerCount > 0 && (
              <span className="rounded-sm bg-red-500/15 px-1.5 py-0.5 text-[10px] font-medium text-red-300" title="Worker containers that are stopped, restarting, or otherwise unavailable">
                {unavailableWorkerCount} unavailable
              </span>
            )}
            {!fleetEnabled && workersKnown && (
              <span className="rounded-sm bg-gray-800 px-1.5 py-0.5 text-[10px] font-medium text-gray-300" title={`${workerCount} running worker processes; configured safety maximum ${maxWorkers}`}>
                {workerCount} worker process{workerCount === 1 ? '' : 'es'} · max {maxWorkers}
              </span>
            )}
            <WorkspaceFeature name="worker_admin"><span className="h-5 w-px bg-gray-800" aria-hidden="true" />
            <button
              type="button"
              onClick={() => handleScale(Math.max(1, (workerCount || 1) - 1))}
              disabled={scaling || !workersKnown || (workerCount || 0) <= 1}
              aria-label={fleetEnabled ? 'Decrease local worker count' : 'Decrease worker count'}
              title={fleetEnabled ? 'Decrease local worker count' : 'Decrease worker count'}
              className={`flex h-7 w-7 items-center justify-center rounded-sm text-gray-400 transition-colors hover:bg-gray-800 hover:text-white disabled:cursor-not-allowed disabled:opacity-30 ${FOCUS_RING}`}
            >
              <Minus className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
            <button
              type="button"
              onClick={() => handleScale(Math.min(maxWorkers, (workerCount || 1) + 1))}
              disabled={scaling || !workersKnown || (workerCount || 0) >= maxWorkers}
              aria-label={fleetEnabled ? 'Increase local worker count' : 'Increase worker count'}
              title={(workerCount || 0) >= maxWorkers
                ? `Worker safety limit reached (${maxWorkers})`
                : fleetEnabled ? 'Increase local worker count' : 'Increase worker count'}
              className={`flex h-7 w-7 items-center justify-center rounded-sm text-gray-400 transition-colors hover:bg-gray-800 hover:text-white disabled:cursor-not-allowed disabled:opacity-30 ${FOCUS_RING}`}
            >
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
            </WorkspaceFeature>{fleetEnabled && (
              <Link
                href="/fleet"
                className="rounded-sm bg-blue-500/10 px-1.5 py-0.5 text-[10px] font-medium text-blue-300 hover:bg-blue-500/20"
                title={`${executionCapacity?.remote_nodes_available ?? 0} remote nodes available`}
              >
                {remoteAvailable} remote
              </Link>
            )}
          </div>

          </WorkspaceFeature><WorkspaceFeature name="ct_monitor"><button
            type="button"
            role="switch"
            aria-checked={Boolean(gungnir?.running)}
            aria-busy={gungnirActionLoading || undefined}
            // Read-only, not disabled: a locked switch still takes a press, and answers it with the reason.
            aria-readonly={!canToggleGungnir || undefined}
            aria-description={!canToggleGungnir ? (gungnirLockedReason || 'This session cannot turn the CT monitor on or off') : undefined}
            aria-label="CT monitor"
            data-testid="ct-monitor-switch"
            onClick={canToggleGungnir ? handleGungnirToggle : explainGungnirLock}
            disabled={gungnirActionLoading}
            title={(gungnir?.running
              ? `Certificate Transparency monitor on · ${gungnir.domains_monitored} domains · ${gungnir.session_found} found this session`
              : 'Certificate Transparency monitor off')
              + (canToggleGungnir
                ? ` · press to turn it ${gungnir?.running ? 'off' : 'on'}`
                : gungnirLockedReason ? ` · ${gungnirLockedReason}` : '')}
            className={`flex h-10 items-center gap-2 rounded-lg border px-3 text-xs font-medium transition-colors disabled:cursor-progress ${FOCUS_RING} ${
              gungnir?.running
                ? 'border-emerald-800/60 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/15'
                : 'border-gray-800 bg-gray-900 text-gray-300 hover:bg-gray-800 hover:text-gray-100'
            }`}
          >
            <RadioTower className={`h-4 w-4 shrink-0 ${gungnir?.running ? 'text-emerald-400' : 'text-gray-500'}`} aria-hidden="true" />
            <span className="whitespace-nowrap">CT<span className="hidden sm:inline"> monitor</span></span>
            {/* The track and the state share a box of one width, and "starting…" takes the track's
                place, so the control (and the row it sits in) keeps its size while a change is applied. */}
            <span className={`inline-flex items-center gap-2 ${canToggleGungnir ? 'min-w-[4rem]' : ''}`}>
              {!canToggleGungnir ? (
                <Lock className="h-3 w-3 shrink-0 text-gray-500" aria-hidden="true" />
              ) : gungnirChangingTo ? null : (
                <span
                  aria-hidden="true"
                  className={`relative h-4 w-7 shrink-0 rounded-full transition-colors ${gungnir?.running ? 'bg-emerald-500' : 'bg-gray-600'}`}
                >
                  <span className={`absolute left-0.5 top-0.5 h-3 w-3 rounded-full bg-white transition-transform ${gungnir?.running ? 'translate-x-3' : ''}`} />
                </span>
              )}
              <span data-testid="ct-monitor-state" className={`whitespace-nowrap ${gungnirChangingTo ? 'animate-pulse' : ''} ${gungnir?.running ? 'text-emerald-300' : 'text-gray-400'}`}>
                {gungnirChangingTo === 'on' ? 'starting…' : gungnirChangingTo === 'off' ? 'stopping…' : gungnir?.running ? 'on' : 'off'}
              </span>
            </span>
          </button>

          </WorkspaceFeature>
          <LastUpdated updatedAt={lastUpdated} onRefresh={handleManualRefresh} refreshing={refreshing} />
        </div>
      </div>

      <ConfirmDialog
        open={showClearQueue}
        title="Clear the scan queue?"
        message={
          <div className="space-y-3">
            <p>This removes all pending scan jobs from the queue. Running scans are not affected.</p>
            <label className="flex items-center gap-2 text-sm text-gray-300">
              <input type="checkbox" checked={clearRetests} onChange={(e) => setClearRetests(e.target.checked)} className="accent-red-500" />
              Also clear pending retest jobs
            </label>
          </div>
        }
        confirmLabel="Clear queue"
        danger
        busy={clearingQueue}
        onConfirm={handleClearQueue}
        onCancel={() => setShowClearQueue(false)}
      />

      {dashboardError && (
        <ErrorState message={dashboardError} onRetry={() => { setDashboardLoading(true); void settle(fetchDashboard()) }} />
      )}

      <CohortScopeBar value={cohortView} onChange={setCohortView} counts={cohortCounts} />

      {outOfScope ? (
        <Card className="flex flex-col gap-3 border-amber-500/30 bg-amber-500/5 p-4 sm:flex-row sm:items-center sm:justify-between" data-testid="dashboard-out-of-scope" role="status">
          <p className="text-sm text-amber-100">{outOfScope.text}</p>
          <button type="button" onClick={showAllCohorts} className={`shrink-0 self-start rounded-lg border border-amber-500/40 px-3 py-1.5 text-sm font-medium text-amber-100 hover:bg-amber-500/10 ${FOCUS_RING}`}>
            Show all cohorts
          </button>
        </Card>
      ) : null}

      <EstateInventoryStrip analytics={analyticsSummary} loading={analyticsLoading} />

      <WorkspaceFeature name="exposure"><SecurityPosture exposure={scopedExposure} state={posture} onRetry={exposurePoll.refresh} outOfScope={Boolean(outOfScope)} onShowAll={showAllCohorts} cohortView={cohortView} /></WorkspaceFeature>

      <WorkspaceFeature name="timeline">{cohortView === 'all' ? (
        <ChangesStrip storageKey="dashboard" />
      ) : (
        <Card className="flex flex-wrap items-center justify-between gap-3 p-4 text-sm text-gray-400">
          <span>
            <span className="font-medium text-gray-200">Recent changes are shown under All cohorts.</span>{' '}
            Switch scope to inspect estate-wide changes across every cohort.
          </span>
          <button
            type="button"
            onClick={showAllCohorts}
            className={`shrink-0 rounded-lg border border-gray-700 px-3 py-1.5 text-xs font-medium text-gray-200 hover:bg-gray-800 ${FOCUS_RING}`}
          >
            Show all cohorts
          </button>
        </Card>
      )}

      </WorkspaceFeature>
      <WorkspaceFeature name="asm"><CoverageOverview exposure={scopedExposure} exposureState={posture} onRetry={exposurePoll.refresh} coverage={coverage} scope={coverageScope} loading={exposureLoading || overviewLoading} /></WorkspaceFeature>

      <DashboardAnalyticsSection
        analytics={analyticsSummary}
        loading={analyticsLoading}
        error={analyticsFailedView === cohortView}
        onRetry={overviewPoll.refresh}
        cohortView={cohortView}
      />

      <ActionCenter items={scopedActions.filter(item => item.href && navigationAllowed(item.href))}
        openSevere={cohortView === 'all'
          ? (data ? (data.metrics?.critical_findings || 0) + (data.metrics?.high_findings || 0) : null)
          : (scopedExposure ? (scopedExposure.metrics?.active_critical || 0) + (scopedExposure.metrics?.active_high || 0) : null)}
        loading={(dashboardLoading && !data) || (cohortView !== 'all' && posture === 'loading')}
        unavailable={cohortView !== 'all' && posture === 'unavailable' ? exposurePoll.refresh : null} />

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <LatestResults
          scans={recentScans}
          loading={dashboardLoading && !data}
          outOfScope={outOfScope}
          hidden={hiddenResultsNote({ view: rowView, total: data?.recent_scans?.length || 0, shown: recentScans.length })}
          onShowAll={showAllCohorts}
        />
        <WorkspaceFeature name="timeline"><RecentActivity events={meaningfulActivity} loading={overviewLoading} outOfScope={outOfScope} /></WorkspaceFeature>
      </div>
      {cohortNote ? <p className="text-xs text-gray-500" data-testid="cohort-scoping-note">{cohortNote}</p> : null}
    </div>
  )
}

function cohortMatches(cohort: TargetCohort | undefined, view: CohortView): boolean {
  const value = cohort || 'unclassified'
  if (view === 'all') return true
  if (view === 'operational') return ['production', 'staging', 'unclassified'].includes(value)
  if (view === 'non_operational') return ['lab', 'demo', 'calibration', 'internal'].includes(value)
  return value === view
}

function normalizeScopeLocator(value: string): string {
  try {
    return new URL(value).hostname.toLowerCase()
  } catch {
    return value.trim().toLowerCase()
  }
}

function rowMatchesCohort(
  targetId: string | null | undefined,
  targetUrl: string | null | undefined,
  view: CohortView,
  targetIds: Set<string>,
  locators: Set<string>,
): boolean {
  if (view === 'all') return true
  if (targetId) return targetIds.has(targetId)
  return Boolean(targetUrl && locators.has(normalizeScopeLocator(targetUrl)))
}

function scopeTargetGroups(groups: GroupedDomain[], view: CohortView): GroupedDomain[] {
  if (view === 'all') return groups
  return groups.flatMap((group) => {
    const root = group.root_target && cohortMatches(group.root_target.cohort, view) ? group.root_target : null
    const subdomains = group.subdomains.filter((target) => cohortMatches(target.cohort, view))
    if (!root && subdomains.length === 0) return []
    return [{ ...group, root_target: root, subdomains, subdomain_count: subdomains.length, total_count: subdomains.length + (root ? 1 : 0) }]
  })
}

function buildCohortActions(exposure: ExposureAssetsResponse | null): DashboardActionItem[] {
  const metrics = exposure?.metrics
  if (!metrics) return []
  const items: DashboardActionItem[] = []
  // The scope's open critical and high findings first, as the findings list ranks them (the
  // All cohorts feed carries the server's own item for the whole install).
  const severe = severeFindingsAction({ critical: metrics.active_critical, high: metrics.active_high })
  const cohort = encodeURIComponent(exposure?.cohort || 'operational')
  if (severe) items.push({ ...severe, href: `/exposure?asset_action=severe_findings&cohort=${cohort}` })
  const failedScans = metrics.failed_scans ?? 0
  const needsVerification = metrics.active_needs_verification ?? 0
  const staleAssets = metrics.stale_assets ?? 0
  if (failedScans > 0) items.push({ id: 'cohort-failures', priority: 'high', category: 'Reliability', title: 'Review failed assessments', detail: `${failedScans.toLocaleString()} scoped asset${failedScans === 1 ? ' has' : 's have'} a failed latest assessment.`, href: `/exposure?asset_action=failed_scan&cohort=${cohort}`, action_label: 'Review failures', count: failedScans })
  if (needsVerification > 0) items.push({ id: 'cohort-unverified', priority: 'high', category: 'Evidence', title: 'Reduce unverified risk noise', detail: `${needsVerification.toLocaleString()} active scoped finding${needsVerification === 1 ? ' still needs' : 's still need'} deterministic verification.`, href: `/exposure?asset_action=needs_verification&cohort=${cohort}`, action_label: 'Review evidence', count: needsVerification })
  if (staleAssets > 0) items.push({ id: 'cohort-stale', priority: 'medium', category: 'Freshness', title: 'Refresh stale assets', detail: `${staleAssets.toLocaleString()} scoped asset${staleAssets === 1 ? ' has' : 's have'} stale evidence.`, href: `/exposure?asset_action=stale_scan&cohort=${cohort}`, action_label: 'Review stale assets', count: staleAssets })
  return items
}

function CohortScopeBar({ value, onChange, counts }: { value: CohortView; onChange: (value: CohortView) => void; counts: Record<string, number> }) {
  const nonOperational = ['lab', 'demo', 'calibration', 'internal'].reduce((sum, key) => sum + (counts[key] || 0), 0)
  const production = counts.production || 0
  const staging = counts.staging || 0
  const unclassified = counts.unclassified || 0
  // Hide the cohort bar only when every target sits in a single operational/unclassified bucket
  // and no non-default filter is active — keep it visible for production + unclassified or staging + unclassified.
  const operationalBuckets = [production > 0, staging > 0, unclassified > 0].filter(Boolean).length
  const hasMultipleCohorts = nonOperational > 0 || operationalBuckets > 1
  if (!hasMultipleCohorts && value === 'operational') {
    return null
  }
  return (
    <Card className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
      <div className="min-w-0">
        <span className="text-xs font-medium text-gray-200">Target cohort filter</span>
        <span className="ml-2 text-xs text-gray-500">
          {nonOperational > 0 ? `${nonOperational} lab/internal` : ''}
          {nonOperational > 0 && unclassified > 0 ? ' · ' : ''}
          {unclassified > 0 ? `${unclassified} unclassified` : ''}
          {nonOperational > 0 ? ' · Lab data is never silently mixed into it.' : ''}
        </span>
      </div>
      <select
        value={value}
        onChange={(event) => onChange(event.target.value as CohortView)}
        aria-label="Dashboard cohort scope"
        style={{ WebkitAppearance: 'none', appearance: 'none' }}
        className="appearance-none rounded-lg border border-gray-700 bg-gray-950 px-3 py-1.5 text-xs text-gray-200"
      >
        <option value="operational">Operational + unclassified</option>
        <option value="production">Production only</option>
        <option value="staging">Staging only</option>
        <option value="non_operational">Lab / demo / calibration / internal</option>
        <option value="all">All cohorts</option>
      </select>
    </Card>
  )
}

function ActionCenter({
  items,
  loading,
  unavailable = null,
  openSevere = null,
}: {
  items: DashboardActionItem[]
  loading: boolean
  /** Open critical and high findings in this scope (null: not known), so an empty list never
   *  reads as all-clear while such findings are open. */
  openSevere?: number | null
  /** The cohort's actions come from its exposure; when that read failed, say so (with retry). */
  unavailable?: (() => void) | null
}) {
  // The findings list's order: most severe first, the feed's own order within a priority.
  const actionableItems = rankActions(items.filter((item) => item.id !== 'worker-build-freshness' && item.priority !== 'info'))
  const visibleItems = actionableItems.slice(0, 3)

  return (
    <Card className="p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-medium text-white">Top actions</h2>
          <p className="mt-1 text-sm text-gray-400">Highest-impact items to address next</p>
        </div>
        <Link href="/exposure" className={`inline-flex items-center gap-1 text-xs text-blue-300 hover:text-blue-200 ${FOCUS_RING}`}>
          View all priorities <ArrowRight className="h-3.5 w-3.5" />
        </Link>
      </div>

      {unavailable ? <ExposureUnavailable onRetry={unavailable} compact /> : loading ? (
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
          <Skeleton className="h-20" />
          <Skeleton className="h-20" />
          <Skeleton className="h-20" />
        </div>
      ) : visibleItems.length ? (
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
          {visibleItems.map((item) => <ActionCenterRow key={item.id} item={item} />)}
        </div>
      ) : openSevere ? (
        <div className="rounded-md border border-gray-800 bg-gray-950 px-4 py-3 text-sm text-gray-300">
          {openSevere.toLocaleString()} open critical or high finding{openSevere === 1 ? '' : 's'}.{' '}
          <Link href="/findings?status=active" className={`text-blue-300 hover:text-blue-200 ${FOCUS_RING}`}>Review findings</Link>
        </div>
      ) : (
        <div className="rounded-md border border-gray-800 bg-gray-950 px-4 py-3 text-sm text-gray-400">
          No high-priority operational actions right now.
        </div>
      )}
    </Card>
  )
}

function ActionCenterRow({ item }: { item: DashboardActionItem }) {
  const tone = actionPriorityTone(item.priority)
  const action = (item.actions?.length
    ? item.actions
    : item.href
      ? [{ label: item.action_label || 'Open', href: item.href, variant: 'primary' }]
      : [])[0]
  return (
    <div className="flex min-h-40 flex-col rounded-lg border border-gray-800 bg-gray-950/70 p-4">
      <div className="flex min-w-0 flex-1 items-start gap-3">
        <div className={`mt-0.5 rounded-md p-1.5 ${tone.icon}`}>
          <AlertTriangle className="h-4 w-4" aria-hidden="true" />
        </div>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <Badge className={tone.badge}>{item.priority}</Badge>
            <span className="text-xs text-gray-500">{item.category}</span>
            {typeof item.count === 'number' && item.count > 1 && (
              <span className="text-xs text-gray-500">{item.count} affected</span>
            )}
          </div>
          <h3 className="mt-1 text-sm font-medium text-white">{item.title}</h3>
          <p className="mt-1 line-clamp-2 text-sm leading-5 text-gray-400">{item.detail}</p>
        </div>
      </div>
      {action ? (
        <Link href={action.href} className={`mt-4 inline-flex items-center gap-1 self-start text-xs font-medium text-blue-300 hover:text-blue-200 ${FOCUS_RING}`}>
          {action.label} <ArrowRight className="h-3.5 w-3.5" />
        </Link>
      ) : null}
    </div>
  )
}

function actionPriorityTone(priority: DashboardActionItem['priority']) {
  switch (priority) {
    case 'critical':
      return {
        badge: 'bg-red-500/20 text-red-300',
        icon: 'bg-red-500/10 text-red-300',
      }
    case 'high':
      return {
        badge: 'bg-orange-500/20 text-orange-300',
        icon: 'bg-orange-500/10 text-orange-300',
      }
    case 'medium':
      return {
        badge: 'bg-yellow-500/20 text-yellow-300',
        icon: 'bg-yellow-500/10 text-yellow-300',
      }
    case 'low':
      return {
        badge: 'bg-gray-500/20 text-gray-300',
        icon: 'bg-gray-500/10 text-gray-300',
      }
    default:
      return {
        badge: 'bg-blue-500/20 text-blue-300',
        icon: 'bg-blue-500/10 text-blue-300',
      }
  }
}

function ExposureUnavailable({ onRetry, compact = false }: { onRetry: () => void; compact?: boolean }) {
  return (
    <div role="alert" data-testid="exposure-unavailable" className={`flex flex-wrap items-center gap-3 ${compact ? '' : 'p-4'} text-sm text-amber-200`}>
      <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
      <span>Exposure unavailable for this cohort: the posture could not be read, so no numbers are shown.</span>
      <button type="button" onClick={onRetry} className={`rounded-md border border-amber-500/40 px-2.5 py-1 text-xs hover:bg-amber-500/10 ${FOCUS_RING}`}>Retry</button>
    </div>
  )
}

function EstateInventoryStrip({ analytics, loading }: { analytics: EstateAnalyticsSummary | null; loading: boolean }) {
  if (loading && !analytics) {
    return (
      <Card className="overflow-hidden" aria-label="Target inventory and coverage loading">
        <div className="grid gap-3 p-4 sm:grid-cols-2 xl:grid-cols-4">
          {Array.from({ length: 4 }).map((_, index) => <Skeleton key={index} className="h-20" />)}
        </div>
      </Card>
    )
  }
  const cm = analytics?.coverage_matrix
  if (!cm) return null
  const activeAssets = cm.total_active_assets ?? cm.total_active_targets ?? 0
  const archived = cm.archived_count ?? 0
  const totalTargets = cm.total_targets ?? (activeAssets + archived)
  const assessed = cm.assessed_targets ?? (cm.scan_and_hunt + cm.scan_only + cm.hunt_only)
  const coveragePct = typeof cm.coverage_pct === 'number'
    ? cm.coverage_pct
    : (activeAssets > 0 ? Math.round((1000 * assessed) / activeAssets) / 10 : 0)
  const pctDisplay = Number.isInteger(coveragePct) ? `${coveragePct}%` : `${coveragePct.toFixed(1)}%`
  const clampedPct = Math.min(100, Math.max(0, coveragePct))

  return (
    <Card className="overflow-hidden" data-testid="dashboard-inventory-strip">
      <div className="grid divide-y divide-gray-800 sm:grid-cols-2 sm:divide-x sm:divide-y-0 xl:grid-cols-4">
        <Link href="/targets" className={`flex items-center gap-3 p-4 hover:bg-gray-800/30 ${FOCUS_RING} focus-visible:ring-inset`}>
          <span className="rounded-lg bg-blue-500/10 p-2 text-blue-300"><Globe className="h-4 w-4" aria-hidden="true" /></span>
          <span className="min-w-0">
            <span className="block text-xs text-gray-500">Total targets</span>
            <span className="block text-2xl font-semibold tabular-nums text-white" data-testid="kpi-total-targets">{totalTargets.toLocaleString()}</span>
            <span className="block truncate text-xs text-gray-500">
              {activeAssets.toLocaleString()} active · {archived.toLocaleString()} archived
            </span>
          </span>
        </Link>
        <Link href="/targets?archived=only" className={`flex items-center gap-3 p-4 hover:bg-gray-800/30 ${FOCUS_RING} focus-visible:ring-inset`}>
          <span className="rounded-lg bg-gray-700/40 p-2 text-gray-300"><Archive className="h-4 w-4" aria-hidden="true" /></span>
          <span className="min-w-0">
            <span className="block text-xs text-gray-500">Archived targets</span>
            <span className="block text-2xl font-semibold tabular-nums text-white" data-testid="kpi-archived-targets">{archived.toLocaleString()}</span>
            <span className="block truncate text-xs text-gray-500">paused &amp; excluded from active risk</span>
          </span>
        </Link>
        <Link href="/targets" className={`flex items-center gap-3 p-4 hover:bg-gray-800/30 ${FOCUS_RING} focus-visible:ring-inset`}>
          <span className="rounded-lg bg-cyan-500/10 p-2 text-cyan-300"><Target className="h-4 w-4" aria-hidden="true" /></span>
          <span className="min-w-0 flex-1">
            <span className="block text-xs text-gray-500">Target coverage</span>
            <span className="block text-2xl font-semibold tabular-nums text-white" data-testid="kpi-target-coverage">{pctDisplay}</span>
            <span className="mt-1 block h-1.5 w-full overflow-hidden rounded-full bg-gray-800" aria-hidden="true">
              <span className="block h-full rounded-full bg-cyan-500" style={{ width: `${clampedPct}%` }} />
            </span>
            <span className="mt-1 block truncate text-xs text-gray-500">
              {assessed.toLocaleString()} of {activeAssets.toLocaleString()} active examined
            </span>
          </span>
        </Link>
        <Link href="/hunt" className={`flex items-center gap-3 p-4 hover:bg-gray-800/30 ${FOCUS_RING} focus-visible:ring-inset`}>
          <span className="rounded-lg bg-purple-500/10 p-2 text-purple-300"><Compass className="h-4 w-4" aria-hidden="true" /></span>
          <span className="min-w-0">
            <span className="block text-xs text-gray-500">Scan + Hunt depth</span>
            <span className="block text-2xl font-semibold tabular-nums text-white" data-testid="kpi-scan-and-hunt">{cm.scan_and_hunt.toLocaleString()}</span>
            <span className="block truncate text-xs text-gray-500">
              {cm.scan_only.toLocaleString()} scan-only · {cm.never_scanned.toLocaleString()} never scanned
            </span>
          </span>
        </Link>
      </div>
    </Card>
  )
}

function SecurityPosture({ exposure, state, onRetry, outOfScope = false, onShowAll, cohortView = 'operational' }: { exposure: ExposureAssetsResponse | null; state: PostureState; onRetry: () => void; outOfScope?: boolean; onShowAll?: () => void; cohortView?: CohortView }) {
  const loading = state === 'loading'
  const cohortSuffix = cohortView !== 'all' ? `&cohort=${encodeURIComponent(cohortView)}` : ''
  const exposureHref = cohortView !== 'all' ? `/exposure?cohort=${encodeURIComponent(cohortView)}` : '/exposure'
  const metrics = state === 'ready' ? exposure?.metrics : undefined
  const verified = metrics?.active_verified || 0
  const needsVerification = metrics?.active_needs_verification || 0
  const p1 = metrics?.p1_count || 0
  const fresh = metrics?.fresh_scans || 0
  const assetCount = metrics?.asset_count || 0
  const proofTotal = verified + needsVerification
  const verifiedWidth = proofTotal > 0 && verified > 0
    ? (needsVerification > 0 ? Math.min(98, Math.max(2, (verified / proofTotal) * 100)) : 100)
    : 0
  const primary = verified > 0
    ? { href: '/findings?status=active&proof_state=verified', label: 'Review proven risk' }
    : p1 > 0
      ? { href: '/targets?findings=critical_high', label: 'Review P1 assets' }
      : assetCount > 0
        ? { href: '/scan/new', label: 'Start a scan' }
        : { href: '/targets', label: 'Add a target' }
  const canAdd = useCan('targets.add')
  const canScan = useCan('scans.start')
  // Only offer the next step this person can take (session capabilities).
  const offerPrimary = primary.href === '/targets' ? canAdd : primary.href === '/scan/new' ? canScan : true

  return (
    <Card className="overflow-hidden">
      <div className="flex flex-col gap-3 border-b border-gray-800 p-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="font-medium text-white">Security posture</h2>
          <p className="mt-1 text-sm text-gray-400">Verified risk, uncertain signals, and assets that need attention</p>
        </div>
        {state === 'ready' && outOfScope && onShowAll ? (
          <button type="button" onClick={onShowAll} className={`inline-flex items-center gap-1 self-start rounded-lg border border-blue-500/40 bg-blue-500/10 px-3 py-2 text-sm font-medium text-blue-200 hover:bg-blue-500/20 ${FOCUS_RING}`}>
            Show all cohorts <ArrowRight className="h-4 w-4" />
          </button>
        ) : state === 'ready' && offerPrimary ? (
          <Link href={primary.href} className={`inline-flex items-center gap-1 self-start rounded-lg border border-blue-500/40 bg-blue-500/10 px-3 py-2 text-sm font-medium text-blue-200 hover:bg-blue-500/20 ${FOCUS_RING}`}>
            {primary.label} <ArrowRight className="h-4 w-4" />
          </Link>
        ) : null}
      </div>
      {state === 'unavailable' ? <ExposureUnavailable onRetry={onRetry} /> : loading || !metrics ? (
        <div className="grid gap-3 p-4 sm:grid-cols-2 xl:grid-cols-4">
          {Array.from({ length: 4 }).map((_, index) => <Skeleton key={index} className="h-24" />)}
        </div>
      ) : (
        <>
          <div className="grid divide-y divide-gray-800 sm:grid-cols-2 sm:divide-x sm:divide-y-0 xl:grid-cols-4">
            <PostureStat href={`/findings?status=active&proof_state=verified${cohortSuffix}`} icon={<CheckCircle2 className="h-4 w-4" />} label="Proven active risk" value={verified} hint={`${metrics?.verified_assets || 0} affected ${pluralize(metrics?.verified_assets || 0, 'asset')}`} tone="emerald" />
            <PostureStat href={`/exposure?asset_action=needs_verification${cohortSuffix}`} icon={<CircleHelp className="h-4 w-4" />} label="Needs verification" value={needsVerification} hint={`${metrics?.unverified_high_assets || 0} high-impact ${pluralize(metrics?.unverified_high_assets || 0, 'asset')}`} tone="amber" />
            <PostureStat href="/targets?findings=critical_high" icon={<ShieldAlert className="h-4 w-4" />} label="P1 assets" value={p1} hint="highest action priority" tone="red" />
            <PostureStat href={exposureHref} icon={<Target className="h-4 w-4" />} label="Freshly assessed" value={fresh} hint={`of ${assetCount} known ${pluralize(assetCount, 'asset')}`} tone="blue" />
          </div>
          <div className="border-t border-gray-800 px-4 py-3">
            <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="text-gray-500">Evidence confidence across active findings &amp; open leads</span>
              <span className="tabular-nums text-gray-400">{verified.toLocaleString()} proven · {needsVerification.toLocaleString()} awaiting verification</span>
            </div>
            <div
              className="flex h-2 overflow-hidden rounded-full bg-gray-800"
              data-testid="evidence-confidence-bar"
              aria-label={`${verified} proven active findings and ${needsVerification} findings or leads needing verification`}
            >
              {verified > 0 && <div className="bg-emerald-500" style={{ width: `${verifiedWidth}%` }} />}
              {needsVerification > 0 && <div className="flex-1 bg-amber-500/70" />}
            </div>
          </div>
        </>
      )}
    </Card>
  )
}

function PostureStat({ href, icon, label, value, hint, tone }: {
  href: string
  icon: React.ReactNode
  label: string
  value: number
  hint: string
  tone: 'emerald' | 'amber' | 'red' | 'blue'
}) {
  const tones = {
    emerald: 'bg-emerald-500/10 text-emerald-300',
    amber: 'bg-amber-500/10 text-amber-300',
    red: 'bg-red-500/10 text-red-300',
    blue: 'bg-blue-500/10 text-blue-300',
  }
  return (
    <Link href={href} className={`flex items-center gap-3 p-4 hover:bg-gray-800/30 ${FOCUS_RING} focus-visible:ring-inset`}>
      <span className={`rounded-lg p-2 ${tones[tone]}`}>{icon}</span>
      <span className="min-w-0">
        <span className="block text-xs text-gray-500">{label}</span>
        <span className="block text-2xl font-semibold tabular-nums text-white">{value.toLocaleString()}</span>
        <span className="block truncate text-xs text-gray-600">{hint}</span>
      </span>
    </Link>
  )
}

interface CoverageTarget {
  id: string
  url: string
  tested: number
  denominator: number
  remaining: number
  coverage: number
}


interface CoverageRollup {
  targets: CoverageTarget[]
  tested: number
  denominator: number
  remaining: number
  coverage: number
  targetsCount?: number
}

function buildCoverageRollup(domains: GroupedDomain[]): CoverageRollup {
  const targets: CoverageTarget[] = []
  const seen = new Set<string>()
  for (const domain of domains) {
    for (const target of [domain.root_target, ...(domain.subdomains || [])]) {
      if (!target?.asm_coverage || seen.has(target.id)) continue
      seen.add(target.id)
      const summary = target.asm_coverage
      const denominator = summary.testable ?? summary.denominator ?? summary.total ?? 0
      const tested = Math.min(denominator, summary.tested || 0)
      targets.push({
        id: target.id,
        url: target.url,
        tested,
        denominator,
        remaining: Math.max(0, denominator - tested),
        coverage: denominator ? tested / denominator : 0,
      })
    }
  }
  const tested = targets.reduce((sum, target) => sum + target.tested, 0)
  const denominator = targets.reduce((sum, target) => sum + target.denominator, 0)
  return {
    targets: targets.sort((a, b) => b.remaining - a.remaining),
    tested,
    denominator,
    remaining: Math.max(0, denominator - tested),
    coverage: denominator ? tested / denominator : 0,
  }
}

function CoverageOverview({ exposure, exposureState, onRetry, coverage, scope, loading }: {
  exposure: ExposureAssetsResponse | null
  exposureState: PostureState
  onRetry: () => void
  coverage: CoverageRollup
  scope: CoverageScope
  loading: boolean
}) {
  const metrics = exposureState === 'ready' ? exposure?.metrics : undefined
  const totalAssets = metrics?.asset_count || 0
  const freshness = [
    { label: 'Fresh', value: metrics?.fresh_scans || 0, color: 'bg-emerald-500' },
    { label: 'Stale', value: metrics?.stale_assets || 0, color: 'bg-amber-500' },
    { label: 'Failed', value: metrics?.failed_scans || 0, color: 'bg-red-500' },
    { label: 'Never scanned', value: metrics?.unscanned_assets || 0, color: 'bg-gray-500' },
  ]
  return (
    <Card className="p-4">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-medium text-white">Coverage and freshness</h2>
          <p className="mt-1 text-sm text-gray-400">How much has been tested, and which results are aging out</p>
        </div>
        <Link href="/asm" className={`inline-flex items-center gap-1 text-xs text-blue-300 hover:text-blue-200 ${FOCUS_RING}`}>
          Open Coverage <ArrowRight className="h-3.5 w-3.5" />
        </Link>
      </div>
      {loading && !metrics && exposureState !== 'unavailable' ? <Skeleton className="h-40" /> : (
        <div className="grid gap-6 lg:grid-cols-2">
          <section>
            <div className="mb-3 flex items-center gap-2">
              <Target className="h-4 w-4 text-gray-500" />
              <h3 className="text-sm font-medium text-gray-200">Asset freshness</h3>
              {metrics ? <span className="ml-auto text-xs tabular-nums text-gray-600">{totalAssets.toLocaleString()} {pluralize(totalAssets, 'asset')}</span> : null}
            </div>
            {exposureState === 'unavailable' ? <ExposureUnavailable onRetry={onRetry} compact /> : (
              <div className="grid gap-2.5">
                {freshness.map((item) => (
                  <ProgressRow key={item.label} label={item.label} value={item.value} total={totalAssets} color={item.color} />
                ))}
              </div>
            )}
          </section>
          <section className="border-t border-gray-800 pt-5 lg:border-l lg:border-t-0 lg:pl-6 lg:pt-0">
            <div className="mb-3 flex items-center gap-2">
              <Workflow className="h-4 w-4 text-gray-500" />
              <h3 className="text-sm font-medium text-gray-200">Continuous endpoint coverage</h3>
              <span className="ml-auto text-xs tabular-nums text-gray-500">{Math.round(coverage.coverage * 100)}%</span>
            </div>
            <ProgressRow label="Tested endpoints" value={coverage.tested} total={coverage.denominator} color="bg-blue-500" />
            <p className="mt-2 text-xs text-gray-600">{coverage.tested.toLocaleString()} tested · {coverage.remaining.toLocaleString()} remaining across {(coverage.targetsCount ?? coverage.targets.length).toLocaleString()} inventoried {pluralize(coverage.targetsCount ?? coverage.targets.length, 'target')}</p>
            {scope.show ? (
              <p className="mt-1 text-xs text-gray-600" data-testid="coverage-scope">
                {scope.text}{' '}
                <Link href="/asm" className={`text-blue-300 hover:text-blue-200 ${FOCUS_RING}`}>See every domain</Link>
              </p>
            ) : null}
            <div className="mt-3 grid gap-1.5">
              {coverage.targets.slice(0, 3).map((target) => (
                <Link key={target.id} href={`/asm?target_id=${target.id}`} className={`flex items-center gap-3 rounded-md px-2 py-1.5 hover:bg-gray-800/50 ${FOCUS_RING}`}>
                  <span className="min-w-0 flex-1 truncate text-xs text-gray-300">{shortHost(target.url)}</span>
                  <span className="text-xs tabular-nums text-gray-600">{target.remaining.toLocaleString()} remaining</span>
                </Link>
              ))}
              {!coverage.targets.length ? <p className="text-xs text-gray-600">No persistent endpoint inventories yet.</p> : null}
            </div>
          </section>
        </div>
      )}
    </Card>
  )
}

function ProgressRow({ label, value, total, color }: { label: string; value: number; total: number; color: string }) {
  const percent = total ? Math.min(100, Math.max(0, (value / total) * 100)) : 0
  return (
    <div>
      <div className="mb-1 flex items-center justify-between text-xs">
        <span className="text-gray-500">{label}</span>
        <span className="tabular-nums text-gray-400">{value.toLocaleString()}</span>
      </div>
      <div className="h-1.5 overflow-hidden rounded-full bg-gray-800">
        <div className={`h-full rounded-full ${color}`} style={{ width: `${percent}%` }} />
      </div>
    </div>
  )
}

function LatestResults({ scans, loading, outOfScope = null, hidden = null, onShowAll }: { scans: Scan[]; loading: boolean; outOfScope?: OutOfScopeSummary | null; hidden?: HiddenResultsNote | null; onShowAll?: () => void }) {
  return (
    <Card className="overflow-hidden">
      <div className="flex items-center justify-between border-b border-gray-800 p-4">
        <div>
          <h2 className="font-medium text-white">Latest target results</h2>
          <p className="mt-1 text-sm text-gray-400">One current result per target</p>
        </div>
        <Link href="/scans" className={`text-xs text-blue-300 hover:text-blue-200 ${FOCUS_RING}`}>All scans</Link>
      </div>
      <div className="divide-y divide-gray-800">
        {loading ? Array.from({ length: 4 }).map((_, index) => <Skeleton key={index} className="m-4 h-10" />)
          : scans.length ? scans.slice(0, 5).map((scan) => {
            const assurance = scanAssurance(scan)
            const grade = observedGrade(scan.grade)
            const host = shortHost(scan.target_url)
            // The host has the first line to itself (beside the status), so a long name is cut
            // only when the card itself is too narrow; the run's details wrap underneath.
            return (
            <Link key={scan.id} href={`/scans/${scan.id}`} data-testid="latest-result-row" className={`flex items-start gap-3 p-4 hover:bg-gray-800/40 ${FOCUS_RING} focus-visible:ring-inset`}>
              <span className="rounded-lg bg-blue-500/10 p-2 text-blue-300"><ScanLine className="h-4 w-4" /></span>
              <span className="min-w-0 flex-1">
                <span className="flex items-center gap-3">
                  <span className="min-w-0 flex-1 truncate text-sm font-medium text-gray-200" title={host} data-testid="latest-result-host">{host}</span>
                  <ScanStatusBadge status={scan.status} />
                </span>
                <span className="mt-1 flex flex-wrap items-baseline gap-x-3 gap-y-0.5 text-xs text-gray-500">
                  <span>{friendlyScanType(scan)} · {formatDate(scan.completed_at || scan.created_at)}</span>
                  {typeof scan.findings_count === 'number' ? <span className="tabular-nums">{scan.findings_count.toLocaleString()} {pluralize(scan.findings_count, 'finding')}</span> : null}
                  {grade ? (
                    <span className="sm:ml-auto">
                      <span className={`font-medium ${getGradeColor(grade.letter)}`} title={grade.provisional ? PROVISIONAL_GRADE_TITLE : OBSERVED_GRADE_TITLE}>Observed posture {grade.letter}{grade.provisional ? ' (provisional)' : ''}</span>
                      <span className={`ml-2 text-[11px] ${assuranceClass(assurance?.band)}`}>
                        {assurance ? `${assurance.label} · ${assurance.score}/100` : 'Examination strength unavailable'}
                      </span>
                    </span>
                  ) : null}
                </span>
              </span>
            </Link>
            )
          }) : hidden ? (
            <div className="flex flex-wrap items-center gap-3 p-5 text-sm text-gray-400" data-testid="latest-results-hidden">
              <p>{hidden.text}</p>
              {onShowAll ? <Button size="sm" variant="secondary" onClick={onShowAll}>Show all cohorts</Button> : null}
            </div>
          ) : <p className="p-5 text-sm text-gray-500">{outOfScope ? 'No scan results in this scope. Results for the other cohorts show under All cohorts.' : 'No scan results yet. Add a target and run the first scan.'}</p>}
      </div>
    </Card>
  )
}

function RecentActivity({ events, loading, outOfScope = null }: { events: TimelineEvent[]; loading: boolean; outOfScope?: OutOfScopeSummary | null }) {
  return (
    <Card className="overflow-hidden">
      <div className="flex items-center justify-between border-b border-gray-800 p-4">
        <div>
          <h2 className="font-medium text-white">Recent activity</h2>
          <p className="mt-1 text-sm text-gray-400">Meaningful results across scans, verification, and investigations</p>
        </div>
        <Link href="/timeline" className={`text-xs text-blue-300 hover:text-blue-200 ${FOCUS_RING}`}>Full timeline</Link>
      </div>
      <div className="divide-y divide-gray-800">
        {loading ? Array.from({ length: 4 }).map((_, index) => <Skeleton key={index} className="m-4 h-10" />)
          : events.length ? events.map((event) => {
            const href = activityHref(event)
            const body = (
              <>
                <span className={`mt-0.5 h-2 w-2 flex-none rounded-full ${activityTone(event.status)}`} />
                <span className="min-w-0 flex-1">
                  <span className="block text-sm font-medium text-gray-200">{boundedDisplayText(activityTitle(event), 96)}</span>
                  <span className="block truncate text-xs text-gray-500">{boundedDisplayText(event.operator_message || event.target_url || event.kind.replace(/_/g, ' '), 160)}</span>
                </span>
                <span className="flex-none text-xs text-gray-600">{event.created_at ? formatDate(event.created_at) : ''}</span>
              </>
            )
            return href ? (
              <Link key={event.event_id} href={href} className={`flex items-start gap-3 p-4 hover:bg-gray-800/40 ${FOCUS_RING} focus-visible:ring-inset`}>{body}</Link>
            ) : <div key={event.event_id} className="flex items-start gap-3 p-4">{body}</div>
          }) : <p className="p-5 text-sm text-gray-500">{outOfScope ? 'No activity in this scope. Activity for the other cohorts shows under All cohorts.' : 'No meaningful activity has been recorded yet.'}</p>}
      </div>
    </Card>
  )
}

function shortHost(url?: string | null): string {
  if (!url) return 'Unknown target'
  try { return boundedDisplayText(new URL(url).host, 96) } catch { return boundedDisplayText(url, 96) }
}

function friendlyScanType(scan: Scan): string {
  if (isDiscoveryRun(scan)) return 'Discovery run'
  const value = String(scan.run_kind || scan.scan_type || 'scan').replace(/_/g, ' ')
  return value
    .replace(/\b\w/g, (character) => character.toUpperCase())
    .replace(/\bDast\b/g, 'DAST')
    .replace(/\bAi\b/g, 'AI')
}

function isMeaningfulActivity(event: TimelineEvent): boolean {
  const key = `${event.kind} ${event.command || ''} ${event.action_name || ''}`.toLowerCase()
  return ['failed', 'blocked', 'approval_required'].includes(event.status)
    || key.includes('scan')
    || key.includes('finding.retest')
    || key.includes('experiment.workflow')
    || key.includes('evidence')
    || key.includes('refuter')
    || key.includes('research.episode')
}

function activityHref(event: TimelineEvent): string | null {
  if (event.next_action?.startsWith('/') && !event.next_action.startsWith('/campaigns/')) return event.next_action
  if (event.scan_id) return `/scans/${event.scan_id}`
  const campaignId = event.campaign_id || event.mission_campaign_id
  if (campaignId) return `/campaigns/${campaignId}`
  if (event.finding_ids?.length === 1) return `/findings/${event.finding_ids[0]}`
  return null
}

function activityTitle(event: TimelineEvent): string {
  const raw = event.action_name || event.command || event.kind
  if (raw === 'scan.submit') {
    return ({ accepted: 'Scan accepted for queueing', queued: 'Scan queued', running: 'Scan running', completed: 'Scan completed', failed: 'Scan failed', cancelled: 'Scan cancelled', blocked: 'Scan blocked' } as Record<string, string>)[event.status] || 'Scan submission'
  }
  const labels: Record<string, string> = {
    'Experiment.workflow': 'Autonomous test completed',
    'Research.episode': 'Investigation update',
    'Finding.retest': 'Finding verification',
    'Scan.result': 'Scan reviewed',
    evidence_bound: 'Evidence recorded',
    evidence_instance: 'Evidence recorded',
  }
  return labels[raw] || raw.replace(/_/g, ' ').replace(/^./, (character) => character.toUpperCase())
}

function activityTone(status: string): string {
  if (['failed', 'blocked', 'rejected'].includes(status)) return 'bg-red-400'
  if (['completed', 'accepted', 'verified'].includes(status)) return 'bg-emerald-400'
  if (['active', 'running', 'dispatching'].includes(status)) return 'bg-blue-400'
  return 'bg-amber-400'
}
