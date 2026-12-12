'use client'
import { featureEnabled } from '@/lib/workspaceCapabilities'
import { RecordDeletionDialog } from '@/components/lifecycle/DeleteRecordsButton'
import { previewRecordDeletion, type DeletionPreview } from '@/lib/dataLifecycle'

import { useEffect, useMemo, useState, useRef, Suspense } from 'react'
import { ArrowDown, ArrowUp, ArrowUpDown } from 'lucide-react'
import Link from '@/components/WorkspaceLink'
import { getFindings, getFindingGroupsPage, getDomains, bulkUpdateFindings, getFindingResearchProvenance, type Finding, type FindingsSort } from '@/lib/api'
import { isAbortError } from '@/lib/fetchLayer.mjs'
import { useUrlFilters } from '@/lib/useUrlFilters'
import { detailUrlWithReturn } from '@/lib/detailReturnUrl'
import { STALE_AFTER_DAYS } from '@/lib/findingFreshness'
import {
  effectiveStatusView,
  findingCountSummary,
  groupFindings,
  groupedCountSummary,
  groupsFromServer,
  statusViewParam,
  type FindingGroup,
  type StatusView,
} from '@/lib/findingGroups'
import { FindingGroupRow } from '@/components/findings/list/FindingGroupRow'
import {
  FINDING_STATUSES,
  FINDING_STATUS_LABELS,
  CLEANUP_AGE_OPTIONS,
  type FindingSourceType,
  type FindingStatus,
  type SortOption,
  type SortOrder,
} from '@/lib/constants'
import { cn } from '@/lib/cn'
import {
  Button,
  Card,
  EmptyState,
  ErrorState,
  Field,
  PageHeader,
  Select,
  TableSkeleton,
  useToast,
  buttonClasses,
} from '@/components/ui'
import { BadgeLegendModal } from './BadgeLegendModal'
import { FindingRow } from './FindingRow'
import { FindingsToolbar, type FreshnessView } from './FindingsToolbar'
import { TriageDock } from './TriageDock'
import { useCan } from '@/lib/useSessionCapabilities'
import { triageOutcomeMessage } from './triage'

const PAGE_SIZE = 50
const CANDIDATE_WINDOW = 10_000
// An engine that groups findings itself (GET /findings?group_by=issue) groups every match and
// pages whole groups. On an older engine the browser groups one loaded page: it needs the whole
// result set on that page, or a group would be cut between pages. 500 is the legacy list's
// ceiling; a larger set is paged and the count line says groups cover the loaded rows only.
const GROUP_PAGE_SIZE = 50
const GROUPED_PAGE_SIZE = 500
const SEARCH_DEBOUNCE_MS = 300

const STATUS_VIEW_NOUNS: Record<StatusView, string> = {
  active: 'open',
  resolved: 'resolved',
  false_positive: 'false positive',
  accepted_risk: 'accepted-risk',
  all: '',
}

interface FindingsFilters {
  [key: string]: string | number | undefined
  severity?: string
  proof_state?: string
  status?: string
  source_type?: string
  domain?: string
  scan_id?: string
  target_id?: string
  ai_target_id?: string
  device_target_id?: string
  driven_by?: string
  research_campaign_id?: string
  hunt_id?: string
  include_candidates?: string
  search?: string
  last_seen?: number
  freshness?: string
  first_seen_within?: number
  resolved_within?: number
  verification_verdict?: string
  verification_mode?: string
  verified_only?: string
  include_archived_targets?: string
  cohort?: string
  sort_by?: string
  sort_order?: string
  page?: number
  group?: string
}

type FindingSourceTypeFilter = 'dast' | 'device' | 'ai' | 'ai_gate' | 'ai_session' | 'deep_hunt' | 'autonomous' | 'model_intake' | 'asm' | 'manual'

function getFindingSourceType(finding: Finding): FindingSourceType {
  if (finding.source === 'device') {
    return 'Device'
  }
  if (finding.source === 'model_intake' || finding.tool === 'model_intake') {
    return 'Model Intake'
  }
  if (finding.source === 'ai_gate' || finding.ai_target_id) {
    return 'AI Gate'
  }
  if (finding.source === 'ai_session') {
    return 'Interactive'
  }
  if (finding.source === 'deep_hunt' || finding.source === 'autonomous' || finding.tool === 'autonomous_workflow' || getFindingResearchProvenance(finding)) {
    return 'Hunt'
  }
  if (finding.source === 'asm') {
    return 'ASM'
  }
  if (finding.source === 'manual') {
    return 'Manual'
  }
  return 'DAST'
}

function DeepLinkFilterChip({ label, onClear }: { label: string; onClear: () => void }) {
  return (
    <button
      type="button"
      onClick={onClear}
      aria-label={`Remove filter: ${label}`}
      className="inline-flex items-center gap-1.5 rounded-lg border border-blue-500/30 bg-blue-500/10 px-2.5 py-1 text-xs text-blue-300 hover:bg-blue-500/20 focus:outline-hidden focus-visible:ring-2 focus-visible:ring-blue-500"
    >
      <span className="max-w-64 truncate">{label}</span>
      <span aria-hidden="true">×</span>
    </button>
  )
}

const FINDINGS_FILTER_DEFAULTS: Partial<FindingsFilters> = { sort_by: 'severity', sort_order: 'desc', page: 1 }

const GROUP_CURSORS_KEY = 'shakerscan.findings.groupCursors'

type GroupPageCache = { key: string; cursors: (string | null)[]; groups: number; findings: number }

function readGroupPageCache(): GroupPageCache {
  if (typeof window === 'undefined') return { key: '', cursors: [null], groups: 0, findings: 0 }
  try {
    const raw = window.sessionStorage.getItem(GROUP_CURSORS_KEY)
    if (!raw) return { key: '', cursors: [null], groups: 0, findings: 0 }
    const parsed = JSON.parse(raw)
    if (parsed && typeof parsed.key === 'string' && Array.isArray(parsed.cursors)) {
      return {
        key: parsed.key,
        cursors: parsed.cursors,
        groups: Number(parsed.groups || 0),
        findings: Number(parsed.findings || 0),
      }
    }
  } catch { /* ignore storage errors */ }
  return { key: '', cursors: [null], groups: 0, findings: 0 }
}

function writeGroupPageCache(cache: GroupPageCache) {
  if (typeof window === 'undefined') return
  try {
    window.sessionStorage.setItem(GROUP_CURSORS_KEY, JSON.stringify(cache))
  } catch { /* ignore storage errors */ }
}

function FindingsContent() {
  const { filters, setFilter, setFilters } = useUrlFilters<FindingsFilters>({
    defaults: FINDINGS_FILTER_DEFAULTS,
  })
  const toast = useToast()

  const [findings, setFindings] = useState<Finding[]>([])
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [loadError, setLoadError] = useState(false)
  const hasLoadedRef = useRef(false)
  const fetchSeqRef = useRef(0)
  const abortRef = useRef<AbortController | null>(null)
  const [domains, setDomains] = useState<string[]>([])
  const [total, setTotal] = useState(0)
  // Groups the engine formed over every match (null: the browser groups the loaded rows).
  const [serverGroups, setServerGroups] = useState<FindingGroup<Finding>[] | null>(null)
  const [groupTotal, setGroupTotal] = useState(0)
  // Cursors of the group pages reached so far, persisted in sessionStorage so Back from a finding
  // detail view restores Page 2+ instead of resetting to Page 1.
  const groupPages = useRef<GroupPageCache>(readGroupPageCache())
  const [hiddenOlder, setHiddenOlder] = useState(0)
  const [searchInput, setSearchInput] = useState<string>(filters.search || '')
  const searchTimeout = useRef<NodeJS.Timeout | null>(null)
  const [legendOpen, setLegendOpen] = useState(false)
  const [showCleanup, setShowCleanup] = useState(false)
  const [cleanupDays, setCleanupDays] = useState(90)
  const [cleanupStatus, setCleanupStatus] = useState('')
  const [cleanupDomain, setCleanupDomain] = useState('')
  const [cleanupPreview, setCleanupPreview] = useState<DeletionPreview | null>(null)
  const [cleanupLoading, setCleanupLoading] = useState(false)
  // A cleanup preview is bound to the exact filters it was requested with; a late response for
  // stale filters must never replace the current one (the filter onChange handlers clear it too).
  const cleanupFilterKey = JSON.stringify({ cleanupDays, cleanupStatus, cleanupDomain })
  const latestCleanupKey = useRef(cleanupFilterKey)
  latestCleanupKey.current = cleanupFilterKey
  const [cleanupConfirmOpen, setCleanupConfirmOpen] = useState(false)

  // Selection is local state, not URL state: it serves triage first and never survives a refetch.
  const [selecting, setSelecting] = useState(false)
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set())
  const [triageBusy, setTriageBusy] = useState(false)
  const [deletePreview, setDeletePreview] = useState<DeletionPreview | null>(null)
  const [deleteBusy, setDeleteBusy] = useState(false)
  const deleteRequestKey = useRef<string | null>(null)
  const selectButtonRef = useRef<HTMLButtonElement>(null)

  // Record deletion is an admin-only lifecycle action, never a front-line triage control.
  // Same double gate as Advanced cleanup; the dock renders no menu at all when it is off.
  const canTriage = useCan('findings.triage')
  const mayDeleteRecords = useCan('records.delete')
  const canDeleteRecords = featureEnabled('record_deletion') && featureEnabled('engine_admin') && mayDeleteRecords

  const severityFilter = filters.severity || ''
  const sourceTypeFilter = filters.source_type || ''
  const domainFilter = filters.domain || ''
  const scanIdFilter = filters.scan_id || ''
  const targetIdFilter = filters.target_id || ''
  const aiTargetIdFilter = filters.ai_target_id || ''
  const deviceTargetIdFilter = filters.device_target_id || ''
  const drivenByFilter = filters.driven_by || ''
  const researchCampaignFilter = filters.research_campaign_id || ''
  const huntIdFilter = filters.hunt_id || ''
  const includeCandidates = Boolean(huntIdFilter && filters.include_candidates === 'true')
  const searchQuery = filters.search || ''
  const lastSeenFilter = filters.last_seen ? Number(filters.last_seen) : 0
  // Current / Stale / All. Every open finding by default, severity first: a window of what a
  // recent scan observed hid older open findings, proven criticals among them, behind a count.
  // "Seen in N days" stays one press away and says how many older ones it leaves out. An
  // explicit Last seen choice is more specific, so it wins.
  const freshnessFilter = (lastSeenFilter ? 'all' : (filters.freshness || 'all')) as FreshnessView
  // Open work by default. A scan's or a Hunt run's findings are that run's evidence, so those
  // views default to every status (freshness above does the same for a scan).
  const evidenceScoped = Boolean(scanIdFilter || researchCampaignFilter || huntIdFilter)
  const statusView = effectiveStatusView(filters.status, evidenceScoped)
  const statusFilter = statusView === 'all' ? '' : statusView
  const sortBy = (filters.sort_by || 'severity') as SortOption
  const sortOrder = (filters.sort_order || 'desc') as SortOrder
  const grouped = filters.group !== 'off' && !includeCandidates
  // Priority sort runs on the flat /findings endpoint (list/v1 group_by=issue uses severity/seen/cvss keysets).
  const effectiveGrouped = grouped && sortBy !== 'priority'
  const pageSize = effectiveGrouped ? GROUPED_PAGE_SIZE : PAGE_SIZE
  const firstSeenWithinFilter = filters.first_seen_within ? Number(filters.first_seen_within) : 0
  const resolvedWithinFilter = filters.resolved_within ? Number(filters.resolved_within) : 0
  const verificationVerdictFilter = filters.verification_verdict || ''
  const verificationModeFilter = filters.verification_mode || ''
  const verifiedOnlyFilter = filters.verified_only === 'true'
  const includeArchivedTargets = filters.include_archived_targets === 'true'
  const cohortFilter = filters.cohort || ''
  const proofFilter = (filters.proof_state || '').split(',')
    .map(value => value.trim().toLowerCase()).filter(Boolean).join(',')
  // Page is 1-based in URL (page=1 is first page)
  // Only the merged candidate query has a bounded offset window. Filters that
  // exclude candidates still use ordinary findings pagination.
  const candidateWindow = includeCandidates
    && (!sourceTypeFilter || sourceTypeFilter === 'deep_hunt')
    && (!statusFilter || statusFilter === 'active')
    && !(scanIdFilter || aiTargetIdFilter || deviceTargetIdFilter || verificationVerdictFilter
      || verificationModeFilter || verifiedOnlyFilter || drivenByFilter === 'autonomous_research'
      || researchCampaignFilter || resolvedWithinFilter)
    && (!proofFilter || proofFilter.split(',').includes('suspected'))
  const requestedPage = Math.max(1, filters.page || 1)
  const rawPage = candidateWindow ? Math.min(requestedPage, CANDIDATE_WINDOW / PAGE_SIZE) : requestedPage
  useEffect(() => {
    if (requestedPage !== rawPage) setFilter('page', rawPage)
  }, [requestedPage, rawPage, setFilter])

  const hasActiveFilters = Boolean(
    severityFilter || proofFilter || (statusView !== 'all' && statusView !== 'active') || sourceTypeFilter || domainFilter ||
    scanIdFilter || targetIdFilter || aiTargetIdFilter || deviceTargetIdFilter || drivenByFilter || researchCampaignFilter || huntIdFilter ||
    searchQuery || lastSeenFilter || freshnessFilter !== 'all' ||
    firstSeenWithinFilter || resolvedWithinFilter ||
    verificationVerdictFilter || verificationModeFilter || verifiedOnlyFilter || includeArchivedTargets || cohortFilter
  )

  useEffect(() => {
    getDomains().then(data => setDomains(data.domains || [])).catch(() => {})
  }, [])

  // Sync searchInput with URL when filters change externally (e.g., browser back)
  useEffect(() => {
    setSearchInput(searchQuery)
  }, [searchQuery])

  // Debounce search input → URL update
  useEffect(() => {
    if (searchTimeout.current) {
      clearTimeout(searchTimeout.current)
    }
    searchTimeout.current = setTimeout(() => {
      if (searchInput !== searchQuery) {
        setFilter('search', searchInput || undefined)
      }
    }, SEARCH_DEBOUNCE_MS)
    return () => {
      if (searchTimeout.current) {
        clearTimeout(searchTimeout.current)
      }
    }
  }, [searchInput, searchQuery, setFilter])

  useEffect(() => {
    const controller = new AbortController()
    abortRef.current?.abort()
    abortRef.current = controller
    void fetchFindings(controller.signal)
    return () => {
      controller.abort()
    }
  }, [severityFilter, statusFilter, sourceTypeFilter, domainFilter, scanIdFilter, targetIdFilter, aiTargetIdFilter, deviceTargetIdFilter, drivenByFilter, researchCampaignFilter, huntIdFilter, includeCandidates, searchQuery, lastSeenFilter, firstSeenWithinFilter, resolvedWithinFilter, verificationVerdictFilter, verificationModeFilter, verifiedOnlyFilter, includeArchivedTargets, cohortFilter, proofFilter, freshnessFilter, rawPage, sortBy, sortOrder, pageSize])

  async function fetchFindings(signal?: AbortSignal, options?: { invalidateGroupCache?: boolean }) {
    const seq = ++fetchSeqRef.current
    if (hasLoadedRef.current) setRefreshing(true)
    try {
      // One set of filters for the list and for the count of what its freshness window hides.
      const scope: NonNullable<Parameters<typeof getFindings>[0]> = {
        severity: severityFilter || undefined,
        proof_state: proofFilter || undefined,
        status: statusFilter || undefined,
        source_type: sourceTypeFilter ? (sourceTypeFilter as FindingSourceTypeFilter) : undefined,
        root_domain: domainFilter || undefined,
        scan_id: scanIdFilter || undefined,
        hunt_id: huntIdFilter || undefined,
        include_candidates: includeCandidates || undefined,
        target_id: targetIdFilter || undefined,
        ai_target_id: aiTargetIdFilter || undefined,
        device_target_id: deviceTargetIdFilter || undefined,
        search: searchQuery || undefined,
        seen_within_days: lastSeenFilter
          || (freshnessFilter === 'current' ? STALE_AFTER_DAYS : undefined),
        not_seen_within_days: freshnessFilter === 'stale' ? STALE_AFTER_DAYS : undefined,
        first_seen_within_days: firstSeenWithinFilter || undefined,
        resolved_within_days: resolvedWithinFilter || undefined,
        verification_verdict: verificationVerdictFilter ? (verificationVerdictFilter as 'exploited' | 'likely_vulnerable' | 'blocked_by_security' | 'out_of_scope_internal' | 'false_positive' | 'likely_fixed' | 'inconclusive' | 'error') : undefined,
        verification_mode: verificationModeFilter ? (verificationModeFilter as 'deterministic' | 'ai_driven') : undefined,
        verified_only: verifiedOnlyFilter || undefined,
        include_archived_targets: includeArchivedTargets || undefined,
        cohort: cohortFilter || undefined,
        driven_by: drivenByFilter === 'autonomous_research' ? 'autonomous_research' : undefined,
        research_campaign_id: researchCampaignFilter || undefined,
      }
      const hiddenOlderPromise = countHiddenOlder(scope, seq, signal, Boolean(options?.invalidateGroupCache))
      if (effectiveGrouped) {
        const sort = `${sortOrder === 'desc' ? '-' : ''}${sortBy}` as FindingsSort
        const pagesKey = JSON.stringify([scope, sort])
        if (options?.invalidateGroupCache || groupPages.current.key !== pagesKey) {
          groupPages.current = { key: pagesKey, cursors: [null], groups: 0, findings: 0 }
          writeGroupPageCache(groupPages.current)
        }
        const cursor = groupPages.current.cursors[rawPage - 1]
        // Group pages are reached in order; a page number without its cursor starts again.
        if (cursor === undefined) {
          setFilter('page', undefined)
          return
        }
        let result
        try {
          result = await getFindingGroupsPage(scope, { limit: GROUP_PAGE_SIZE, cursor, sort }, signal)
        } catch (groupErr) {
          if (signal?.aborted || isAbortError(groupErr) || seq !== fetchSeqRef.current) return
          // A persisted sessionStorage cursor can be rejected after an upgrade or restart:
          // clear the stale cursor cache and reset to page 1 instead of getting stuck.
          if (cursor && rawPage > 1) {
            groupPages.current = { key: pagesKey, cursors: [null], groups: 0, findings: 0 }
            writeGroupPageCache(groupPages.current)
            setFilter('page', undefined)
            return
          }
          throw groupErr
        }
        if (signal?.aborted || seq !== fetchSeqRef.current) return
        if (result) {
          const pages = groupPages.current
          if (result.next_cursor) pages.cursors[rawPage] = result.next_cursor
          if (result.total !== undefined) {
            pages.groups = result.total
            pages.findings = result.findings_total ?? 0
          }
          writeGroupPageCache(pages)
          const groups = groupsFromServer(result.groups)
          // If bulk triage emptied page 2+, redirect back to page 1 so counts & rows stay consistent.
          if (groups.length === 0 && rawPage > 1) {
            groupPages.current = { key: pagesKey, cursors: [null], groups: 0, findings: 0 }
            writeGroupPageCache(groupPages.current)
            setFilter('page', undefined)
            return
          }
          setServerGroups(groups)
          setGroupTotal(pages.groups)
          setFindings(groups.flatMap((group) => group.members))
          setTotal(pages.findings)
          await hiddenOlderPromise
          if (signal?.aborted || seq !== fetchSeqRef.current) return
          setLoadError(false)
          hasLoadedRef.current = true
          setLoading(false)
          setRefreshing(false)
          return
        }
      }
      setServerGroups(null)
      const data = await getFindings({
        ...scope,
        sort_by: sortBy,
        sort_order: sortOrder,
        limit: pageSize,
        offset: (rawPage - 1) * pageSize
      }, signal)
      if (signal?.aborted || seq !== fetchSeqRef.current) return
      const fetchedTotal = data.total || 0
      const maxPage = Math.max(1, Math.ceil(fetchedTotal / pageSize))

      // If page is out of range and there are results, redirect to last valid page
      if (rawPage > maxPage && fetchedTotal > 0) {
        // Don't update state - keep loading while redirecting
        setFilter('page', maxPage > 1 ? maxPage : undefined)
        return
      }

      setFindings(data.findings || [])
      setTotal(fetchedTotal)
      await hiddenOlderPromise
      if (signal?.aborted || seq !== fetchSeqRef.current) return
      setLoadError(false)
      hasLoadedRef.current = true
      setLoading(false)
      setRefreshing(false)
    } catch (err) {
      if (signal?.aborted || isAbortError(err) || seq !== fetchSeqRef.current) return
      console.error('Failed to fetch findings:', err)
      if (hasLoadedRef.current) {
        // Keep existing data on background refresh failures
        toast.error('Failed to refresh findings')
      } else {
        setLoadError(true)
      }
      setLoading(false)
      setRefreshing(false)
    }
  }

  const hiddenOlderKeyRef = useRef<string>('')

  // Count what the Current view excludes, so the page can say so rather than quietly showing a
  // shorter list. Keyed on filter scope so pagination clicks do not re-run the COUNT(*).
  async function countHiddenOlder(scope: NonNullable<Parameters<typeof getFindings>[0]>, seq: number, signal?: AbortSignal, force?: boolean) {
    if (freshnessFilter !== 'current') {
      hiddenOlderKeyRef.current = ''
      if (seq === fetchSeqRef.current) setHiddenOlder(0)
      return
    }
    const scopeKey = JSON.stringify(scope)
    if (!force && hiddenOlderKeyRef.current === scopeKey) return
    try {
      const older = await getFindings({
        ...scope,
        seen_within_days: undefined,
        not_seen_within_days: STALE_AFTER_DAYS,
        limit: 1,
        offset: 0,
      }, signal)
      if (!signal?.aborted && seq === fetchSeqRef.current) {
        hiddenOlderKeyRef.current = scopeKey
        setHiddenOlder(Number(older?.total || 0))
      }
    } catch (err) {
      if (!signal?.aborted && !isAbortError(err) && seq === fetchSeqRef.current) setHiddenOlder(0)
    }
  }

  async function handleCleanupPreview() {
    const requestedKey = cleanupFilterKey
    setCleanupLoading(true)
    try {
      const result = await previewRecordDeletion({
        kind: 'findings',
        older_than_days: cleanupDays,
        status: cleanupStatus || undefined,
        root_domain: cleanupDomain || undefined,
      })
      // Ignore a late preview if the filters changed while it was pending.
      if (latestCleanupKey.current === requestedKey) setCleanupPreview(result)
    } catch (err) {
      if (latestCleanupKey.current === requestedKey) {
        console.error('Cleanup preview failed:', err)
        toast.error(err instanceof Error ? err.message : 'Failed to preview cleanup')
      }
    } finally {
      setCleanupLoading(false)
    }
  }

  // A fresh result set invalidates any selection made against the old one.
  useEffect(() => { setSelectedIds(new Set()) }, [findings])

  // A deletion preview is only valid for the exact selection it was requested with.
  const selectedKey = [...selectedIds].sort().join(',')
  useEffect(() => {
    if (deleteRequestKey.current !== null && deleteRequestKey.current !== selectedKey) {
      deleteRequestKey.current = null
      setDeletePreview(null)
    }
  }, [selectedKey])

  const selectableFindings = findings.filter((finding) => !finding.is_candidate)
  const allOnPageSelected = selectableFindings.length > 0 && selectableFindings.every((finding) => selectedIds.has(finding.id))

  // The dock unmounts with the selection, so focus returns to the control that started it.
  function clearSelection() {
    setSelectedIds(new Set())
    selectButtonRef.current?.focus()
  }

  function toggleSelecting() {
    if (selecting) {
      setSelecting(false)
      setSelectedIds(new Set())
    } else {
      setSelecting(true)
    }
  }

  function toggleFinding(id: string, checked: boolean) {
    setSelectedIds((current) => {
      const next = new Set(current)
      if (checked) next.add(id); else next.delete(id)
      return next
    })
  }

  async function handleBulkTriage(status: FindingStatus) {
    const ids = [...selectedIds]
    if (!ids.length || triageBusy) return
    setTriageBusy(true)
    try {
      const result = await bulkUpdateFindings(ids, status)
      toast.success(triageOutcomeMessage(result.updated, status, result.not_found))
      clearSelection()
      await fetchFindings(undefined, { invalidateGroupCache: true })
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to update findings')
    } finally {
      setTriageBusy(false)
    }
  }

  async function handleDeleteSelected() {
    const ids = [...selectedIds]
    if (!ids.length || deleteBusy) return
    const requestedKey = [...ids].sort().join(',')
    deleteRequestKey.current = requestedKey
    setDeleteBusy(true)
    try {
      const preview = await previewRecordDeletion({ kind: 'findings', finding_ids: ids })
      // Ignore a late preview if the selection changed while it was pending.
      if (deleteRequestKey.current === requestedKey) setDeletePreview(preview)
    } catch (err) {
      if (deleteRequestKey.current === requestedKey) {
        toast.error(err instanceof Error ? err.message : 'Could not preview deletion')
      }
    } finally {
      setDeleteBusy(false)
    }
  }

  // Server groups page by group; every other view pages by finding.
  const serverGrouped = effectiveGrouped && serverGroups !== null
  const pageUnit = serverGrouped ? GROUP_PAGE_SIZE : pageSize
  const pagedCount = serverGrouped ? groupTotal : candidateWindow ? Math.min(total, CANDIDATE_WINDOW) : total
  const totalPages = Math.ceil(pagedCount / pageUnit)

  // Clamp page to valid range for display
  const page = Math.min(rawPage, Math.max(1, totalPages))

  // Build detail URL with return params to preserve filter context
  const buildDetailUrl = (finding: Finding) => {
    if (finding.is_candidate) return '/findings/candidates'
    return detailUrlWithReturn(`/findings/${finding.id}`, filters, FINDINGS_FILTER_DEFAULTS)
  }

  const PaginationControls = () => (
    totalPages > 1 ? (
      <div className="flex items-center gap-2">
        <Button
          variant="secondary"
          size="sm"
          onClick={() => setFilter('page', page > 1 ? page - 1 : undefined)}
          disabled={page <= 1}
        >
          Previous
        </Button>
        <span className="px-1 text-sm text-gray-400 tabular-nums">
          Page {page} of {totalPages}
        </span>
        <Button
          variant="secondary"
          size="sm"
          onClick={() => setFilter('page', page + 1)}
          disabled={page >= totalPages}
        >
          Next
        </Button>
      </div>
    ) : null
  )

  const rangeStart = (page - 1) * pageUnit + 1
  const rangeEnd = Math.min(page * pageUnit, pagedCount)
  const dockVisible = selectedIds.size > 0
  const groups = useMemo(
    () => (effectiveGrouped ? (serverGroups ?? groupFindings(findings)) : []),
    [effectiveGrouped, serverGroups, findings],
  )
  const countSummary = serverGrouped
    ? groupedCountSummary({
      findings: total,
      groups: groupTotal,
      start: rangeStart,
      shown: groups.length,
      statusLabel: STATUS_VIEW_NOUNS[statusView],
    })
    : findingCountSummary({
      total,
      loaded: findings.length,
      offset: (page - 1) * pageSize,
      groups: effectiveGrouped ? groups.length : null,
      statusLabel: STATUS_VIEW_NOUNS[statusView],
    })
  function setStatusView(view: StatusView) {
    setFilters({ status: statusViewParam(view, evidenceScoped), page: undefined })
  }

  function setFreshnessView(view: FreshnessView) {
    setFilters({ freshness: view === 'all' ? undefined : view, last_seen: undefined, page: undefined })
  }

  function toggleColumnSort(column: SortOption) {
    if (sortBy === column) {
      setFilters({ sort_by: column, sort_order: sortOrder === 'desc' ? 'asc' : 'desc' })
    } else {
      setFilters({ sort_by: column, sort_order: 'desc' })
    }
  }

  function clearAllFilters() {
    setSearchInput('')
    setFilters({
      severity: undefined,
      proof_state: undefined,
      status: undefined,
      source_type: undefined,
      domain: undefined,
      scan_id: undefined,
      target_id: undefined,
      ai_target_id: undefined,
      device_target_id: undefined,
      driven_by: undefined,
      research_campaign_id: undefined,
      hunt_id: undefined,
      include_candidates: undefined,
      search: undefined,
      last_seen: undefined,
      freshness: undefined,
      first_seen_within: undefined,
      resolved_within: undefined,
      verification_verdict: undefined,
      verification_mode: undefined,
      verified_only: undefined,
      include_archived_targets: undefined,
      cohort: undefined,
      page: undefined,
    })
  }

  function toggleFindings(ids: string[], checked: boolean) {
    setSelectedIds((current) => {
      const next = new Set(current)
      for (const id of ids) {
        if (checked) next.add(id); else next.delete(id)
      }
      return next
    })
  }

  return (
    <div className={cn('space-y-5', dockVisible && 'pb-40 sm:pb-28')}>
      <PageHeader
        title="Findings"
        description={
          <>
            Vulnerability findings across all scans
            {scanIdFilter && <span className="text-blue-400"> (filtered by scan)</span>}
            {targetIdFilter && <span className="text-blue-400"> (filtered by target)</span>}
            {deviceTargetIdFilter && <span className="text-blue-400"> (filtered by device)</span>}
          </>
        }
        actions={
          <>
            <Link href="/findings/candidates" className={buttonClasses('secondary')}>
              Investigation candidates
            </Link>
            {canDeleteRecords && <Button variant="secondary" onClick={() => { setShowCleanup(!showCleanup); setCleanupPreview(null) }}>
              Advanced cleanup
            </Button>}
          </>
        }
      />

      {/* Cleanup Panel (admin-only age-based deletion, previewed and approved) */}
      {canDeleteRecords && showCleanup && (
        <Card className="space-y-4 p-4">
          <div>
            <h3 className="text-sm font-medium text-white">Clean up old findings</h3>
            <p className="mt-1 text-xs text-gray-500">Permanently deletes finding records not seen within the chosen window. Always previewed and approved first.</p>
          </div>
          <div className="flex flex-wrap items-end gap-4">
            <Field label="Not seen in">
              <Select fullWidth={false} value={cleanupDays} onChange={(e) => { setCleanupDays(Number(e.target.value)); setCleanupPreview(null) }}>
                {CLEANUP_AGE_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>{opt.label}</option>
                ))}
              </Select>
            </Field>
            <Field label="Status (optional)">
              <Select fullWidth={false} value={cleanupStatus} onChange={(e) => { setCleanupStatus(e.target.value); setCleanupPreview(null) }}>
                <option value="">Any status</option>
                {FINDING_STATUSES.map((s) => (
                  <option key={s} value={s}>{FINDING_STATUS_LABELS[s]}</option>
                ))}
              </Select>
            </Field>
            {domains.length > 0 && (
              <Field label="Domain (optional)">
                <Select fullWidth={false} value={cleanupDomain} onChange={(e) => { setCleanupDomain(e.target.value); setCleanupPreview(null) }}>
                  <option value="">All domains</option>
                  {domains.map((d) => (
                    <option key={d} value={d}>{d}</option>
                  ))}
                </Select>
              </Field>
            )}
            <Button onClick={handleCleanupPreview} loading={cleanupLoading}>
              {cleanupLoading ? 'Checking…' : 'Preview'}
            </Button>
            {cleanupPreview !== null && (
              <>
                <span className="text-sm text-gray-400 tabular-nums">
                  {cleanupPreview.would_delete === 0
                    ? 'No findings match'
                    : `${cleanupPreview.would_delete} finding${cleanupPreview.would_delete !== 1 ? 's' : ''} will be deleted`}
                </span>
                {cleanupPreview.would_delete > 0 && (
                  <Button variant="danger" onClick={() => setCleanupConfirmOpen(true)} disabled={cleanupLoading}>
                    Delete
                  </Button>
                )}
              </>
            )}
          </div>
        </Card>
      )}

      <RecordDeletionDialog preview={cleanupConfirmOpen ? cleanupPreview : null} subject="findings"
        onClose={() => setCleanupConfirmOpen(false)} onDeleted={() => {
          setShowCleanup(false); setCleanupPreview(null); void fetchFindings(undefined, { invalidateGroupCache: true })
        }} />

      <FindingsToolbar
        searchInput={searchInput}
        onSearchInputChange={setSearchInput}
        values={{
          status: statusView,
          freshness: freshnessFilter,
          freshnessExplicit: Boolean(filters.freshness),
          severity: severityFilter,
          proofState: proofFilter,
          sourceType: sourceTypeFilter,
          domain: domainFilter,
          lastSeen: lastSeenFilter,
          verificationVerdict: verificationVerdictFilter,
          verificationMode: verificationModeFilter,
          verifiedOnly: verifiedOnlyFilter,
          includeArchivedTargets,
          sortBy,
          sortOrder,
        }}
        setFilter={setFilter}
        setFilters={setFilters}
        onStatusChange={setStatusView}
        onFreshnessChange={setFreshnessView}
        domains={domains}
      />

      {/* Deep-link filters (arrive via links from scans/targets/exposure and
          have no visible control above) — surface each as a removable chip so
          the active scope is obvious and individually clearable. */}
      {(scanIdFilter || targetIdFilter || aiTargetIdFilter || deviceTargetIdFilter || researchCampaignFilter || huntIdFilter || cohortFilter || firstSeenWithinFilter > 0 || resolvedWithinFilter > 0) && (
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs text-gray-500">Filtered by:</span>
          {cohortFilter && (
            <DeepLinkFilterChip label={`Cohort: ${cohortFilter}`} onClear={() => setFilter('cohort', undefined)} />
          )}
          {scanIdFilter && (
            <DeepLinkFilterChip label={`Scan ${scanIdFilter.slice(0, 8)}…`} onClear={() => setFilter('scan_id', undefined)} />
          )}
          {researchCampaignFilter && (
            <DeepLinkFilterChip label={`Hunt run ${researchCampaignFilter.slice(0, 8)}…`} onClear={() => setFilter('research_campaign_id', undefined)} />
          )}
          {huntIdFilter && (
            <DeepLinkFilterChip label={`Hunt ${huntIdFilter.slice(0, 8)}…`}
              onClear={() => setFilters({ hunt_id: undefined, include_candidates: undefined, page: undefined })} />
          )}
          {targetIdFilter && (
            <DeepLinkFilterChip
              label={`Target: ${findings[0]?.target_name || findings[0]?.target_url || `${targetIdFilter.slice(0, 8)}…`}`}
              onClear={() => setFilter('target_id', undefined)}
            />
          )}
          {aiTargetIdFilter && (
            <DeepLinkFilterChip
              label={`AI target: ${findings[0]?.ai_target_name || `${aiTargetIdFilter.slice(0, 8)}…`}`}
              onClear={() => setFilter('ai_target_id', undefined)}
            />
          )}
          {deviceTargetIdFilter && (
            <DeepLinkFilterChip
              label={`Device: ${findings[0]?.target_name || findings[0]?.target_url || `${deviceTargetIdFilter.slice(0, 8)}…`}`}
              onClear={() => setFilter('device_target_id', undefined)}
            />
          )}
          {firstSeenWithinFilter > 0 && (
            <DeepLinkFilterChip label={`First seen ≤ ${firstSeenWithinFilter}d`} onClear={() => setFilter('first_seen_within', undefined)} />
          )}
          {resolvedWithinFilter > 0 && (
            <DeepLinkFilterChip label={`Resolved ≤ ${resolvedWithinFilter}d`} onClear={() => setFilter('resolved_within', undefined)} />
          )}
        </div>
      )}

      {/* Results line: what is shown and what the default view leaves out, then view controls. */}
      {total > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="text-sm text-gray-400 tabular-nums" aria-live="polite">
            <span className="font-medium text-gray-200">{countSummary}</span>
            {refreshing && <span className="ml-2 text-xs text-blue-300">Updating…</span>}
            {freshnessFilter === 'current' && (
              <span className="text-gray-500">{` · seen in the last ${STALE_AFTER_DAYS} days`}</span>
            )}
            {freshnessFilter === 'current' && hiddenOlder > 0 && (
              <>
                <span className="text-gray-500">{` · ${hiddenOlder.toLocaleString()} older not shown `}</span>
                <button
                  type="button"
                  className="text-blue-400 underline hover:text-blue-300"
                  onClick={() => setFreshnessView('all')}
                >
                  show all
                </button>
              </>
            )}
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant={effectiveGrouped ? 'secondary' : 'ghost'}
              size="sm"
              aria-pressed={effectiveGrouped}
              disabled={includeCandidates || sortBy === 'priority'}
              onClick={() => setFilters({ group: grouped ? 'off' : undefined, page: undefined })}
              title={sortBy === 'priority' ? 'Change sort order to group similar findings' : 'One row per issue and subject, with its locations inside'}
            >
              Group similar
            </Button>
            <Button variant="ghost" size="sm" onClick={() => setLegendOpen(true)}>
              What the badges mean
            </Button>
            {(canTriage || canDeleteRecords) && selectableFindings.length > 0 && (
              <Button
                ref={selectButtonRef}
                variant={selecting ? 'primary' : 'ghost'}
                size="sm"
                aria-pressed={selecting}
                onClick={toggleSelecting}
              >
                Select
              </Button>
            )}
            <PaginationControls />
          </div>
        </div>
      )}
      {freshnessFilter === 'stale' && (
        <p className="text-xs text-amber-300/90">
          Not seen recently is not the same as fixed: a later scan may never have reached these routes.
        </p>
      )}

      <BadgeLegendModal open={legendOpen} onClose={() => setLegendOpen(false)} />

      {/* Findings List */}
      {loading && !loadError ? (
        <Card>
          <TableSkeleton />
        </Card>
      ) : loadError ? (
        <ErrorState
          message="Failed to load findings. Is the API running?"
          onRetry={() => { setLoading(true); setLoadError(false); void fetchFindings(undefined, { invalidateGroupCache: true }) }}
        />
      ) : findings.length === 0 ? (
        hasActiveFilters ? (
          <EmptyState
            message="No findings found matching your filters."
            action={{ label: 'Clear all filters', onClick: clearAllFilters }}
          />
        ) : statusView === 'active' ? (
          <EmptyState
            message="No open findings."
            hint={freshnessFilter === 'current' && hiddenOlder > 0
              ? `${hiddenOlder.toLocaleString()} older findings are not shown; resolved and dismissed ones are under All.`
              : 'Resolved and dismissed findings are under All.'}
          />
        ) : (
          <EmptyState
            message="No findings yet."
            hint="Run a scan to discover vulnerabilities."
            action={{ label: 'New Scan', href: '/scan/new' }}
          />
        )
      ) : (
        <Card className={cn('overflow-hidden transition-opacity', refreshing && 'opacity-60')}>
          {selecting && (
            <div className="flex items-center gap-3 border-b border-gray-800 px-4 py-2.5">
              <label className="flex items-center gap-2 text-sm text-gray-300">
                <input
                  type="checkbox"
                  aria-label="Select findings on this page"
                  className="h-4 w-4 rounded-sm border-gray-600 bg-gray-900 text-blue-600 focus:ring-blue-500"
                  checked={allOnPageSelected}
                  onChange={(event) => setSelectedIds(new Set(event.target.checked ? selectableFindings.map((finding) => finding.id) : []))}
                />
                Select all shown
              </label>
              <span className="text-xs text-gray-500 tabular-nums">{selectableFindings.length} on this page</span>
            </div>
          )}
          <div
            className={cn(
              'hidden items-center gap-3 border-b border-gray-800 bg-gray-900/60 py-2 pr-4 text-[11px] font-medium uppercase tracking-wider text-gray-500 lg:flex',
              selecting ? 'pl-[3rem]' : 'pl-[0.9375rem]'
            )}
          >
            <div className="flex w-44 shrink-0 items-center">
              <button
                type="button"
                onClick={() => toggleColumnSort('severity')}
                aria-label={`Sort by severity (${sortBy === 'severity' && sortOrder === 'desc' ? 'currently critical first' : sortBy === 'severity' ? 'currently info first' : 'inactive'})`}
                className={cn(
                  'inline-flex items-center gap-1 rounded px-1 py-0.5 transition-colors hover:text-gray-200',
                  sortBy === 'severity' && 'text-blue-300'
                )}
              >
                <span>Severity</span>
                {sortBy === 'severity' ? (
                  sortOrder === 'desc' ? <ArrowDown className="h-3 w-3" aria-hidden="true" /> : <ArrowUp className="h-3 w-3" aria-hidden="true" />
                ) : (
                  <ArrowUpDown className="h-3 w-3 opacity-50" aria-hidden="true" />
                )}
              </button>
            </div>
            <div className="flex min-w-0 flex-1 items-center gap-2">
              <span className="w-3.5 shrink-0" aria-hidden="true" />
              <span>Finding</span>
            </div>
            <div className="flex shrink-0 items-center gap-3">
              <span>Location</span>
              <button
                type="button"
                onClick={() => toggleColumnSort('last_seen')}
                aria-label={`Sort by last seen (${sortBy === 'last_seen' && sortOrder === 'desc' ? 'currently newest first' : sortBy === 'last_seen' ? 'currently oldest first' : 'inactive'})`}
                className={cn(
                  'inline-flex w-24 shrink-0 items-center justify-end gap-1 whitespace-nowrap rounded px-1 py-0.5 transition-colors hover:text-gray-200',
                  sortBy === 'last_seen' && 'text-blue-300'
                )}
              >
                <span>Last seen</span>
                {sortBy === 'last_seen' ? (
                  sortOrder === 'desc' ? <ArrowDown className="h-3 w-3" aria-hidden="true" /> : <ArrowUp className="h-3 w-3" aria-hidden="true" />
                ) : (
                  <ArrowUpDown className="h-3 w-3 opacity-50" aria-hidden="true" />
                )}
              </button>
            </div>
          </div>
          <div>
            {effectiveGrouped
              ? groups.map((group) => (
                <FindingGroupRow
                  key={group.key}
                  group={group}
                  hrefFor={buildDetailUrl}
                  sourceType={getFindingSourceType(group.lead)}
                  selecting={selecting}
                  selectedIds={selectedIds}
                  onToggle={toggleFindings}
                  showStatus={statusView === 'all'}
                  preferLeadLastSeen={sortBy === 'last_seen' && sortOrder === 'asc'}
                />
              ))
              : findings.map((finding) => (
                <FindingRow
                  key={finding.id}
                  finding={finding}
                  href={buildDetailUrl(finding)}
                  sourceType={getFindingSourceType(finding)}
                  selecting={selecting}
                  selected={selectedIds.has(finding.id)}
                  onToggle={(checked) => toggleFinding(finding.id, checked)}
                  showStatus={statusView === 'all'}
                />
              ))}
          </div>
        </Card>
      )}

      {/* Bottom Pagination */}
      {candidateWindow && total > CANDIDATE_WINDOW && (
        <p role="status" className="text-sm text-gray-400">
          Showing the first 10,000 of {total.toLocaleString()} matches. Narrow the filters to see more.
        </p>
      )}
      {pagedCount > pageUnit && (
        <div className="flex flex-wrap items-center justify-between gap-3">
          <span className="text-sm text-gray-500 tabular-nums">
            {`Showing ${serverGrouped ? 'groups ' : ''}${rangeStart}–${rangeEnd} of ${pagedCount.toLocaleString()}`}
          </span>
          <PaginationControls />
        </div>
      )}

      {dockVisible && (canTriage || canDeleteRecords) && (
        <TriageDock
          count={selectedIds.size}
          busy={triageBusy || deleteBusy}
          hideStatus={statusView === 'all' ? undefined : statusView}
          onTriage={canTriage ? handleBulkTriage : undefined}
          onClear={clearSelection}
          onDelete={canDeleteRecords ? handleDeleteSelected : undefined}
        />
      )}

      <RecordDeletionDialog preview={deletePreview} subject="selected findings"
        onClose={() => { deleteRequestKey.current = null; setDeletePreview(null) }}
        onDeleted={() => { clearSelection(); void fetchFindings(undefined, { invalidateGroupCache: true }) }} />
    </div>
  )
}

export default function FindingsPage() {
  return (
    <Suspense fallback={
      <Card>
        <TableSkeleton />
      </Card>
    }>
      <FindingsContent />
    </Suspense>
  )
}
