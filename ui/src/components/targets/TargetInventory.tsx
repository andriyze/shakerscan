'use client'

import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useRouter, useSearchParams } from 'next/navigation'
import { Archive, ArrowLeft, Globe, Play, Plus, RotateCcw, ShieldCheck, X } from 'lucide-react'
import { PendingReviewsBadge } from './PendingReviewsBadge'
import { Button, ConfirmDialog, EmptyState, ErrorState, Field, Input, PageHeader, Select, Skeleton, useToast } from '@/components/ui'
import { restoreTarget, scanTarget } from '@/lib/api'
import {
  ARCHIVE_REASON_OPTIONS, bulkArchiveTargets, bulkRestoreTargets, createWebTarget, enableTargetNetworkView, getTargetAssets, revokeTargetAsset,
  type ArchiveReason, type BulkTargetOutcome, type InventoryFacets, type TargetAsset, type TargetAssetGroup,
} from '@/lib/targetAssetApi'
import { usePoll } from '@/lib/usePoll'
import {
  archiveModalDefaults, domainPageFromBody, filtersFromQuery, groupSections, inventoryPageFromBody, inventoryPageParams, inventoryTargetTotal,
  queryFromFilters, targetTotalLabel, ARCHIVE_MIN_FAILURES_DEFAULT, DOMAIN_PAGE_TARGETS, TARGETS_PAGE_GROUPS, TARGETS_PAGE_MEMBER_LIMIT,
  type InventoryTargetTotal,
} from '@/lib/targetInventoryModel.mjs'
import { AddTargetsDialog } from './inventory/AddTargetsDialog'
import { AuthorizeDialog } from './inventory/AuthorizeDialog'
import { InventorySummary, InventoryToolbar, type InventoryFilters } from './inventory/InventoryControls'
import { ColumnHeader, DomainGroup, NetworkGroup } from './inventory/TargetGroups'
import { assetKind, type RowActions } from './inventory/TargetRow'
import { useCan } from '@/lib/useSessionCapabilities'

const PAGE_GROUPS = TARGETS_PAGE_GROUPS
const plural = (count: number, noun: string) => `${count.toLocaleString()} ${noun}${count === 1 ? '' : 's'}`
const SCANNING_REFRESH_MS = 10_000
const GROUPS_KEY = 'shakerscan.targets.expandedGroups'

/** One inventory of domains, hosts and devices, grouped by domain, ready for Scan and Hunt. */
export function TargetInventory() {
  const router = useRouter()
  const toast = useToast()
  const parameters = useSearchParams()
  const [filters, setFilters] = useState<InventoryFilters>(() => filtersFromQuery(parameters))
  const [query, setQuery] = useState(filters)
  // list/v1 keyset paging: the cursor of every page visited, so Previous can go back. Cursors
  // belong to the query they were issued for (the server refuses one under other filters), so a
  // new query starts at the first page even when Next was clicked while the search was settling.
  const [paging, setPaging] = useState<{ query: InventoryFilters; cursors: Array<string | null> }>({ query, cursors: [null] })
  const cursors = paging.query === query ? paging.cursors : [null]
  const pageIndex = cursors.length - 1
  const cursor = cursors[pageIndex]
  const [nextCursor, setNextCursor] = useState<string | null>(null)
  const moveTo = useCallback((next: (current: Array<string | null>) => Array<string | null>) =>
    setPaging(current => ({ query, cursors: next(current.query === query ? current.cursors : [null]) })), [query])
  const firstPage = useCallback(() => moveTo(() => [null]), [moveTo])
  // Typed search not yet applied: paging waits for it.
  const settling = filters !== query
  const [groups, setGroups] = useState<TargetAssetGroup[]>([])
  const [loadedQuery, setLoadedQuery] = useState<InventoryFilters | null>(null)
  const [facets, setFacets] = useState<InventoryFacets | null>(null)
  const [totals, setTotals] = useState<{ targets: InventoryTargetTotal; groups: number | null }>({ targets: { count: 0, kind: 'exact' }, groups: 0 })
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [refreshVersion, setRefreshVersion] = useState(0)
  // Which domain groups the viewer expanded or collapsed, kept in this browser across reloads.
  // Loaded after mount so the server render and the first client render match.
  const [expanded, setExpanded] = useState<Record<string, boolean>>({})
  const groupsLoaded = useRef(false)
  useEffect(() => {
    try {
      const saved = JSON.parse(window.localStorage.getItem(GROUPS_KEY) || '{}')
      if (saved && typeof saved === 'object' && !Array.isArray(saved)) {
        const valid = Object.fromEntries(Object.entries(saved).filter(([, value]) => typeof value === 'boolean')) as Record<string, boolean>
        setExpanded(current => ({ ...valid, ...current }))
      }
    } catch { /* storage unavailable */ }
    groupsLoaded.current = true
  }, [])
  useEffect(() => {
    if (!groupsLoaded.current) return
    try { window.localStorage.setItem(GROUPS_KEY, JSON.stringify(expanded)) } catch { /* storage unavailable */ }
  }, [expanded])
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [busy, setBusy] = useState<string | null>(null)
  const mayAdd = useCan('targets.add')
  const mayScan = useCan('scans.start')
  const mayEdit = useCan('targets.edit')
  const [adding, setAdding] = useState(parameters.get('add') === '1')
  const [authorizing, setAuthorizing] = useState<TargetAsset[]>([])
  const [domainPages, setDomainPages] = useState<Record<string, string | undefined>>({})
  const [authorizingDomain, setAuthorizingDomain] = useState<string | null>(null)
  const [revoking, setRevoking] = useState<TargetAsset | null>(null)
  const [revokeReason, setRevokeReason] = useState('')
  const [archiveModal, setArchiveModal] = useState<{ mode: 'selected' | 'unreachable'; targetIds?: string[]; reason: ArchiveReason; note: string; minFailures: number } | null>(null)
  const searchInput = useRef<HTMLInputElement>(null)
  const refresh = useCallback(() => setRefreshVersion(value => value + 1), [])

  // Typing waits briefly; every other control applies at once.
  useEffect(() => {
    const delay = filters.search === query.search ? 0 : 250
    const timer = setTimeout(() => setQuery(filters), delay)
    return () => clearTimeout(timer)
  }, [filters, query.search])

  // Keep filter state in sync when route search params change while mounted (e.g. navbar links or Back/Forward).
  // Next.js App Router useSearchParams() lags behind history.replaceState; ignore stale snapshots that no
  // longer match live window.location.search so rapid filter clicks never revert.
  const paramsKey = parameters.toString()
  const lastWrittenSearch = useRef<string | null>(null)
  useEffect(() => {
    const liveSearch = typeof window !== 'undefined' ? window.location.search.replace(/^\?/, '') : paramsKey
    if (liveSearch !== paramsKey) return
    if (lastWrittenSearch.current !== null && lastWrittenSearch.current === paramsKey) {
      lastWrittenSearch.current = null
      return
    }
    const fromUrl = filtersFromQuery(new URLSearchParams(paramsKey))
    setFilters(current => (queryFromFilters(current) === queryFromFilters(fromUrl) ? current : fromUrl))
    setQuery(current => (queryFromFilters(current) === queryFromFilters(fromUrl) ? current : fromUrl))
  }, [paramsKey])

  useEffect(() => {
    const search = queryFromFilters(query)
    const url = `${window.location.pathname}${search ? `?${search}` : ''}`
    if (url !== `${window.location.pathname}${window.location.search}`) {
      lastWrittenSearch.current = search
      // Shallow: filters never round-trip through the App Router (see useUrlFilters).
      window.history.replaceState({ ...(window.history.state || {}), __shakerscanFilterEntry: true }, '', url)
    }
  }, [query])

  const facetsScopeRef = useRef<{ scope: string; refresh: number } | null>(null)
  const silentPollRef = useRef(false)

  useEffect(() => {
    const controller = new AbortController()
    const isSilentPoll = silentPollRef.current
    silentPollRef.current = false
    const facetScope = JSON.stringify([query.search.trim(), query.domain || '', Boolean(query.archived), Boolean(query.archived_only)])
    const needFacets = !cursor && !isSilentPoll && (
      !facetsScopeRef.current
      || facetsScopeRef.current.scope !== facetScope
      || facetsScopeRef.current.refresh !== refreshVersion
    )
    if (!isSilentPoll) setLoading(true)
    getTargetAssets(
      inventoryPageParams(query, cursor, PAGE_GROUPS, TARGETS_PAGE_MEMBER_LIMIT, needFacets) as Parameters<typeof getTargetAssets>[0],
      controller.signal,
    )
      .then(result => {
        if (controller.signal.aborted) return
        // list/v1, or (during a rolling upgrade) an older server's legacy or flat answer. One
        // domain's list is a flat page of its targets, shown as that domain's group.
        const view = query.domain ? domainPageFromBody(result, query.domain) : inventoryPageFromBody(result)
        setGroups(view.groups as TargetAssetGroup[])
        setLoadedQuery(query)
        if (view.facets) {
          setFacets(view.facets)
          facetsScopeRef.current = { scope: facetScope, refresh: refreshVersion }
        }
        setNextCursor(view.nextCursor)
        // Targets with every filter applied: never the facets' total, which counts the search
        // scope only. Later pages carry no count, so the first page's total stands.
        const pageTotal = inventoryTargetTotal(view, !cursor && !view.nextCursor)
        setTotals(current => ({
          targets: cursor && current.targets.kind !== 'page' && !view.targetTotal ? current.targets : pageTotal,
          groups: view.totalGroups ?? (cursor ? current.groups : view.groups.length),
        }))
        setError(null)
      })
      .catch(cause => { if (!controller.signal.aborted) setError(cause instanceof Error ? cause.message : 'Could not load targets') })
      .finally(() => { if (!controller.signal.aborted) setLoading(false) })
    return () => controller.abort()
  }, [query, cursor, refreshVersion])

  const assets = useMemo(() => groups.flatMap(group => group.targets), [groups])
  const scanningNow = assets.some(asset => asset.scanning)
  const wasScanningRef = useRef(false)
  useEffect(() => {
    if (wasScanningRef.current && !scanningNow) {
      // Last running scan finished: re-read facets so summary tiles reflect the new state.
      silentPollRef.current = false
      refresh()
    }
    wasScanningRef.current = scanningNow
  }, [scanningNow, refresh])
  // Re-read the page every 10 s while a listed target is scanning; paused in a hidden tab.
  // Skip full-estate facets recomputation on background scanning ticks.
  usePoll(async () => { silentPollRef.current = true; refresh() }, { intervalMs: SCANNING_REFRESH_MS, enabled: scanningNow, leading: false, deps: [refresh] })

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement
      if (event.key === '/' && !['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName) && !target.isContentEditable) {
        event.preventDefault(); searchInput.current?.focus()
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  function change(next: Partial<InventoryFilters>) {
    setFilters(current => ({ ...current, ...next }))
    firstPage()
    setSelected(new Set())
  }

  const narrowed = Boolean(query.search.trim() || query.findings || query.activity || query.authorization || query.liveness)
  const isOpen = (group: TargetAssetGroup) => Boolean(query.domain) || (expanded[group.root_domain] ?? (narrowed || group.targets.length <= 5))
  const showDomain = (domain: string) => { change({ domain }); window.scrollTo?.({ top: 0 }) }

  async function webScan(asset: TargetAsset) {
    const apps = (asset.origins || []).filter(origin => origin.is_active)
    if (apps.length) {
      const results = await Promise.allSettled(apps.map(origin => scanTarget(origin.id, { budget_profile: 'balanced' })))
      const started = results.filter((result): result is PromiseFulfilledResult<{ scan_id?: string }> => result.status === 'fulfilled')
      const failed = results.find((result): result is PromiseRejectedResult => result.status === 'rejected')
      return { started: started.length, scanId: started.length === 1 ? started[0].value?.scan_id : undefined, error: failed?.reason }
    }
    // A domain with no known web app yet: register it without a scheme so the first scan
    // detects HTTP or HTTPS, then scan it.
    const web = await createWebTarget(asset.locator, asset.environment)
    const result = await scanTarget(web.id, { budget_profile: 'balanced' }) as { scan_id?: string }
    return { started: 1, scanId: result?.scan_id, error: undefined }
  }

  async function networkScan(asset: TargetAsset) {
    setBusy(asset.id)
    try {
      if (!asset.connected_device) await enableTargetNetworkView(asset.id)
      router.push(`/devices/${asset.id}?action=scan`)
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : 'Could not open network scan')
      setBusy(null)
    }
  }

  async function scan(asset: TargetAsset) {
    const apps = (asset.origins || []).filter(origin => origin.is_active)
    if (!apps.length && assetKind(asset) !== 'domain') { await networkScan(asset); return }
    setBusy(asset.id)
    try {
      const outcome = await webScan(asset)
      if (outcome.started) {
        toast.success(outcome.started === 1 ? `Scan started for ${asset.locator}` : `${outcome.started} scans started for ${asset.locator}`,
          { link: outcome.scanId ? { href: `/scans/${outcome.scanId}`, label: 'View scan' } : { href: '/scans', label: 'View scans' } })
      }
      if (outcome.error) toast.error(outcome.error instanceof Error ? outcome.error.message : 'Some scans did not start')
      refresh()
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : 'Could not start the scan')
    } finally { setBusy(null) }
  }

  async function bulkScan() {
    const chosen = assets.filter(asset => selected.has(asset.id) && asset.is_active)
    const webable = chosen.filter(asset => (asset.origins || []).some(origin => origin.is_active) || assetKind(asset) === 'domain')
    setBusy('bulk')
    let started = 0
    const failures: string[] = []
    for (const asset of webable) {
      try {
        const outcome = await webScan(asset)
        started += outcome.started
        if (outcome.error) failures.push(asset.locator)
      } catch { failures.push(asset.locator) }
    }
    setBusy(null)
    const skipped = chosen.length - webable.length
    if (started) toast.success(`${started} scan${started === 1 ? '' : 's'} started`, { link: { href: '/scans', label: 'View scans' } })
    if (failures.length) toast.error(`Could not scan ${failures.slice(0, 3).join(', ')}${failures.length > 3 ? ` and ${failures.length - 3} more` : ''}`)
    if (skipped) toast.info(`${skipped} selected host${skipped === 1 ? ' has' : 's have'} no web app yet — use Network scan from its menu to discover services.`)
    setSelected(new Set())
    refresh()
  }

  const UNREACHABLE_LIVENESS_FILTERS = new Set(['', 'unreachable', 'no_dns', 'unreachable_any'])
  const hasNarrowingFilters = Boolean(
    query.search.trim() || query.environment || query.authorization || query.findings || query.activity
    || query.asset_type || !UNREACHABLE_LIVENESS_FILTERS.has(query.liveness || ''),
  )
  const bulkArchiveLiveness: Array<'unreachable' | 'no_dns'> =
    query.liveness === 'unreachable'
      ? ['unreachable']
      : query.liveness === 'no_dns'
        ? ['no_dns']
        : ['unreachable', 'no_dns']
  const visibleUnreachableIds = assets
    .filter(asset => asset.is_active && bulkArchiveLiveness.includes(asset.liveness?.status as 'unreachable' | 'no_dns'))
    .map(asset => asset.id)

  function reportBulkResult(outcome: BulkTargetOutcome, message: string, changed: number) {
    const failed = outcome.failed_count ?? outcome.failed?.length ?? 0
    const missing = outcome.not_found_count ?? 0
    const details = [
      failed ? `${plural(failed, 'target')} failed` : '',
      missing ? `${plural(missing, 'target')} no longer available` : '',
    ].filter(Boolean).join(', ')
    if (outcome.status === 'failed' || (!changed && details)) toast.error(details || 'The operation failed')
    else if (outcome.status === 'partial' || details) toast.warning(details ? `${message}. ${details}` : message)
    else toast.success(message)
    setSelected(new Set(outcome.failed?.map(item => item.target_id) ?? []))
    refresh()
  }

  const inventoryReady = !settling && !loading && !error && loadedQuery === query
  useEffect(() => {
    // Navigation or a debounced search must not change the scope of an open confirmation.
    setArchiveModal(null)
  }, [query, cursor])

  async function confirmArchiveModal() {
    if (!archiveModal) return
    if (!inventoryReady) {
      toast.error('Wait for the filtered inventory to load, then review the selection again.')
      setArchiveModal(null)
      return
    }
    setBusy('archive')
    try {
      const outcome = archiveModal.mode === 'unreachable'
        ? (archiveModal.targetIds
          ? await bulkArchiveTargets({
              // The server keeps only the listed targets that still pass the liveness and
              // consecutive-failure filter, so a target that failed once is not archived.
              target_ids: archiveModal.targetIds,
              liveness: bulkArchiveLiveness,
              min_consecutive_failures: archiveModal.minFailures,
              reason: archiveModal.reason,
              note: archiveModal.note.trim() || undefined,
            })
          : await bulkArchiveTargets({
              liveness: bulkArchiveLiveness,
              root_domain: query.domain || undefined,
              min_consecutive_failures: archiveModal.minFailures,
              reason: archiveModal.reason,
              note: archiveModal.note.trim() || undefined,
            }))
        : await bulkArchiveTargets({
            target_ids: archiveModal.targetIds,
            reason: archiveModal.reason,
            note: archiveModal.note.trim() || undefined,
          })
      const archived = outcome.targets_archived ?? outcome.archived_count
      reportBulkResult(
        outcome,
        archived > 0
          ? `Archived ${plural(archived, 'target')}${outcome.schedules_paused ? ` (${outcome.schedules_paused} schedules paused)` : ''}`
          : 'No matching active targets to archive',
        archived,
      )
      setArchiveModal(null)
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : 'Could not archive targets')
    } finally {
      setBusy(null)
    }
  }

  async function bulkRestoreSelected() {
    const archivedIds = chosenAssets.filter(asset => !asset.is_active).map(asset => asset.id)
    if (!archivedIds.length) return
    setBusy('restore')
    try {
      const outcome = await bulkRestoreTargets(archivedIds)
      reportBulkResult(outcome, `Restored ${plural(outcome.restored_count, 'target')}`, outcome.restored_count)
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : 'Could not restore targets')
    } finally {
      setBusy(null)
    }
  }

  const actions: RowActions = {
    scan: asset => void scan(asset),
    networkScan: asset => void networkScan(asset),
    authorize: chosen => setAuthorizing(chosen),
    revoke: asset => { setRevokeReason(''); setRevoking(asset) },
    restore: async asset => {
      setBusy(asset.id)
      try { await restoreTarget(asset.id); toast.success(`Restored ${asset.locator}`); refresh() }
      catch (cause) { toast.error(cause instanceof Error ? cause.message : 'Could not restore the target') }
      finally { setBusy(null) }
    },
    refresh,
  }

  const selection = {
    selected,
    toggle: (ids: string[], value: boolean) => setSelected(current => {
      const next = new Set(current)
      for (const id of ids) { if (value) next.add(id); else next.delete(id) }
      return next
    }),
  }
  const sections = groupSections(groups)
  const chosenAssets = assets.filter(asset => selected.has(asset.id))
  const firstRun = !loading && !error && facets?.total === 0 && (facets?.archived_total ?? 0) === 0 && !query.search.trim() && !query.domain && !query.archived && !query.archived_only

  return <div className={selected.size ? 'pb-24' : ''}>
    <PageHeader title="Targets" description="Every domain, host and device you test — one inventory for Scan and Hunt."
      actions={<div className="flex flex-wrap gap-2"><PendingReviewsBadge />{mayAdd && <Button onClick={() => setAdding(true)}><Plus className="h-4 w-4" aria-hidden="true" />Add targets</Button>}</div>} />

    {firstRun ? <div className="rounded-2xl border border-dashed border-gray-700 bg-gray-900/40 px-6 py-16 text-center">
      <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-xl bg-blue-500/10 text-blue-300"><Globe className="h-6 w-6" aria-hidden="true" /></div>
      <h2 className="text-lg font-semibold text-white">Add what you want to test</h2>
      <p className="mx-auto mt-2 max-w-md text-sm leading-6 text-gray-400">Paste domains, URLs, IP addresses or hostnames. ShakerScan groups them by domain, works out HTTP or HTTPS and finds open ports when you scan.</p>
      {mayAdd && <Button className="mt-6" onClick={() => setAdding(true)}><Plus className="h-4 w-4" aria-hidden="true" />Add targets</Button>}
    </div> : <>
      <InventorySummary facets={facets} filters={filters} onChange={change} />
      <InventoryToolbar
        filters={filters}
        facets={facets}
        onChange={change}
        searchRef={searchInput}
        onArchiveUnreachable={mayEdit && inventoryReady && (!hasNarrowingFilters || visibleUnreachableIds.length > 0)
          ? () => setArchiveModal({
              ...archiveModalDefaults('unreachable'),
              targetIds: hasNarrowingFilters ? visibleUnreachableIds : undefined,
            })
          : undefined}
      />
      {query.domain && <div className="mb-3 flex flex-wrap items-center gap-2 rounded-xl border border-blue-500/30 bg-blue-500/[0.06] px-3 py-2 text-sm" data-testid="target-domain-view">
        <Globe className="h-4 w-4 text-blue-300" aria-hidden="true" />
        <span className="text-gray-300">All targets in <strong className="break-all text-white">{query.domain}</strong></span>
        <button type="button" onClick={() => change({ domain: '' })}
          className="ml-auto inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs font-medium text-blue-300 hover:bg-blue-500/10 hover:text-blue-200">
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />All domains</button>
      </div>}
      {error && <div className="mb-4" role="alert"><ErrorState message={error} /></div>}
      <div className="@container" role="table" aria-label="Targets" aria-busy={loading}>
        <ColumnHeader />
        {loading && !groups.length
          ? <div className="space-y-4">{Array.from({ length: 4 }, (_, index) => <Skeleton key={index} className="h-24 w-full rounded-xl" />)}</div>
          : !groups.length
            ? <div className="rounded-xl border border-gray-800 p-6"><EmptyState message="No targets match" hint="Try a different search or clear the filters."
                action={{ label: 'Clear filters', onClick: () => change({ search: '', environment: '', authorization: '', findings: '', activity: '', asset_type: '', liveness: '', domain: '', archived: false, archived_only: false }) }} /></div>
            : <div className={`space-y-4 ${loading ? 'opacity-60 transition-opacity' : 'transition-opacity'}`}>
                {sections.domains.map(group => <DomainGroup key={group.root_domain} group={group} open={isOpen(group)} onDomainDeleted={refresh}
                  onShowAll={query.domain ? undefined : () => showDomain(group.root_domain)}
                  onAuthorizeDomain={mayEdit ? domainName => setAuthorizingDomain(domainName) : undefined}
                  onToggle={() => setExpanded(current => ({ ...current, [group.root_domain]: !isOpen(group) }))}
                  onDiscovered={() => { setExpanded(current => ({ ...current, [group.root_domain]: true })); refresh() }}
                  selection={selection} actions={actions} busy={busy} />)}
                <NetworkGroup targets={sections.network} selection={selection} actions={actions} busy={busy} />
              </div>}
      </div>
      {(pageIndex > 0 || nextCursor) && <div className="mt-4 flex items-center justify-between gap-3">
        <Button variant="secondary" size="sm" disabled={pageIndex === 0 || loading || settling} onClick={() => moveTo(current => current.slice(0, -1))}>Previous</Button>
        <span className="text-xs text-gray-500" data-testid="target-page-position">{query.domain
          ? `Targets ${(pageIndex * DOMAIN_PAGE_TARGETS + 1).toLocaleString()}–${(pageIndex * DOMAIN_PAGE_TARGETS + assets.length).toLocaleString()} of ${targetTotalLabel(totals.targets)}`
          : `Groups ${(pageIndex * PAGE_GROUPS + 1).toLocaleString()}–${(pageIndex * PAGE_GROUPS + groups.length).toLocaleString()}${totals.groups != null ? ` of ${totals.groups.toLocaleString()}` : ''} · ${targetTotalLabel(totals.targets)}`}</span>
        <Button variant="secondary" size="sm" disabled={!nextCursor || loading || settling} onClick={() => { if (nextCursor) moveTo(current => [...current, nextCursor]) }}>Next</Button>
      </div>}
      {!loading && groups.length > 0 && pageIndex === 0 && !nextCursor && <p className="mt-3 text-center text-xs text-gray-600" aria-live="polite">{targetTotalLabel(totals.targets)} in {plural(totals.groups ?? groups.length, 'group')}</p>}
    </>}

    {selected.size > 0 && <div className="fixed inset-x-0 bottom-0 z-40 md:left-64" role="region" aria-label="Selected targets">
      <div className="mx-auto mb-4 flex w-fit max-w-[calc(100%-2rem)] flex-wrap items-center gap-2 rounded-2xl border border-gray-700 bg-gray-900/95 px-3 py-2 shadow-2xl shadow-black/50 backdrop-blur">
        <span className="px-2 text-sm font-medium text-white">{selected.size} selected</span>
        {mayScan && chosenAssets.some(asset => asset.is_active) && <Button size="sm" loading={busy === 'bulk'} onClick={() => void bulkScan()}><Play className="h-3.5 w-3.5" aria-hidden="true" />Scan</Button>}
        {mayEdit && chosenAssets.some(asset => !asset.authorized && asset.is_active) && <Button size="sm" variant="secondary" onClick={() => setAuthorizing(chosenAssets)}><ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />Authorize</Button>}
        {mayEdit && chosenAssets.some(asset => asset.is_active) && <Button size="sm" variant="secondary" loading={busy === 'archive'} onClick={() => setArchiveModal({
          ...archiveModalDefaults('selected'),
          targetIds: chosenAssets.filter(asset => asset.is_active).map(asset => asset.id),
        })}><Archive className="h-3.5 w-3.5" aria-hidden="true" />Archive</Button>}
        {mayEdit && chosenAssets.some(asset => !asset.is_active) && <Button size="sm" variant="secondary" loading={busy === 'restore'} onClick={() => void bulkRestoreSelected()}><RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />Restore</Button>}
        <Button size="sm" variant="ghost" aria-label="Clear selection" onClick={() => setSelected(new Set())}><X className="h-4 w-4" aria-hidden="true" /></Button>
      </div>
    </div>}

    <ConfirmDialog
      open={archiveModal !== null}
      title={archiveModal?.mode === 'unreachable' ? 'Archive unreachable targets?' : `Archive ${archiveModal?.targetIds?.length ?? 0} selected targets?`}
      message={archiveModal && <div className="space-y-3 text-sm text-gray-300">
        <p>
          {archiveModal.mode === 'unreachable'
            ? (archiveModal.targetIds
              ? `Of ${plural(archiveModal.targetIds.length, 'unreachable target')} matching the current view, those at or above the failed-check threshold will be archived.`
              : `Targets currently marked unreachable or no DNS${query.domain ? ` under ${query.domain}` : ' across the inventory'} will be archived (up to 500 per batch).`)
            : 'Selected active targets and their linked services will be archived.'}{' '}
          Historical scans, Hunts, and findings are preserved, schedules are paused, and subdomain discovery will not re-add them automatically.
        </p>
        {archiveModal.mode === 'unreachable' && (
          <Field label="Minimum failed liveness checks">
            <Select
              aria-label="Minimum failed liveness checks"
              value={String(archiveModal.minFailures)}
              onChange={event => setArchiveModal({ ...archiveModal, minFailures: Number(event.target.value) || ARCHIVE_MIN_FAILURES_DEFAULT })}
            >
              <option value="1">1+ failed checks (any currently unreachable)</option>
              <option value="2">2+ consecutive failed checks</option>
              <option value="3">3+ consecutive failed checks</option>
            </Select>
          </Field>
        )}
        <Field label="Archive reason">
          <Select aria-label="Archive reason" value={archiveModal.reason} onChange={event => setArchiveModal({ ...archiveModal, reason: event.target.value as ArchiveReason })}>
            {ARCHIVE_REASON_OPTIONS.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
          </Select>
        </Field>
        <Field label="Note (optional)">
          <Input value={archiveModal.note} maxLength={500} onChange={event => setArchiveModal({ ...archiveModal, note: event.target.value })} placeholder="e.g. Retired subdomain after DNS cleanup" />
        </Field>
      </div>}
      confirmLabel="Archive"
      busy={busy === 'archive'}
      onCancel={() => { if (busy !== 'archive') setArchiveModal(null) }}
      onConfirm={() => void confirmArchiveModal()}
    />

    <AddTargetsDialog open={adding && mayAdd} onClose={() => setAdding(false)} onAdded={() => { firstPage(); refresh() }} />
    {(authorizing.length > 0 || authorizingDomain !== null) && <AuthorizeDialog
      assets={authorizing}
      rootDomain={authorizingDomain}
      afterTargetId={authorizingDomain ? domainPages[authorizingDomain] : undefined}
      onClose={() => { setAuthorizing([]); setAuthorizingDomain(null) }}
      onDone={(count, failures, remaining, nextId) => {
        const domainName = authorizingDomain
        if (domainName && nextId !== undefined) setDomainPages(pages => ({ ...pages, [domainName]: nextId ?? undefined }))
        setAuthorizing([])
        setAuthorizingDomain(null)
        if (count) {
          const suffix = remaining ? ` (${remaining} more unauthorized remaining — run again to continue)` : ''
          toast.success(`Authorized ${count} target${count === 1 ? '' : 's'}${domainName ? ` in ${domainName}` : ''} for testing${suffix}`)
        } else if (domainName && domainPages[domainName] && !failures.length) {
          toast.success('No more targets in this batch sequence. Review any earlier failures separately.')
        } else if (!failures.length) {
          toast.success(domainName ? `All active targets in ${domainName} are already authorized` : 'Selected targets are already authorized')
        }
        if (failures.length) toast.error(failures[0] + (nextId ? ' Continue to the next batch without retrying these failures.' : ''))
        setSelected(new Set())
        refresh()
      }}
    />}
    <ConfirmDialog open={revoking !== null} title="Revoke authorization?"
      message={<div className="space-y-3 text-sm text-gray-300">
        <p>Scans and Hunts of <strong className="break-all text-white">{revoking?.locator}</strong> stop active testing until it is authorized again. This applies to its linked web apps and services.</p>
        <Field label="Reason"><Input value={revokeReason} maxLength={300} onChange={event => setRevokeReason(event.target.value)} placeholder="Engagement ended" /></Field>
      </div>}
      confirmLabel="Revoke" danger busy={busy === 'revoke'}
      onCancel={() => { if (busy !== 'revoke') setRevoking(null) }}
      onConfirm={async () => {
        const asset = revoking
        if (!asset) return
        setBusy('revoke')
        try {
          await revokeTargetAsset(asset.id, 'operator', revokeReason.trim() || 'Revoked from the Targets page')
          toast.success(`Revoked authorization for ${asset.locator}`)
          refresh()
        } catch (cause) { toast.error(cause instanceof Error ? cause.message : 'Could not revoke authorization') }
        finally { setBusy(null); setRevoking(null) }
      }} />
  </div>
}
