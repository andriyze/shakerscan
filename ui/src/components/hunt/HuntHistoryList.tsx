'use client'

import { useCallback, useEffect, useRef, useState } from 'react'
import { Search } from 'lucide-react'

import { Card, EmptyState, ErrorState, Field, Input, Select, TableSkeleton, buttonClasses } from '@/components/ui'
import { huntStatusLabel } from '@/lib/labels'
import { listHuntsV2, type HuntSortField, type HuntV2 } from '@/lib/huntV2'
import { huntTargetTitle } from '@/lib/huntListModel.mjs'
import { huntIsLive } from '@/lib/huntRunModel.mjs'
import { usePoll } from '@/lib/usePoll'
import { useUrlFilters } from '@/lib/useUrlFilters'
import { HuntRunList } from './HuntRunList'

const PAGE_SIZE = 50
const SEARCH_DEBOUNCE_MS = 300
const REFRESH_MS = 10_000
const IDLE_REFRESH_MS = 60_000

const STATUSES = [
  'active', 'awaiting_planner', 'completed', 'cancelled', 'failed', 'budget_exhausted',
] as const

const SORT_OPTIONS: Array<{ value: HuntSortField; label: string }> = [
  { value: 'created_at', label: 'Started' },
  { value: 'updated_at', label: 'Last activity' },
  { value: 'completed_at', label: 'Finished' },
  { value: 'target_url', label: 'Target' },
  { value: 'status', label: 'Status' },
]

interface HuntFilters {
  [key: string]: string | number | undefined
  status?: string
  kind?: string
  target_id?: string
  search?: string
  sort?: string
  order?: string
  page?: number
}

/** Every Hunt across targets, filtered and paged through the URL. */
export function HuntHistoryList() {
  const { filters, setFilter, setFilters } = useUrlFilters<HuntFilters>({
    defaults: { page: 1 },
  })
  const [hunts, setHunts] = useState<HuntV2[]>([])
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [searchInput, setSearchInput] = useState(filters.search || '')
  const debounce = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)
  const request = useRef<AbortController | null>(null)

  const status = filters.status || ''
  const kind = filters.kind || ''
  const sort = (filters.sort || 'created_at') as HuntSortField
  const order = filters.order === 'asc' ? 'asc' : 'desc'
  const search = filters.search || ''
  const targetId = filters.target_id || ''
  const page = Math.max(1, filters.page || 1)

  // Mirror the URL when it changes from outside this input, such as browser-back.
  useEffect(() => { setSearchInput(filters.search || '') }, [filters.search])

  useEffect(() => {
    if (searchInput === search) return
    if (debounce.current) clearTimeout(debounce.current)
    debounce.current = setTimeout(() => setFilter('search', searchInput || undefined), SEARCH_DEBOUNCE_MS)
    return () => { if (debounce.current) clearTimeout(debounce.current) }
  }, [searchInput, search, setFilter])

  const load = useCallback(async (isPolling = false) => {
    if (isPolling && request.current) return
    request.current?.abort()
    const controller = new AbortController()
    request.current = controller
    if (!isPolling) setLoading(true)
    try {
      const result = await listHuntsV2({
        status: (status || undefined) as HuntV2['status'] | undefined,
        targetKind: (kind || undefined) as HuntV2['target_kind'] | undefined,
        targetId: targetId || undefined,
        search: search || undefined,
        sortBy: sort,
        sortOrder: order,
        limit: PAGE_SIZE,
        offset: (page - 1) * PAGE_SIZE,
      }, controller.signal)
      if (controller.signal.aborted) return
      setHunts(result.hunts)
      setTotal(result.total)
      setLoadError(null)
    } catch (error) {
      if (controller.signal.aborted) return
      // A background refresh must not wipe rows the operator is reading; only a
      // foreground load surfaces the failure.
      if (!isPolling) setLoadError(error instanceof Error ? error.message : 'Failed to load Hunts')
      // A failed background refresh keeps the rows and tells the poll loop to back off.
      else throw error
    } finally {
      if (request.current === controller) {
        request.current = null
        if (!isPolling) setLoading(false)
      }
    }
  }, [status, kind, targetId, search, sort, order, page])

  // Foreground load whenever the filters or page change; the background refresh runs every
  // REFRESH_MS while a listed Hunt is live and every IDLE_REFRESH_MS otherwise (a Hunt started from
  // the client or another tab still appears), paused while the tab is hidden, backing off on errors.
  useEffect(() => {
    void load()
    return () => request.current?.abort()
  }, [load])
  const anyLive = hunts.some((hunt) => huntIsLive(hunt))
  // The loop's immediate tick after a (re)start duplicates the foreground load above: skip it.
  const polledLoad = useRef<typeof load | null>(null)
  usePoll(async () => {
    if (polledLoad.current !== load) { polledLoad.current = load; return }
    await load(true)
  }, { intervalMs: REFRESH_MS, idleIntervalMs: IDLE_REFRESH_MS, live: anyLive, deps: [load] })

  const maxPage = Math.max(1, Math.ceil(total / PAGE_SIZE))
  const filtered = Boolean(status || kind || targetId || search)
  // The target a target-scoped link selected, named from the rows once they load.
  const scopedTarget = targetId ? (hunts.find((hunt) => hunt.target_id === targetId) || null) : null
  const first = total === 0 ? 0 : (page - 1) * PAGE_SIZE + 1
  const last = Math.min(page * PAGE_SIZE, total)

  return (
    <div>

      {targetId && (
        <div className="mb-3 flex flex-wrap items-center gap-2 text-sm">
          <span className="text-gray-400">Target</span>
          <span className="inline-flex items-center gap-2 rounded-full border border-blue-500/30 bg-blue-500/10 px-3 py-1 text-blue-100" data-testid="hunts-target-filter">
            {scopedTarget ? huntTargetTitle(scopedTarget) : targetId}
            <button
              type="button"
              onClick={() => setFilter('target_id', undefined)}
              className="text-blue-300 hover:text-white"
              aria-label="Show Hunts for every target"
            >
              ×
            </button>
          </span>
        </div>
      )}

      <Card className="mb-4 p-4">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Field label="Status">
            <Select value={status} onChange={(event) => setFilter('status', event.target.value || undefined)}>
              <option value="">All statuses</option>
              {STATUSES.map((value) => (
                <option key={value} value={value}>{huntStatusLabel(value)}</option>
              ))}
            </Select>
          </Field>
          <Field label="Target kind">
            <Select value={kind} onChange={(event) => setFilter('kind', event.target.value || undefined)}>
              <option value="">All kinds</option>
              {[
                { value: 'web', label: 'Web application' },
                { value: 'api', label: 'API' },
                { value: 'device', label: 'Device' },
                { value: 'network', label: 'Network' },
              ].map((item) => (
                <option key={item.value} value={item.value}>{item.label}</option>
              ))}
            </Select>
          </Field>
          <Field label="Sort by">
            <Select
              value={`${sort}:${order}`}
              onChange={(event) => {
                const [nextSort, nextOrder] = event.target.value.split(':')
                setFilters({ sort: nextSort, order: nextOrder })
              }}
            >
              {SORT_OPTIONS.flatMap((option) => {
                const isText = option.value === 'target_url' || option.value === 'status'
                const descLabel = isText ? 'Z–A' : 'newest'
                const ascLabel = isText ? 'A–Z' : 'oldest'
                return [
                  <option key={`${option.value}:desc`} value={`${option.value}:desc`}>{option.label} ({descLabel})</option>,
                  <option key={`${option.value}:asc`} value={`${option.value}:asc`}>{option.label} ({ascLabel})</option>,
                ]
              })}
            </Select>
          </Field>
          <Field label="Search">
            <div className="relative">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-gray-500" />
              <Input
                className="pl-9"
                aria-label="Search hunts by target or objective"
                placeholder="Target or objective"
                value={searchInput}
                onChange={(event) => setSearchInput(event.target.value)}
              />
            </div>
          </Field>
        </div>
      </Card>

      {loadError && <ErrorState message={loadError} onRetry={() => load()} />}

      {!loadError && !loading && (
        <p className="mb-3 text-sm text-gray-500">
          {total === 0
            ? 'No hunts'
            : total <= PAGE_SIZE
              ? `Showing ${total} hunt${total === 1 ? '' : 's'}`
              : `Showing ${first}-${last} of ${total}`}
        </p>
      )}

      {loading ? (
        <TableSkeleton rows={8} cols={5} />
      ) : loadError ? null : hunts.length === 0 ? (
        <EmptyState
          message={filtered ? 'No hunts match these filters' : 'No hunts yet'}
          hint={filtered
            ? 'Try clearing a filter or widening the search.'
            : 'Start one from a target to investigate it with an agent session.'}
        />
      ) : (
        <Card className="overflow-hidden p-0">
          <div className="hidden grid-cols-[7.5rem_minmax(0,2.2fr)_minmax(0,1fr)_8rem] gap-4 border-b border-gray-800 px-4 py-2 text-[11px] font-medium uppercase tracking-wider text-gray-500 lg:grid">
            <span>Status</span><span>Objective &amp; target</span><span>Activity</span><span className="text-right">Started</span>
          </div>
          <HuntRunList runs={hunts} />
        </Card>
      )}

      {total > PAGE_SIZE && (
        <div className="mt-4 flex items-center justify-between">
          <button
            type="button"
            className={buttonClasses('secondary')}
            disabled={page <= 1}
            onClick={() => setFilter('page', page - 1)}
          >
            Previous
          </button>
          <span className="text-sm text-gray-500">Page {page} of {maxPage}</span>
          <button
            type="button"
            className={buttonClasses('secondary')}
            disabled={page >= maxPage}
            onClick={() => setFilter('page', page + 1)}
          >
            Next
          </button>
        </div>
      )}
    </div>
  )
}
