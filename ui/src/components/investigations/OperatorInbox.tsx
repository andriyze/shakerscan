'use client'

import { useEffect, useRef, useState } from 'react'
import { ArrowDown, Inbox } from 'lucide-react'
import Link from '@/components/WorkspaceLink'
import {
  Button, Card, EmptyState, ErrorState, Field, Input, LastUpdated, PageHeader, Select, TableSkeleton, buttonClasses,
} from '@/components/ui'
import { nextQueueItem, queueLabels, type QueueItem } from '@/lib/operatorQueue'
import { relativeTime } from '@/lib/targetInventoryModel.mjs'
import { isTargetId } from '@/lib/targetSearchModel.mjs'
import { workspaceExtensions } from '@/lib/workspaceCapabilities'
import { hasOpenOverlay } from '@/lib/commandPalette'
import { useUrlFilters } from '@/lib/useUrlFilters'
import { useInvestigation, type InvestigationData } from './useInvestigation'

export function FeedNotice({ data, refresh }: { data: InvestigationData; refresh: () => void }) {
  return <>
    {data.unavailable.length > 0 && <ErrorState message={`Could not load ${data.unavailable.join(', ')}. Some items may be missing.`} onRetry={refresh} />}
    {data.limited.length > 0 && <p className="text-xs text-amber-200" role="status">
      Showing a partial list for {data.limited.join(', ')}. Filters apply to loaded records.
    </p>}
  </>
}

export function DecisionQueue({ data, compact = false }: { data: InvestigationData; compact?: boolean }) {
  const { filters, setFilter } = useUrlFilters<{ kind?: string }>()
  const [query, setQuery] = useState('')
  const [current, setCurrent] = useState<string>()
  const rows = useRef(new Map<string, HTMLLIElement>())
  const kind = filters.kind && Object.hasOwn(queueLabels, filters.kind) ? filters.kind : ''
  const needle = query.trim().toLowerCase()
  const items = data.queue.filter(item => (!kind || item.kind === kind)
    && [item.label, item.title, item.id, item.targetId].some(value => value?.toLowerCase().includes(needle)))
  const next = () => {
    const nextItem = nextQueueItem(items, current)
    if (nextItem) {
      setCurrent(nextItem.id)
      rows.current.get(nextItem.id)?.focus()
    }
  }
  const nextRef = useRef(next)
  nextRef.current = next
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.isComposing || event.repeat || event.altKey || !(event.ctrlKey || event.metaKey)
        || !event.shiftKey || event.key.toLowerCase() !== 'u') return
      if (hasOpenOverlay() || (event.target as HTMLElement)?.closest?.('input, select, textarea, [contenteditable]')) return
      event.preventDefault()
      nextRef.current()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  const kinds = Object.entries(queueLabels).filter(([key]) => kind === key || data.queue.some(item => item.kind === key))
  return <div data-decision-queue className="space-y-4">
    <div className="flex flex-wrap items-end gap-3">
      <Field label="Filter decisions" className="min-w-0 flex-1 basis-48">
        <Input type="search" placeholder="Target, item or ID" maxLength={200} value={query} onChange={e => setQuery(e.target.value)} />
      </Field>
      <Field label="Category" className="min-w-0">
        <Select value={kind} onChange={e => setFilter('kind', e.target.value || undefined)}>
          <option value="">All categories ({data.queue.length})</option>
          {kinds.map(([key, label]) => <option key={key} value={key}>{label} ({data.queue.filter(item => item.kind === key).length})</option>)}
        </Select>
      </Field>
      <Button onClick={next} variant="secondary" disabled={!items.length} title="Ctrl or ⌘ + Shift + U" aria-keyshortcuts="Control+Shift+U Meta+Shift+U">
        <ArrowDown className="h-4 w-4" />Next item
      </Button>
    </div>
    {items.length === 0
      ? <EmptyState message={needle || kind ? 'No matching items' : 'No decisions in the loaded records'}
          hint={needle || kind ? 'Clear the filter to see more items.' : 'New requests will appear on refresh.'} />
      : <Card>
        <ul className="divide-y divide-gray-800" aria-label="Decisions and follow-up">
          {items.map(item => <li key={item.id} tabIndex={-1} ref={node => {
            if (node) rows.current.set(item.id, node)
            else rows.current.delete(item.id)
          }} onFocus={() => setCurrent(item.id)} className="flex scroll-mt-4 flex-wrap items-center justify-between gap-3 rounded-lg p-4 focus:outline-2 focus:outline-blue-400 focus-within:bg-blue-500/5">
            <div className="min-w-[min(100%,14rem)] flex-1">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="font-medium text-amber-200">{queueLabels[item.kind]}</span>
                <span className="text-gray-400" title={item.when || undefined}>{relativeTime(item.when)}</span>
              </div>
              <p className="mt-1 wrap-anywhere text-sm font-medium text-white">{item.title}</p>
              {!compact && <p className="mt-1 wrap-anywhere text-xs text-gray-400">
                {isTargetId(item.targetId)
                  ? <Link className="text-blue-300 hover:underline" href={`/investigations?target=${item.targetId}`}>{item.label}</Link>
                  : item.label}
              </p>}
            </div>
            <DecisionLink item={item} />
          </li>)}
        </ul>
      </Card>}
  </div>
}

function DecisionLink({ item }: { item: QueueItem }) {
  // Console links belong to the same-origin gateway, outside the engine's App Router.
  return item.kind === 'report_review' || item.kind === 'report_ready'
    ? <a className={buttonClasses('secondary', 'sm')} href={item.href}>{item.action}</a>
    : <Link className={buttonClasses('secondary', 'sm')} href={item.href}>{item.action}</Link>
}

export function OperatorInbox() {
  const { data, refresh, error } = useInvestigation()
  const approvals = workspaceExtensions().pages.some(page => page.id === 'hunt-requests')
  return <div className="space-y-4">
    <PageHeader title="Inbox" icon={<Inbox />} description="Review pending decisions, failed runs and findings across targets. Each item opens its original review page."
      actions={<><LastUpdated updatedAt={data?.updatedAt ?? null} onRefresh={refresh} />
        {approvals && <Link href="/ext/hunt-requests" className={buttonClasses('secondary', 'sm')}>Hunt approvals</Link>}
        <Link href="/investigations" className={buttonClasses('secondary', 'sm')}>Investigations</Link></>} />
    {Boolean(error) && <ErrorState message="Inbox refresh failed." onRetry={refresh} />}
    {data ? <>
      <FeedNotice data={data} refresh={refresh} />
      <DecisionQueue data={data} />
      <p className="text-xs text-gray-400">Up to 100 records per feed. Finding review includes active findings marked for review or retest and suspected findings without an analyst verdict. Completed and cancelled runs are excluded from budget and failure reminders.</p>
    </> : !error && <TableSkeleton rows={5} cols={3} />}
  </div>
}
