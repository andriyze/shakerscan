'use client'

import { useEffect, useState } from 'react'
import { Button, Card, ErrorState, Field, Input, Select, TableSkeleton } from '@/components/ui'
import { getTargetAssets, type InventoryPage } from '@/lib/targetAssetApi'
import { targetChoiceLabel } from '@/lib/targetChoices'
import { isTargetId } from '@/lib/targetSearchModel.mjs'
import { relativeTime } from '@/lib/targetInventoryModel.mjs'

const PAGE = 12

export function InvestigationTargets({ targetId, select }: { targetId?: string; select: (id: string) => void }) {
  const [search, setSearch] = useState('')
  const [view, setView] = useState('active')
  const [offset, setOffset] = useState(0)
  const [retry, setRetry] = useState(0)
  const [page, setPage] = useState<InventoryPage>()
  const [error, setError] = useState(false)
  useEffect(() => {
    const controller = new AbortController()
    setError(false)
    setPage(undefined)
    const timer = setTimeout(() => {
      getTargetAssets({
        search: search.trim(), sort: 'recent', offset, limit: PAGE, include_services: true,
        archived_only: view === 'archived' || undefined, activity: view === 'scanning' ? 'scanning' : undefined,
      }, controller.signal).then(response => {
        if (!Array.isArray(response.targets)) throw new Error('Missing targets')
        if (!controller.signal.aborted) setPage(response)
      }).catch(() => { if (!controller.signal.aborted) setError(true) })
    }, search ? 250 : 0)
    return () => { controller.abort(); clearTimeout(timer) }
  }, [search, view, offset, retry])
  return <Card className="no-print min-w-0 p-3">
    <Field label="Search targets">
      <Input type="search" maxLength={200} placeholder="Name or host" value={search}
        onChange={e => { setSearch(e.target.value); setOffset(0) }} />
    </Field>
    <Select className="mt-2" aria-label="Target activity" value={view} onChange={e => { setView(e.target.value); setOffset(0) }}>
      <option value="active">Active targets</option>
      <option value="scanning">Scanning now</option>
      <option value="archived">Archived targets</option>
    </Select>
    {error ? <ErrorState message="Could not load targets." onRetry={() => setRetry(n => n + 1)} />
      : !page ? <TableSkeleton rows={4} cols={1} />
      : <>
        <ul aria-label="Investigation targets" className="mt-3 max-h-56 space-y-1 overflow-y-auto lg:max-h-[60vh]">
          {page.targets.filter(target => isTargetId(target.id)).map(target => {
            const { label, description } = targetChoiceLabel(target)
            return <li key={target.id}>
              <button type="button" aria-current={target.id === targetId || undefined} onClick={() => select(target.id)}
                className="block w-full rounded-md px-2 py-2 text-left text-sm text-gray-200 hover:bg-gray-800 focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-blue-500 aria-current:bg-blue-500/15 aria-current:text-blue-200">
                <span className="block truncate font-medium" title={description || label}>{label}</span>
                {description && <span className="block truncate text-xs text-gray-400">{description}</span>}
                <span className="block text-xs text-gray-400">{!target.is_active ? 'Archived' : target.scanning ? 'Scanning now' : relativeTime(target.last_scanned_at) || 'No scan date'}</span>
              </button>
            </li>
          })}
        </ul>
        {!page.targets.length && <p className="py-3 text-sm text-gray-400">No targets on this page.</p>}
        {(offset > 0 || page.total > PAGE) && <div className="mt-3 flex flex-wrap items-center justify-between gap-1">
          <Button variant="secondary" size="sm" disabled={!offset} onClick={() => setOffset(offset - PAGE)}>Previous</Button>
          <Button variant="secondary" size="sm" disabled={offset + PAGE >= page.total} onClick={() => setOffset(offset + PAGE)}>Next</Button>
        </div>}
      </>}
  </Card>
}
