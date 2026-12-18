'use client'

import { useEffect, useState } from 'react'
import { API_URL, getApiErrorMessage } from '@/lib/apiConfig'
import { Button, Card } from '@/components/ui'
import { AdvisoryRecords } from './AdvisoryRecords'

interface Catalog {
  snapshot_sha256: string
  unique_cves: number
  kev_count: number
  total: number
  items: {
    id: string; title: string | null; products: string[]; product_count: number
    severity: string; published: string | null; kev: boolean; records: number; withheld: number
  }[]
}

const initial = {search: '', product: '', severity: '', published_from: '', published_to: ''}
const input = 'mt-1 block w-full min-w-0 rounded-md border border-gray-700 bg-gray-950 px-2 py-2 text-sm text-gray-100'
const size = 25

export function AdvisoryCatalog({ digest }: {digest: string | null}) {
  const [filters, setFilters] = useState(initial)
  const [offset, setOffset] = useState(0)
  const [page, setPage] = useState<Catalog | null>(null)
  const [selected, setSelected] = useState('')
  const [error, setError] = useState('')
  const [retry, setRetry] = useState(0)
  const invalid = Boolean(filters.published_from && filters.published_to && filters.published_from > filters.published_to)
  function change(patch: Partial<typeof initial>) {
    setFilters(previous => ({ ...previous, ...patch }))
    setOffset(0)
  }

  useEffect(() => {
    setSelected('')
    setPage(null)
    setError('')
    if (invalid) return
    const controller = new AbortController()
    async function load() {
      const params = new URLSearchParams({offset: String(offset), limit: String(size)})
      for (const [key, value] of Object.entries(filters)) if (value.trim()) params.set(key, value.trim())
      const res = await fetch(`${API_URL}/exposure/advisories?${params}`, {signal: controller.signal, cache: 'no-store'})
      if (!res.ok) throw new Error(await getApiErrorMessage(res, 'Advisory catalog unavailable'))
      const result: Catalog = await res.json()
      if (digest && result.snapshot_sha256 !== digest) throw new Error('Snapshot changed. Refresh intelligence to reload the catalog.')
      if (!controller.signal.aborted) setPage(result)
    }
    const timer = window.setTimeout(() => {
      void load().catch(err => { if (!controller.signal.aborted) setError(err.message) })
    }, 200)
    return () => { clearTimeout(timer); controller.abort() }
  }, [digest, filters, invalid, offset, retry])

  return <Card>
    <div className="flex flex-wrap items-start justify-between gap-3">
      <div>
        <h3 className="text-base font-semibold text-gray-100">Advisory database</h3>
        <p className="mt-1 text-xs text-gray-400">One row per CVE. A CVE can have multiple product and version records.</p>
      </div>
      {page && <div className="flex flex-wrap gap-2 text-xs">
        <span className="rounded-md bg-sky-500/10 px-3 py-2 text-sky-200">{page.unique_cves.toLocaleString()} unique CVEs</span>
        <span className="rounded-md bg-amber-500/10 px-3 py-2 text-amber-200">{page.kev_count.toLocaleString()} known exploited (CISA KEV)</span>
      </div>}
    </div>
    <div className="mt-4 grid gap-3 text-xs text-gray-300 sm:grid-cols-2 xl:grid-cols-5">
      <label>CVE ID or title<input type="search" className={input} value={filters.search} placeholder="Search all CVEs" maxLength={160} onChange={e => change({search:e.target.value})} /></label>
      <label>Product<input type="search" className={input} value={filters.product} placeholder="All products" maxLength={120} onChange={e => change({product:e.target.value})} /></label>
      <label>Severity<select className={input} value={filters.severity} onChange={e => change({severity:e.target.value})}>
        <option value="">All severities</option>
        {['Critical','High','Medium','Low','Unknown'].map(s => <option key={s} value={s.toLowerCase()}>{s}</option>)}
      </select></label>
      <label>Published from<input className={input} type="date" value={filters.published_from} onChange={e => change({published_from:e.target.value})} /></label>
      <label>Published through<input className={input} type="date" value={filters.published_to} onChange={e => change({published_to:e.target.value})} /></label>
    </div>
    <div className="my-3 flex items-center justify-between gap-2 text-xs text-gray-400">
      <span role="status">{invalid ? 'Choose an end date on or after the start date.' : error ? '' : !page ? 'Loading catalog…' :
        page.total ? `Showing ${offset + 1}–${offset + page.items.length} of ${page.total.toLocaleString()} CVEs · newest first` : 'No matching CVEs'}</span>
      <button type="button" className="text-blue-300" onClick={() => change(initial)}>Reset filters</button>
    </div>
    {error && <p role="alert" className="text-sm text-amber-300">{error} <button className="underline" onClick={() => setRetry(n => n + 1)}>Retry</button></p>}
    <div className="max-h-[32rem] divide-y divide-gray-800 overflow-auto" key={offset}>
      {page?.items.map(row => <div key={row.id} className="py-3 text-xs">
        <button type="button" aria-expanded={selected === row.id} onClick={() => setSelected(selected === row.id ? '' : row.id)}
          className="grid w-full gap-2 rounded text-left hover:bg-gray-900 md:grid-cols-[11rem_1fr_8rem]">
          <span className="font-mono text-blue-300">{row.id}<span className="mt-1 block font-sans text-gray-400">{row.published || 'Date unavailable'}</span></span>
          <span className="min-w-0 break-words text-gray-200">{row.title || (row.withheld ? 'Vendor details disabled' : 'Title unavailable')}
            <span className="mt-1 block text-gray-400">{row.products.join(' · ')}{row.product_count > row.products.length && ` +${row.product_count - row.products.length} more`}</span>
          </span>
          <span className="capitalize text-gray-300 md:text-right">{row.severity}{row.kev && <b className="ml-2 text-amber-300">KEV</b>}
            <span className="mt-1 block normal-case text-blue-300">{selected === row.id ? 'Hide' : 'View'} {row.records} record{row.records === 1 ? '' : 's'}</span>
          </span>
        </button>
        {selected === row.id && <div className="mt-3"><AdvisoryRecords id={row.id} digest={page.snapshot_sha256} /></div>}
      </div>)}
    </div>
    {page && page.total > size && <div className="mt-3 flex items-center justify-between gap-2">
      <Button size="sm" variant="secondary" disabled={!offset} onClick={() => setOffset(offset-size)}>Previous</Button>
      <span className="text-xs text-gray-400">Page {offset/size + 1} of {Math.ceil(page.total/size)}</span>
      <Button size="sm" variant="secondary" disabled={offset+size >= page.total} onClick={() => setOffset(offset+size)}>Next</Button>
    </div>}
  </Card>
}
