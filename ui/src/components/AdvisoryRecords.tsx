'use client'

import { useEffect, useState } from 'react'
import { API_URL, getApiErrorMessage } from '@/lib/apiConfig'
import { pathSegment } from '@/lib/apiPath.mjs'

interface RecordRow {
  product?: string
  version?: string
  versions?: string[]
  versions_count?: number
  version_start_including?: string
  version_start_excluding?: string
  version_end_including?: string
  version_end_excluding?: string
  range_source: string
}

interface Detail {
  snapshot: { snapshot_sha256?: string }
  records: RecordRow[]
  records_truncated: boolean
  withheld?: { vendor_declared_ranges: number }
}

function versions(row: RecordRow) {
  const bounds = [
    row.version,
    row.version_start_including && `≥ ${row.version_start_including}`,
    row.version_start_excluding && `> ${row.version_start_excluding}`,
    row.version_end_including && `≤ ${row.version_end_including}`,
    row.version_end_excluding && `< ${row.version_end_excluding}`,
  ].filter(Boolean)
  const exact = row.versions || []
  const extra = (row.versions_count || 0) - exact.length
  return [...bounds, ...exact, extra > 0 ? `and ${extra} more listed versions` : null]
    .filter(Boolean).join(', ') || 'No versions listed'
}

export function AdvisoryRecords({ id, digest }: {id: string; digest?: string | null}) {
  const [data, setData] = useState<Detail | null>(null)
  const [error, setError] = useState('')
  useEffect(() => {
    const controller = new AbortController()
    setData(null)
    setError('')
    async function read() {
      const res = await fetch(`${API_URL}/exposure/advisories/${pathSegment(id)}`, {
        signal: controller.signal, cache: 'no-store',
      })
      if (!res.ok) throw new Error(await getApiErrorMessage(res, 'Unable to load advisory records'))
      const detail: Detail = await res.json()
      if (digest && digest !== detail.snapshot.snapshot_sha256) {
        throw new Error('The active snapshot has changed. Versions from the original snapshot are unavailable here.')
      }
      if (!controller.signal.aborted) setData(detail)
    }
    void read().catch(err => { if (!controller.signal.aborted) setError(err.message) })
    return () => controller.abort()
  }, [id, digest])
  if (error) return <p role="alert" className="text-amber-300">{error}</p>
  if (!data) return <p>Loading version records…</p>
  return <div className="space-y-2 text-xs text-gray-300">
    <p className="text-gray-400">Published affected versions by product. Applicability depends on the installation.</p>
    {data.records.map((row, index) => <div key={index} className="rounded border border-gray-800 bg-gray-950 p-3">
      <strong>{row.product || 'Product unspecified'}</strong>
      <span className="ml-2 text-gray-400">{row.range_source === 'cna' ? 'Vendor' : 'NVD'}</span>
      <p className="mt-1 max-h-32 overflow-auto break-words font-mono">{versions(row)}</p>
    </div>)}
    {data.records_truncated && <p>Showing the first {data.records.length} records.</p>}
    {data.withheld?.vendor_declared_ranges ? <p>Vendor ranges hidden by the current source settings.</p>
      : !data.records.length && <p>No version records in this snapshot.</p>}
  </div>
}

export function HuntAdvisoryRecords({ section }: {section: unknown}) {
  const seed = section as { items?: {cve_id: string; affected_versions?: string}[]
    intelligence?: {snapshot?: {snapshot_sha256?: string}} } | undefined
  const [selected, setSelected] = useState('')
  if (!Array.isArray(seed?.items) || !seed.items.length) return null
  const digest = seed.intelligence?.snapshot?.snapshot_sha256
  return <div className="mt-4 space-y-2 border-t border-gray-800 pt-3 text-xs">
    <h3 className="font-medium text-gray-200">Seeded advisory records</h3>
    {seed.items.map(item => <div key={item.cve_id}>
      <button type="button" aria-expanded={selected === item.cve_id} className="text-blue-300"
        onClick={() => setSelected(selected === item.cve_id ? '' : item.cve_id)}>
        {item.cve_id} · {selected === item.cve_id ? 'Hide versions' : 'View versions'}
      </button>
      {item.affected_versions && <p className="text-gray-400">At start · {item.affected_versions}</p>}
      {selected === item.cve_id && <div className="mt-2">
        {!digest && <p className="text-amber-300">Current snapshot only. The original digest was not recorded.</p>}
        <AdvisoryRecords id={item.cve_id} digest={digest} />
      </div>}
    </div>)}
  </div>
}
