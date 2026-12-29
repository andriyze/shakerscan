'use client'

import { useRef, useState } from 'react'
import { Button } from '@/components/ui'
import { inventoryCommand, readInventoryReport } from '@/lib/softwareInventory.mjs'

const PAGE_SIZE = 25
type ReadResult = Awaited<ReturnType<typeof readInventoryReport>>

export function SoftwareInventoryReport({ targetId }: { targetId: string }) {
  const request = useRef(0)
  const [result, setResult] = useState<ReadResult | null>(null)
  const [loading, setLoading] = useState(false)
  const [query, setQuery] = useState('')
  const [page, setPage] = useState(0)
  const command = inventoryCommand(targetId)
  if (!command) return null

  async function select(file?: File) {
    const current = ++request.current
    setResult(null)
    setQuery('')
    setPage(0)
    setLoading(Boolean(file))
    if (!file) return
    const next = await readInventoryReport(file, targetId)
    if (request.current !== current) return
    setResult(next)
    setLoading(false)
  }

  const report = result?.report
  const search = query.trim().toLowerCase()
  const rows = report?.packages.filter(row => !search || Object.values(row).some(value => value.toLowerCase().includes(search))) ?? []
  const offset = page * PAGE_SIZE
  return <details className="mb-6 rounded-lg border border-gray-800 bg-gray-900/30 text-sm text-gray-300">
    <summary className="cursor-pointer p-4 font-medium text-white">Customer software inventory</summary>
    <div className="space-y-3 border-t border-gray-800 p-4">
      <p>Generate a report on the engine host from CycloneDX, SPDX or native JSON. In a source checkout, use <code>./scanner.sh</code> in place of <code>shakerscan</code>.</p>
      <pre className="overflow-x-auto rounded-sm bg-gray-950 p-3 text-xs"><code>{command}</code></pre>
      <p className="text-xs text-gray-400">Open the resulting JSON here. It stays in this browser tab and is discarded when you leave the target.</p>
      <div className="flex flex-wrap items-center gap-3">
        <label className="flex flex-wrap items-center gap-3">Open inventory report
          <input type="file" accept=".json,application/json" className="max-w-full text-xs file:mr-2 file:cursor-pointer file:rounded-sm file:bg-gray-800 file:px-3 file:py-2 file:text-gray-100"
            onChange={event => {
              const file = event.currentTarget.files?.[0]
              event.currentTarget.value = ''
              if (file) void select(file)
            }} />
        </label>
        {(loading || result) && <Button type="button" size="sm" variant="secondary" onClick={() => void select()}>Clear report</Button>}
      </div>
      {loading && <p role="status">Reading report…</p>}
      {result?.error && <p role="alert" className="text-amber-200">{result.error}</p>}
      {report && <>
        <p className="text-xs text-gray-400">{report.format.toUpperCase()} · {report.packages.length} {report.packages.length === 1 ? 'package' : 'packages'} · Generated {report.generated}</p>
        <p className="break-all text-xs text-gray-400">Source file SHA-256 <code>{report.digest}</code></p>
        <p className="text-xs text-amber-200">{report.available
          ? 'Candidate CVEs need verification. An empty match list cannot rule out exposure.'
          : 'Advisory snapshot unavailable. Only the supplied inventory can be reviewed.'}</p>
        <input type="search" aria-label="Search packages or CVEs" placeholder="Search packages or CVEs"
          value={query} onChange={event => { setQuery(event.target.value); setPage(0) }}
          className="w-full rounded-sm border border-gray-700 bg-gray-950 px-3 py-2 sm:max-w-sm" />
        {rows.length === 0 ? <p role="status">No matching packages.</p> : <div className="overflow-x-auto">
          <table aria-label="Customer software packages" className="w-full text-left">
            <thead className="text-xs text-gray-400"><tr><th>Package / vendor</th><th>Version</th><th>Advisory review</th></tr></thead>
            <tbody className="divide-y divide-gray-800">{rows.slice(offset, offset + PAGE_SIZE).map((row, index) =>
              <tr key={offset + index} className="align-top">
                <td className="max-w-xs break-words py-2 pr-3 text-gray-100">{row.name}
                  <div className="text-xs text-gray-400">{row.vendor}</div>
                  {row.identifiers && <details className="mt-1 text-xs text-gray-400">
                    <summary className="cursor-pointer">Identifiers</summary>
                    <code className="whitespace-pre-wrap break-all">{row.identifiers}</code>
                  </details>}
                </td>
                <td className="max-w-xs break-words py-2 pr-3 font-mono">{row.version || 'Unknown'}
                  {row.comparison && <div className="text-xs text-gray-400">Compared as {row.comparison}</div>}
                </td>
                <td className="py-2">{row.review}<div className="text-xs text-gray-400">{row.candidates}</div></td>
              </tr>)}</tbody>
          </table>
        </div>}
        {rows.length > PAGE_SIZE && <div className="flex items-center gap-3">
          <Button type="button" size="sm" variant="secondary" disabled={!page} onClick={() => setPage(page - 1)}>Previous</Button>
          <span role="status">{offset + 1}–{Math.min(offset + PAGE_SIZE, rows.length)} of {rows.length}</span>
          <Button type="button" size="sm" variant="secondary" disabled={offset + PAGE_SIZE >= rows.length} onClick={() => setPage(page + 1)}>Next</Button>
        </div>}
      </>}
    </div>
  </details>
}
