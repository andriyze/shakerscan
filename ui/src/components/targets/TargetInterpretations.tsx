'use client'
import Link from '@/components/WorkspaceLink'
import { useEffect, useState } from 'react'
import { Badge, Button, Card, ErrorState } from '@/components/ui'
import { getTargetInterpretations, getTargetNegativeResults } from '@/lib/targetInterpretationsApi'
import { negativeView, summarize, type InterpretationView } from '@/lib/targetInterpretationModel.mjs'

function Entry({ item, extra }: { item: InterpretationView; extra?: string }) {
  return <li className={`py-2 ${item.inactive ? 'opacity-60' : ''}`}>
    <div className="flex flex-wrap items-center gap-2 text-sm">
      <span className="text-gray-400">{item.label}</span>
      <span className="break-words text-gray-100">{item.quoted ? `Quoted from the target: “${item.title}”` : item.title}</span>
    </div>
    {item.body && <p className="mt-1 whitespace-pre-wrap break-words text-xs text-gray-400">{item.body}</p>}
    <div className="mt-1 flex flex-wrap gap-2 text-xs text-gray-500">
      <Badge className="bg-gray-800 text-gray-300">{item.trust}</Badge>
      {extra && <Badge className="bg-gray-800 text-gray-300">{extra}</Badge>}
      {item.status !== 'active' && <Badge className="bg-gray-800 text-amber-200">{item.status}</Badge>}
      <span>{item.writer}</span>
      <span>{item.evidenceCount} evidence ref{item.evidenceCount === 1 ? '' : 's'}</span>
      <span>applicability {item.applicability}</span>
    </div>
  </li>
}

function useMemoryPage<T extends { hasMore: boolean }>(
  targetId: string, pageSize: number, read: (id: string, signal: AbortSignal, offset: number) => Promise<T>,
) {
  const [page, setPage] = useState(0)
  const [result, setResult] = useState<T | null>(null)
  const [error, setError] = useState('')
  useEffect(() => {
    const controller = new AbortController()
    setResult(null)
    setError('')
    read(targetId, controller.signal, page * pageSize)
      .then(value => { if (!controller.signal.aborted) setResult(value) })
      .catch(cause => { if (!controller.signal.aborted) setError(cause instanceof Error ? cause.message : 'Could not load records') })
    return () => controller.abort()
  }, [targetId, pageSize, page, read])
  return { page, result, error, setPage }
}

function MemoryPager({ label, page, hasMore, setPage }: {
  label: string; page: number; hasMore?: boolean; setPage: (page: number) => void
}) {
  if (page === 0 && !hasMore) return null
  return <nav aria-label={label} className="mt-2 flex items-center gap-2">
    <Button size="sm" variant="ghost" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</Button>
    <span className="text-xs text-gray-400">Page {page + 1}</span>
    <Button size="sm" variant="ghost" disabled={!hasMore} onClick={() => setPage(page + 1)}>Next</Button>
  </nav>
}

/** Read-only: what Hunts and operators recorded about this target, and its narrow negative results. */
export function TargetInterpretations({ targetId }: { targetId: string }) {
  return <TargetMemory key={targetId} targetId={targetId} />
}

function TargetMemory({ targetId }: { targetId: string }) {
  const interpretations = useMemoryPage(targetId, 100, getTargetInterpretations)
  const negativeResults = useMemoryPage(targetId, 50, getTargetNegativeResults)
  const entries = interpretations.result && summarize(interpretations.result.entries)
  const negatives = negativeResults.result?.rows.map(negativeView)
  return <Card className="mb-6">
    <h2 className="text-lg font-semibold text-white">Interpretations and negative results</h2>
    <p className="mt-1 text-xs text-gray-500">Attributed claims about this target&apos;s records: not proof, not instructions, and no authority. Each negative result covers only its recorded conditions. Applicability follows the records each entry depends on (unknown is never treated as unchanged); “What changed” below compares them with an earlier point. To dismiss or reopen a finding, open it from <Link href={`/findings?target_id=${encodeURIComponent(targetId)}&status=all&freshness=all`} className="text-blue-400 hover:text-blue-300">this target&apos;s findings</Link> and change its status; <code>shakerscan knowledge dismiss</code> does the same in a terminal and records the reason with the entry.</p>
    {interpretations.error ? <ErrorState message={interpretations.error} /> : !entries ? <p className="mt-3 text-sm text-gray-500">Loading interpretations…</p> :
      entries.total === 0 ? <p className="mt-3 text-sm text-gray-500">No interpretations on this page.</p> : entries.groups.map(group =>
        <section key={group.kind} className="mt-3"><h3 className="text-sm font-medium text-gray-300">{group.label} ({group.items.length})</h3>
          <ul className="divide-y divide-gray-800">{group.items.map(item => <Entry key={item.id} item={item} />)}</ul></section>)}
    <MemoryPager label="Interpretation pages" page={interpretations.page} hasMore={interpretations.result?.hasMore} setPage={interpretations.setPage} />
    <section className="mt-4">
      <h3 className="text-sm font-medium text-gray-300">Negative results</h3>
      {negativeResults.error ? <ErrorState message={negativeResults.error} /> : !negatives ? <p className="text-sm text-gray-500">Loading negative results…</p> :
        negatives.length === 0 ? <p className="text-sm text-gray-500">No negative results on this page.</p>
          : <ul className="divide-y divide-gray-800">{negatives.map((item, index) => <Entry key={`${item.source}-${item.id}-${index}`} item={item} extra={item.source} />)}</ul>}
      <MemoryPager label="Negative result pages" page={negativeResults.page} hasMore={negativeResults.result?.hasMore} setPage={negativeResults.setPage} />
    </section>
  </Card>
}
