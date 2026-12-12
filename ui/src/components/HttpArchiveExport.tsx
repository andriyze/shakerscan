'use client'

import { pathSegment } from '@/lib/apiPath.mjs'
import { useEffect, useRef, useState } from 'react'
import { Download, Search } from 'lucide-react'
import { API_URL } from '@/lib/api'
import { bodyWithheldLabel } from '@/lib/archiveBodies.mjs'
import { busyNotice, fetchRetryingBusy } from '@/lib/busyRetry.mjs'
import { Button, Card, Input, Select, useToast } from '@/components/ui'
import { collectArchiveExport, exportCapNotice, exportShortfallMessage } from '@/lib/httpArchiveExport.mjs'

type ArchiveFormat = 'transactions' | 'har'
/** 'har-raw' is the verbatim HAR; it needs the deployment's raw-export opt-in. */
type ExportKind = ArchiveFormat | 'har-raw'
type DownloadKind = ExportKind | 'hunt-record'

interface ArchivedTransaction {
  id: string
  capability_name?: string | null
  adapter?: string | null
  principal_slot?: string | null
  method?: string | null
  url?: string | null
  status_code?: number | null
  started_at?: string | null
  elapsed_ms?: number | null
  error?: string | null
  truncated?: boolean
  request?: { headers?: Record<string, string>; body?: string | null; sha256?: string | null; bytes?: number | null }
  response?: { headers?: Record<string, string>; body?: string | null; sha256?: string | null; bytes?: number | null }
  /** Bodies this export left out, and why: withheld, not absent. */
  payload_omitted?: string[] | null
  payload_omitted_reasons?: Record<string, string> | null
}

interface ArchiveDocument {
  fidelity: 'complete' | 'partial' | 'unknown' | 'unavailable'
  fidelity_detail: string
  total: number
  archive_total?: number
  /** Capabilities whose traffic the engine could not archive, split by reason. */
  capture_stats?: {
    unarchived_external_tool_capabilities?: string[]
    /** Every origin the archive holds a call or a pinned tunnel to (bounded; see the truncated flag). */
    destinations?: { origin: string; calls: number }[]
    destinations_truncated?: boolean
    /** Destinations a pinned tunnel refused: nothing was sent to them. */
    refused_destinations?: { destination: string; attempts: number }[]
  }
  /** Whether this deployment exports verbatim HAR; absent from servers that predate it. */
  raw_har?: { available: boolean; reason?: string | null }
  transactions: ArchivedTransaction[]
}

const PAGE_SIZE = 25

/** The server's refusal text, whether `detail` is a string or an object carrying one. */
export function refusalMessage(body: unknown, fallback: string): string {
  const detail = body && typeof body === 'object' ? (body as { detail?: unknown }).detail : undefined
  if (typeof detail === 'string' && detail.trim()) return detail
  if (detail && typeof detail === 'object') {
    const nested = (detail as { message?: unknown; detail?: unknown })
    if (typeof nested.message === 'string' && nested.message.trim()) return nested.message
    if (typeof nested.detail === 'string' && nested.detail.trim()) return nested.detail
  }
  return fallback
}

function fidelityClass(fidelity?: string): string {
  if (fidelity === 'complete') return 'bg-emerald-500/10 text-emerald-300'
  if (fidelity === 'partial') return 'bg-amber-500/10 text-amber-300'
  if (fidelity === 'unavailable') return 'bg-gray-800 text-gray-400'
  return 'bg-blue-500/10 text-blue-300'
}

function pretty(value: unknown): string {
  if (value === null || value === undefined || value === '') return 'None recorded'
  if (typeof value === 'string') return value
  return JSON.stringify(value, null, 2)
}

function TransactionDetail({ transaction }: { transaction: ArchivedTransaction }) {
  const status = transaction.status_code ?? (transaction.error ? 'error' : '—')
  const requestWithheld = bodyWithheldLabel(transaction, 'request')
  const responseWithheld = bodyWithheldLabel(transaction, 'response')
  return (
    <details className="rounded-lg border border-gray-800 bg-gray-950/60">
      <summary className="flex cursor-pointer list-none items-center gap-3 px-3 py-2 text-xs">
        <span className="w-14 shrink-0 rounded-sm bg-blue-500/10 px-1.5 py-0.5 text-center font-mono text-blue-300">
          {transaction.method || 'HTTP'}
        </span>
        <span className="w-10 shrink-0 font-mono text-gray-400">{status}</span>
        <span className="min-w-0 flex-1 truncate font-mono text-gray-300">{transaction.url || 'URL unavailable'}</span>
        {transaction.elapsed_ms !== null && transaction.elapsed_ms !== undefined && (
          <span className="shrink-0 text-gray-600">{transaction.elapsed_ms} ms</span>
        )}
      </summary>
      <div className="grid gap-3 border-t border-gray-800 p-3 lg:grid-cols-2">
        <div className="min-w-0">
          <p className="mb-1 text-[11px] font-medium uppercase tracking-wide text-gray-500">Request</p>
          <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-sm bg-black/30 p-2 text-[11px] text-gray-300">
            {pretty({ headers: transaction.request?.headers || {}, body: transaction.request?.body ?? null })}
          </pre>
          <p className="mt-1 break-all text-[10px] text-gray-600">
            {transaction.request?.bytes ?? 0} bytes{transaction.request?.sha256 ? ` · SHA-256 ${transaction.request.sha256}` : ''}
            {requestWithheld ? ` · ${requestWithheld}` : ''}
          </p>
        </div>
        <div className="min-w-0">
          <p className="mb-1 text-[11px] font-medium uppercase tracking-wide text-gray-500">Response</p>
          <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-sm bg-black/30 p-2 text-[11px] text-gray-300">
            {pretty({ headers: transaction.response?.headers || {}, body: transaction.response?.body ?? null })}
          </pre>
          <p className="mt-1 break-all text-[10px] text-gray-600">
            {transaction.response?.bytes ?? 0} bytes{transaction.response?.sha256 ? ` · SHA-256 ${transaction.response.sha256}` : ''}
            {responseWithheld ? ` · ${responseWithheld}` : ''}
          </p>
        </div>
        <p className="text-[11px] text-gray-500 lg:col-span-2">
          {transaction.capability_name || transaction.adapter || 'Unattributed adapter'}
          {transaction.principal_slot ? ` · ${transaction.principal_slot} principal` : ''}
          {transaction.started_at ? ` · ${new Date(transaction.started_at).toLocaleString()}` : ''}
          {transaction.truncated ? ' · stored body was truncated' : ''}
          {transaction.error ? ` · ${transaction.error}` : ''}
        </p>
      </div>
    </details>
  )
}

export default function HttpArchiveExport({
  ownerKind,
  ownerId,
  compact = false,
  browse = true,
  variant = 'card',
}: {
  ownerKind: 'scan' | 'hunt'
  ownerId: string
  compact?: boolean
  /** False when the page already lists the calls, leaving only the exports. */
  browse?: boolean
  /** 'menu' renders only an Export button whose menu offers the same downloads. */
  variant?: 'card' | 'menu'
}) {
  const toast = useToast()
  const [downloading, setDownloading] = useState<DownloadKind | null>(null)
  const [loading, setLoading] = useState(false)
  const [loaded, setLoaded] = useState(false)
  const [archive, setArchive] = useState<ArchiveDocument | null>(null)
  const [error, setError] = useState<string | null>(null)
  // A refused export stays on screen: a toast alone can be missed, and a silent failure was the bug.
  const [exportError, setExportError] = useState<string | null>(null)
  // Set while the server says every export slot is busy and the request waits to retry.
  const [busy, setBusy] = useState<string | null>(null)
  const whenBusy = { onBusy: (seconds: number | null) => setBusy(busyNotice(seconds)) }
  const [search, setSearch] = useState('')
  const [method, setMethod] = useState('')
  const [statusCode, setStatusCode] = useState('')
  const [offset, setOffset] = useState(0)
  const [menuOpen, setMenuOpen] = useState(false)
  // Opened from the keyboard: the menu appears at once instead of growing from its button.
  const [menuInstant, setMenuInstant] = useState(false)
  const menuRef = useRef<HTMLDivElement>(null)
  const ownerPath = ownerKind === 'scan' ? 'scans' : 'hunts'
  // Declared by the server with the archive. A server that predates the field keeps the option
  // and still answers a refusal, which is then shown rather than swallowed.
  const rawHarUnavailable = archive?.raw_har?.available === false
  const rawHarReason = archive?.raw_har?.reason || 'Verbatim HAR is disabled on this deployment; export the masked HAR instead.'

  const archiveUrl = (
    format: ArchiveFormat, pageOffset = 0, redaction: 'redacted' | 'raw' = 'redacted',
    limit = format === 'transactions' ? PAGE_SIZE : 10_000,
  ) => {
    const params = new URLSearchParams({
      format,
      redaction,
      limit: String(limit),
      offset: String(pageOffset),
    })
    if (search.trim()) params.set('search', search.trim())
    if (method) params.set('method', method)
    if (statusCode.trim()) params.set('status_code', statusCode.trim())
    return `${API_URL}/${ownerPath}/${pathSegment(ownerId)}/http-transactions?${params}`
  }

  const load = async (nextOffset = 0) => {
    setLoading(true)
    try {
      const response = await fetchRetryingBusy(archiveUrl('transactions', nextOffset), undefined, whenBusy)
      if (!response.ok) {
        const detail = await response.json().catch(() => null)
        throw new Error(refusalMessage(detail, `Archive request failed (${response.status})`))
      }
      const payload = await response.json() as Partial<ArchiveDocument>
      setArchive({
        ...payload,
        fidelity: typeof payload?.fidelity === 'string' ? payload.fidelity : 'unavailable',
        fidelity_detail: typeof payload?.fidelity_detail === 'string' ? payload.fidelity_detail : '',
        total: typeof payload?.total === 'number' ? payload.total : 0,
        transactions: Array.isArray(payload?.transactions) ? payload.transactions : [],
      } as ArchiveDocument)
      setOffset(nextOffset)
      setLoaded(true)
      setError(null)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not load request archive')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    void load(0)
    // Load fidelity immediately so a collapsed export cannot imply that a
    // partial archive is complete. Filters are intentionally user-triggered.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ownerKind, ownerId])

  const download = async (format: ExportKind) => {
    const raw = format === 'har-raw'
    if (raw && rawHarUnavailable) {
      setExportError(rawHarReason)
      return
    }
    if (raw && !window.confirm(
      'Raw HAR contains verbatim URLs, authentication headers, cookies, request bodies, and response data. Treat the downloaded file as sensitive. Continue?',
    )) return
    setDownloading(format)
    setExportError(null)
    try {
      let blob: Blob
      let shortfall: string | null = null
      if (format === 'transactions') {
        // The browse view pages 25 at a time; the export pages through every matching call.
        const exported = await collectArchiveExport(async (pageOffset, limit) => {
          const response = await fetchRetryingBusy(archiveUrl('transactions', pageOffset, 'redacted', limit), undefined, whenBusy)
          if (!response.ok) {
            const detail = await response.json().catch(() => null)
            throw new Error(refusalMessage(detail, `Export failed (${response.status})`))
          }
          return await response.json() as ArchiveDocument
        })
        shortfall = exportShortfallMessage(exported)
        // Compact: indentation alone roughly doubles a large archive's size in memory.
        try {
          blob = new Blob([JSON.stringify(exported)], { type: 'application/json' })
        } catch (cause) {
          if (cause instanceof RangeError) throw new Error('This archive is too large for one browser export. Narrow the filters (method, status or search) and export again.')
          throw cause
        }
      } else {
        const response = await fetchRetryingBusy(archiveUrl(raw ? 'har' : format, 0, raw ? 'raw' : 'redacted'), undefined, whenBusy)
        if (!response.ok) {
          const detail = await response.json().catch(() => null)
          throw new Error(refusalMessage(detail, `Export failed (${response.status})`))
        }
        blob = await response.blob()
      }
      const url = URL.createObjectURL(blob)
      const anchor = document.createElement('a')
      anchor.href = url
      anchor.download = `shakerscan-${ownerId}.${raw ? 'RAW.har' : format === 'har' ? 'masked.har' : 'json'}`
      document.body.appendChild(anchor)
      anchor.click()
      anchor.remove()
      URL.revokeObjectURL(url)
      if (shortfall) {
        setExportError(shortfall)
        toast.error(shortfall)
      } else {
        toast.success(raw ? 'Raw HAR export downloaded' : format === 'har' ? 'Masked HAR downloaded' : 'Request archive downloaded')
      }
    } catch (cause) {
      const message = cause instanceof Error && cause.message ? cause.message : 'Could not export request archive'
      setExportError(message)
      toast.error(message)
    } finally {
      setDownloading(null)
    }
  }

  const downloadHuntRecord = async () => {
    setDownloading('hunt-record')
    try {
      const response = await fetchRetryingBusy(`${API_URL}/hunts/${pathSegment(ownerId)}/record`, undefined, whenBusy)
      if (!response.ok) {
        const detail = await response.json().catch(() => null)
        throw new Error(refusalMessage(detail, `Hunt record export failed (${response.status})`))
      }
      const blob = await response.blob()
      const url = URL.createObjectURL(blob)
      const anchor = document.createElement('a')
      anchor.href = url
      anchor.download = `shakerscan-hunt-${ownerId}.json`
      document.body.appendChild(anchor)
      anchor.click()
      anchor.remove()
      URL.revokeObjectURL(url)
      toast.success('Full Hunt record downloaded')
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : 'Could not export the Hunt record')
    } finally {
      setDownloading(null)
    }
  }

  const externalTools = archive?.capture_stats?.unarchived_external_tool_capabilities ?? []
  const destinations = archive?.capture_stats?.destinations ?? []
  const refusedDestinations = archive?.capture_stats?.refused_destinations ?? []

  const body = (
    <>
      <div className="flex flex-wrap items-start gap-3">
        <div className="min-w-0 flex-1">
          <h2 className="text-sm font-semibold text-gray-200">HTTP request archive</h2>
          <p className="mt-1 text-xs text-gray-500">
            Browse masked JSON or download a HAR of the calls archived for this {ownerKind}.
            {archive && archive.fidelity !== 'complete' ? ' Not a full traffic capture: see the capture note.' : ''}
          </p>
          {externalTools.length > 0 && (
            <p className="mt-1 text-xs text-amber-300/80">
              External scanner tools ({externalTools.join(', ')}) send their traffic through an opaque tunnel; their requests are counted in the action receipts but not archived.
            </p>
          )}
          {destinations.length > 0 && (
            <p className="mt-1 text-xs text-gray-500" data-testid="archive-destinations">
              Destinations: {destinations.map((item) => `${item.origin} (${item.calls})`).join(', ')}
              {archive?.capture_stats?.destinations_truncated ? ', and more' : ''}
              {refusedDestinations.length > 0
                ? `. Refused by the pinned tunnel, nothing sent: ${refusedDestinations.map((item) => item.destination).join(', ')}`
                : ''}
            </p>
          )}
          {archive && (
            <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-gray-500">
              <span className={`rounded-sm px-2 py-0.5 ${fidelityClass(archive.fidelity)}`}>{archive.fidelity} capture</span>
              <span>{archive.fidelity_detail}</span>
            </div>
          )}
        </div>
        <div className="flex shrink-0 flex-wrap gap-2">
          {ownerKind === 'hunt' && (
            <Button size="sm" variant="secondary" onClick={downloadHuntRecord} disabled={downloading !== null}>
              <Download className="h-4 w-4" />{downloading === 'hunt-record' ? 'Preparing…' : 'Full Hunt record'}
            </Button>
          )}
          <Button size="sm" variant="secondary" onClick={() => download('transactions')} disabled={downloading !== null}
            title={archive ? exportCapNotice(archive.total) || `Every one of the ${archive.total} matching calls, masked, as one JSON file` : 'Every matching call, masked, as one JSON file'}>
            <Download className="h-4 w-4" />{downloading === 'transactions' ? 'Preparing…' : 'Requests JSON'}
          </Button>
          <Button size="sm" variant="secondary" onClick={() => download('har-raw')} disabled={downloading !== null || rawHarUnavailable}
            title={rawHarUnavailable ? rawHarReason : 'Verbatim traffic, credentials included, for replay in Burp or similar'}>
            <Download className="h-4 w-4" />{downloading === 'har-raw' ? 'Preparing…' : `Raw HAR 1.2${archive ? ` · ${archive.fidelity}` : ''}`}
          </Button>
          <Button size="sm" variant="ghost" onClick={() => download('har')} disabled={downloading !== null}
            title="Credentials, cookies and tokens masked; safe to share">
            <Download className="h-4 w-4" />{downloading === 'har' ? 'Preparing…' : 'HAR 1.2 (masked)'}
          </Button>
        </div>
      </div>
      {rawHarUnavailable && <p className="mt-2 text-xs text-gray-500">Raw HAR unavailable: {rawHarReason}</p>}
      {archive && exportCapNotice(archive.total) && <p className="mt-2 text-xs text-amber-300">{exportCapNotice(archive.total)}</p>}
      {busy && <p role="status" className="mt-2 text-xs text-amber-300">{busy}</p>}
      {exportError && <p role="alert" className="mt-2 text-xs text-red-300">{exportError}</p>}
      {browse && (
        <details className="mt-3 rounded-lg border border-gray-800 bg-gray-950/30" onToggle={(event) => { if (event.currentTarget.open && !loaded && !loading) void load(0) }}>
          <summary className="cursor-pointer px-3 py-2 text-xs font-medium text-blue-300">Browse recorded calls</summary>
          <div className="border-t border-gray-800 p-3">
            <form className="grid gap-2 sm:grid-cols-[minmax(12rem,1fr)_8rem_8rem_auto]" onSubmit={(event) => { event.preventDefault(); void load(0) }}>
              <div className="relative">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-gray-600" />
                <Input aria-label="Search archived calls" className="pl-9" value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Path, capability, adapter, or method" />
              </div>
              <Select aria-label="Filter archived calls by method" value={method} onChange={(event) => setMethod(event.target.value)}>
                <option value="">All methods</option>
                {['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].map((value) => <option key={value}>{value}</option>)}
              </Select>
              <Input aria-label="Filter archived calls by status" inputMode="numeric" value={statusCode} onChange={(event) => setStatusCode(event.target.value.replace(/\D/g, '').slice(0, 3))} placeholder="Status" />
              <Button size="sm" variant="secondary" type="submit" loading={loading}>Apply</Button>
            </form>

            {error && <p role="alert" className="mt-3 text-xs text-red-300">{error}</p>}
            {loading && !archive && <p className="mt-3 text-xs text-gray-500">Loading recorded calls…</p>}
            {archive && (
              <>
                <div className="mt-3 flex flex-wrap items-center gap-2 text-xs text-gray-500">
                  <span className={`rounded-sm px-2 py-0.5 ${fidelityClass(archive.fidelity)}`}>{archive.fidelity} capture</span>
                  <span>{archive.fidelity_detail}</span>
                  <span>· {archive.total} match{archive.total === 1 ? '' : 'es'} in {archive.archive_total ?? archive.total} recorded call{(archive.archive_total ?? archive.total) === 1 ? '' : 's'}</span>
                </div>
                {archive.transactions.length === 0 ? (
                  <p className="mt-3 rounded-sm bg-gray-950 p-3 text-xs text-gray-500">
                    {archive.fidelity === 'unavailable' ? 'No request archive is available for this historical run.' : 'No recorded calls match these filters.'}
                  </p>
                ) : (
                  <div className="mt-3 space-y-2">{archive.transactions.map((transaction) => <TransactionDetail key={transaction.id} transaction={transaction} />)}</div>
                )}
                {archive.total > PAGE_SIZE && (
                  <div className="mt-3 flex items-center justify-between">
                    <Button size="sm" variant="ghost" disabled={loading || offset === 0} onClick={() => void load(Math.max(0, offset - PAGE_SIZE))}>Previous</Button>
                    <span className="text-xs text-gray-600">{offset + 1}-{Math.min(offset + PAGE_SIZE, archive.total)} of {archive.total}</span>
                    <Button size="sm" variant="ghost" disabled={loading || offset + PAGE_SIZE >= archive.total} onClick={() => void load(offset + PAGE_SIZE)}>Next</Button>
                  </div>
                )}
              </>
            )}
          </div>
        </details>
      )}
    </>
  )

  useEffect(() => {
    if (!menuOpen) return
    const close = (event: MouseEvent | KeyboardEvent) => {
      if (event instanceof KeyboardEvent ? event.key === 'Escape' : !menuRef.current?.contains(event.target as Node)) setMenuOpen(false)
    }
    document.addEventListener('mousedown', close)
    document.addEventListener('keydown', close)
    return () => { document.removeEventListener('mousedown', close); document.removeEventListener('keydown', close) }
  }, [menuOpen])

  if (variant === 'menu') {
    const item = 'flex w-full flex-col items-start gap-0.5 rounded-md px-3 py-2 text-left hover:bg-gray-800 disabled:opacity-50'
    const choose = (action: () => Promise<void>) => { setMenuOpen(false); void action() }
    return <div ref={menuRef} className="relative">
      <Button size="sm" variant="secondary" aria-haspopup="menu" aria-expanded={menuOpen} onClick={event => { setExportError(null); setMenuInstant(event.detail === 0); setMenuOpen(open => !open) }} loading={downloading !== null}>
        <Download className="h-4 w-4" />Export
      </Button>
      {menuOpen && <div role="menu" aria-label="Export" data-instant={menuInstant || undefined} className="pop-in origin-top-right absolute right-0 z-30 mt-1 w-72 rounded-lg border border-gray-700 bg-gray-900 p-1 shadow-xl shadow-black/40">
        <button type="button" role="menuitem" className={item} onClick={() => choose(() => download('transactions'))}>
          <span className="text-sm text-gray-100">Requests JSON</span>
          <span className={`text-xs ${archive && exportCapNotice(archive.total) ? 'text-amber-300' : 'text-gray-500'}`}>{archive ? exportCapNotice(archive.total) || `All ${archive.total} matching calls; masked, safe to share` : 'Every matching call; masked, safe to share'}</span>
        </button>
        <button type="button" role="menuitem" className={item} disabled={rawHarUnavailable} title={rawHarUnavailable ? rawHarReason : undefined}
          onClick={() => choose(() => download('har-raw'))}>
          <span className="text-sm text-amber-200">{`Raw HAR 1.2${archive ? ` · ${archive.fidelity}` : ''}`}</span>
          <span className="text-xs text-gray-500">{rawHarUnavailable ? rawHarReason : 'Verbatim traffic for Burp or replay; sensitive'}</span>
        </button>
        <button type="button" role="menuitem" className={item} onClick={() => choose(() => download('har'))}>
          <span className="text-sm text-gray-100">HAR 1.2 (masked)</span>
          <span className="text-xs text-gray-500">Credentials, cookies and tokens masked; safe to share</span>
        </button>
        {ownerKind === 'hunt' && <button type="button" role="menuitem" className={item} onClick={() => choose(downloadHuntRecord)}>
          <span className="text-sm text-gray-100">Full Hunt record</span>
          <span className="text-xs text-gray-500">Decisions, actions and debrief as JSON</span>
        </button>}
      </div>}
      {busy && <p role="status" className="absolute right-0 mt-1 w-72 rounded-md border border-amber-900/60 bg-gray-900 p-2 text-xs text-amber-300">{busy}</p>}
      {exportError && <p role="alert" className="absolute right-0 mt-1 w-72 rounded-md border border-red-900/60 bg-gray-900 p-2 text-xs text-red-300">{exportError}</p>}
    </div>
  }

  if (compact) return <div className="rounded-lg border border-gray-800 bg-gray-950 p-3">{body}</div>
  return <Card className="mb-6 p-4">{body}</Card>
}
