'use client'

import { useCallback, useEffect, useMemo, useState } from 'react'
import Link from '@/components/WorkspaceLink'
import { History } from 'lucide-react'
import { getExposureChanges, type ExposureChangeCategory, type ExposureChangesResponse } from '@/lib/api'
import styles from './exposure.module.css'

type AnchorMode = '7d' | '30d' | 'visit'

// Capture "previous visit" once per browser tab: the first mount stamps the
// current time into localStorage and keeps the prior stamp as this session's
// anchor, so refreshes within the same tab don't erase the delta window.
function useLastVisitAnchor(storageKey: string): string | null {
  const [anchor, setAnchor] = useState<string | null>(null)
  useEffect(() => {
    try {
      const lastVisitKey = `shakerscan-${storageKey}-last-visit`
      const sessionAnchorKey = `shakerscan-${storageKey}-visit-anchor`
      let sessionAnchor = sessionStorage.getItem(sessionAnchorKey)
      if (sessionAnchor === null) {
        sessionAnchor = localStorage.getItem(lastVisitKey) ?? ''
        sessionStorage.setItem(sessionAnchorKey, sessionAnchor)
      }
      localStorage.setItem(lastVisitKey, new Date().toISOString())
      setAnchor(sessionAnchor || null)
    } catch {
      // Storage unavailable (private mode etc.) — day windows still work.
    }
  }, [storageKey])
  return anchor
}

const TILE_TONES: Record<string, string> = {
  new_assets: 'text-teal-300',
  new_critical: 'text-red-300',
  new_high: 'text-orange-300',
  resolved: 'text-emerald-300',
  failed_scans: 'text-red-200',
  went_stale: 'text-yellow-300',
}

function exampleTitle(category: ExposureChangeCategory): string | undefined {
  if (category.examples.length === 0) return undefined
  return category.examples
    .map((example) => (example.detail ? `${example.label} (${example.detail})` : example.label))
    .join('\n')
}

function ChangeTile({ category }: { category: ExposureChangeCategory }) {
  const tone = category.count > 0 ? TILE_TONES[category.key] || 'text-gray-200' : 'text-gray-600'
  const first = category.examples[0]
  const body = (
    <>
      <div className={`text-lg font-semibold tabular-nums ${tone}`}>{category.count.toLocaleString()}</div>
      <div className="text-[10px] uppercase tracking-wide text-gray-600">{category.label}</div>
      {first && category.count > 0 && (
        <div className="mt-0.5 truncate text-[11px] leading-4 text-gray-500">{first.label}</div>
      )}
    </>
  )
  if (category.href && category.count > 0) {
    return (
      <Link
        href={category.href}
        title={exampleTitle(category)}
        className="min-w-0 rounded-sm px-2.5 py-2 transition-colors hover:bg-gray-800/60 focus:outline-hidden focus-visible:ring-2 focus-visible:ring-blue-500"
      >
        {body}
      </Link>
    )
  }
  return <div className="min-w-0 px-2.5 py-2">{body}</div>
}

export function ChangesStrip({ rootDomain, storageKey = 'exposure' }: { rootDomain?: string; storageKey?: string }) {
  const lastVisit = useLastVisitAnchor(storageKey)
  const [mode, setMode] = useState<AnchorMode>('7d')
  const [data, setData] = useState<ExposureChangesResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const [reloadTick, setReloadTick] = useState(0)
  // Round visit-mode timestamps to 60s UTC boundaries so concurrent Dashboard / Exposure
  // loads hit the server's short-TTL delta cache instead of running uncached scans.
  const visitSince = useMemo(() => {
    if (mode !== 'visit' || !lastVisit) return null
    const parsed = Date.parse(lastVisit)
    if (Number.isNaN(parsed)) return lastVisit
    return new Date(Math.floor(parsed / 60_000) * 60_000).toISOString()
  }, [mode, lastVisit])
  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true)
    try {
      const res = await getExposureChanges({
        root_domain: rootDomain || undefined,
        since: visitSince || undefined,
        days: mode === '30d' ? 30 : 7,
      }, signal)
      if (signal?.aborted) return
      setData(res)
      setError(null)
    } catch (err) {
      if (signal?.aborted || (err instanceof Error && err.name === 'AbortError')) return
      setError(err instanceof Error ? err.message : 'Failed to load changes')
    } finally {
      if (!signal?.aborted) setLoading(false)
    }
  }, [rootDomain, mode, visitSince])

  useEffect(() => {
    const controller = new AbortController()
    void load(controller.signal)
    return () => controller.abort()
  }, [load, reloadTick])

  const modeButton = (value: AnchorMode, label: string) => (
    <button
      key={value}
      type="button"
      aria-pressed={mode === value}
      onClick={() => setMode(value)}
      className={`rounded px-2 py-0.5 text-[11px] transition-colors focus:outline-hidden focus-visible:ring-2 focus-visible:ring-blue-500 ${
        mode === value ? 'bg-teal-500/15 text-teal-200 ring-1 ring-teal-400/40' : 'text-gray-500 hover:bg-gray-800/60 hover:text-gray-300'
      }`}
    >
      {label}
    </button>
  )

  return (
    <div className={`${styles.module} ${styles.corners} p-3`}>
      <div className="flex flex-wrap items-start gap-x-3 gap-y-2">
        <div className="mr-1 flex shrink-0 items-center gap-2">
          <History className="h-3.5 w-3.5 text-teal-200/50" aria-hidden="true" />
          <div>
            <div className={`${styles.displayTitle} text-xs uppercase tracking-wide text-gray-400`}>What changed</div>
            <div className="flex items-center gap-1 text-[11px] text-gray-600">
              {modeButton('7d', '7d')}
              {modeButton('30d', '30d')}
              {lastVisit && modeButton('visit', 'Since last visit')}
            </div>
          </div>
        </div>
        {error ? (
          <div className="flex items-center gap-2 text-xs text-gray-500">
            {error}
            <button
              type="button"
              onClick={() => setReloadTick((n) => n + 1)}
              className="rounded-sm px-2 py-0.5 text-teal-300 hover:bg-gray-800/60 focus:outline-hidden focus-visible:ring-2 focus-visible:ring-blue-500"
            >
              Retry
            </button>
          </div>
        ) : loading && !data ? (
          <div className="flex gap-3">
            {Array.from({ length: 5 }).map((_, i) => (
              <div key={i} className="h-10 w-24 animate-pulse rounded-sm bg-gray-800/50" />
            ))}
          </div>
        ) : data && data.total_changes === 0 ? (
          <span className="text-xs text-gray-600">No changes in this window.</span>
        ) : (
          <div className="grid min-w-0 flex-1 grid-cols-2 gap-1 sm:grid-cols-3 xl:grid-cols-6">
            {data?.categories.map((category) => <ChangeTile key={category.key} category={category} />)}
          </div>
        )}
      </div>
    </div>
  )
}
