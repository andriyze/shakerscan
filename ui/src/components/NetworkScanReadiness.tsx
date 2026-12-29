'use client'

import { useState } from 'react'
import { LoaderCircle } from 'lucide-react'
import { Card } from '@/components/ui'
import { getDeviceReadiness } from '@/lib/api'
import { networkReadinessPresentation } from '@/lib/networkReadiness.mjs'
import { usePoll } from '@/lib/usePoll'

export type NetworkReadiness = {
  status: string
  message?: string | null
  remedy?: string | null
}

const READINESS_LIVE_REFRESH_MS = 3_000
const READINESS_IDLE_REFRESH_MS = 60_000

/** Only live actions wait for capacity. A worker outage must not stall or reload saved data. */
export function useNetworkReadiness(active = true) {
  const [enabled, setEnabled] = useState(true)
  const [readinessState, setReadinessState] = useState<NetworkReadiness | null>(null)
  const workerReady = enabled && readinessState?.status === 'ready'
  usePoll(async (signal) => {
    try {
      const readiness = await getDeviceReadiness(AbortSignal.any([signal, AbortSignal.timeout(10_000)]))
      if (signal.aborted) return
      setEnabled(readiness.enabled)
      setReadinessState(readiness)
    } catch (error) {
      if (signal.aborted) return
      setReadinessState({
        status: 'not_ready',
        message: 'Network scanning availability could not be checked. Saved services and results are still accessible.',
      })
      throw error
    }
  }, { intervalMs: READINESS_LIVE_REFRESH_MS, idleIntervalMs: READINESS_IDLE_REFRESH_MS, live: !workerReady, enabled: active })
  return { enabled, workerReady, readinessState }
}

export function NetworkScanReadiness({ readiness }: { readiness: NetworkReadiness | null }) {
  const presentation = networkReadinessPresentation(readiness)
  if (!presentation) return null
  return (
    <Card className={`mb-4 p-4 text-sm ${presentation.starting ? 'border-blue-500/20 bg-blue-500/5 text-blue-200' : 'border-amber-500/20 bg-amber-500/5 text-amber-200'}`} role={presentation.role}>
      <div className="flex items-center gap-2">
        {presentation.starting && <LoaderCircle className="h-4 w-4 animate-spin" aria-hidden="true" />}
        <span>{presentation.message}</span>
      </div>
      {presentation.remedy && <details className="mt-3 text-gray-400">
        <summary className="cursor-pointer text-xs">Troubleshooting</summary>
        <p className="mt-2">{presentation.remedy}</p>
      </details>}
    </Card>
  )
}
