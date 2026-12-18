'use client'

import { useEffect, useState } from 'react'
import { copyText } from '@/lib/copyText'

export interface ExecutionLocationItem {
  id: string
  kind: 'server' | 'pool' | 'agent' | string
  name: string
  status?: string
  exit_ip?: string | null
  exit_ips?: string[]
  provider?: string
  region?: string
  online_members?: number
  total_members?: number
}

interface ExecutionLocationFieldProps {
  value: string
  onChange: (value: string) => void
  ariaLabel?: string
}

declare global {
  interface Window {
    __SHAKERSCAN_NATIVE_LOCATION_UI__?: boolean
  }
}

function formatLocationOption(loc: ExecutionLocationItem): string {
  const ips = (loc.exit_ips && loc.exit_ips.length ? loc.exit_ips : loc.exit_ip ? [loc.exit_ip] : []).filter(Boolean)
  const ipText = ips.length ? ` · IP ${ips.slice(0, 2).join(', ')}${ips.length > 2 ? ` +${ips.length - 2}` : ''}` : ''
  const metaParts: string[] = []
  if (loc.provider && loc.provider !== 'server') metaParts.push(loc.provider.toUpperCase())
  if (loc.region) metaParts.push(loc.region)
  if (loc.kind === 'pool' && typeof loc.total_members === 'number') {
    metaParts.push(`${loc.online_members ?? 0}/${loc.total_members} ready`)
  } else if (loc.status && loc.status !== 'online' && loc.status !== 'active' && loc.status !== 'ready') {
    metaParts.push(loc.status)
  }
  const metaText = metaParts.length ? ` (${metaParts.join(', ')})` : ''
  return `${loc.name}${metaText}${ipText}`
}

function normalizeExecutionLocations(data: unknown): ExecutionLocationItem[] {
  if (!data || typeof data !== 'object') return []
  const record = data as Record<string, unknown>
  if (Array.isArray(record.locations)) {
    return (record.locations as ExecutionLocationItem[]).filter((item) => Boolean(item && item.id))
  }
  const items: ExecutionLocationItem[] = []
  const base = record.base as Record<string, unknown> | undefined
  if (base && typeof base === 'object') {
    items.push({
      id: String(base.location || 'base'),
      kind: 'server',
      name: String(base.name || 'ShakerScan Server'),
      status: String(base.status || 'active'),
      exit_ip: typeof base.exit_ip === 'string' ? base.exit_ip : null,
    })
  }
  if (Array.isArray(record.pools)) {
    for (const raw of record.pools) {
      if (!raw || typeof raw !== 'object') continue
      const p = raw as Record<string, unknown>
      const slug = String(p.slug || '')
      const id = String(p.location || (slug ? `pool:${slug}` : ''))
      if (!id) continue
      items.push({
        id,
        kind: 'pool',
        name: String(p.name || slug || id),
        status: String(p.status || (p.paused ? 'paused' : 'active')),
        exit_ips: Array.isArray(p.exit_ips) ? p.exit_ips.map(String).filter(Boolean) : [],
        provider: typeof p.provider === 'string' ? p.provider : undefined,
        region: typeof p.region === 'string' ? p.region : undefined,
        online_members: typeof p.active_member_count === 'number' ? p.active_member_count : undefined,
        total_members: typeof p.member_count === 'number' ? p.member_count : undefined,
      })
    }
  }
  if (Array.isArray(record.agents)) {
    for (const raw of record.agents) {
      if (!raw || typeof raw !== 'object') continue
      const a = raw as Record<string, unknown>
      const slug = String(a.slug || '')
      const id = String(a.location || slug)
      if (!id) continue
      items.push({
        id,
        kind: 'agent',
        name: String(a.name || slug || id),
        status: String(a.status || ''),
        exit_ip: typeof a.exit_ip === 'string' ? a.exit_ip : null,
        region: typeof a.region === 'string' ? a.region : undefined,
      })
    }
  }
  return items
}

export function ExecutionLocationField({
  value,
  onChange,
  ariaLabel = 'Execution location (Network Agent)',
}: ExecutionLocationFieldProps) {
  const [locations, setLocations] = useState<ExecutionLocationItem[] | null>(null)
  const [copied, setCopied] = useState(false)

  useEffect(() => {
    if (
      typeof document === 'undefined' ||
      !document.querySelector('script[src*="/_enterprise/"]')
    ) {
      return
    }
    let active = true
    fetch('/_enterprise/execution-locations', {
      credentials: 'same-origin',
      headers: { Accept: 'application/json' },
    })
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (!active || !data) return
        const items = normalizeExecutionLocations(data)
        const remote = items.filter((item) => item && item.id && item.id !== 'base')
        if (remote.length > 0) {
          if (typeof window !== 'undefined') window.__SHAKERSCAN_NATIVE_LOCATION_UI__ = true
          setLocations(items)
        }
      })
      .catch(() => {
        // Standalone OSS or unconfigured gateway: stay hidden cleanly.
      })
    return () => {
      active = false
    }
  }, [])

  if (!locations) return null

  const pools = locations.filter((item) => item.kind === 'pool' || item.id.startsWith('pool:'))
  const agents = locations.filter(
    (item) => item.id !== 'base' && item.kind !== 'pool' && !item.id.startsWith('pool:'),
  )
  const server = locations.find((item) => item.id === 'base')
  const selected = locations.find((item) => item.id === (value || 'base'))
  const selectedIps = (
    selected?.exit_ips?.length ? selected.exit_ips : selected?.exit_ip ? [selected.exit_ip] : []
  ).filter(Boolean)

  const handleCopyIps = () => {
    if (!selectedIps.length) return
    copyText(selectedIps.join(', ')).then((res) => {
      if (!res.ok) return
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    }).catch(() => {})
  }

  return (
    <div className="mt-3 rounded-lg border border-gray-800 bg-gray-950/60 p-3">
      <div className="flex items-center justify-between gap-2">
        <label className="block flex-1 text-sm text-gray-300">
          Execution location (Network Agent)
          <select
            aria-label={ariaLabel}
            value={value}
            onChange={(event) => onChange(event.target.value)}
            className="mt-1 w-full rounded-lg border border-gray-700 bg-gray-950 px-3 py-2 text-sm text-white"
          >
            <option value="">
              {server ? `ShakerScan Server (default)${server.exit_ip ? ` · IP ${server.exit_ip}` : ''}` : 'ShakerScan Server (default)'}
            </option>
            <option value="base">Force ShakerScan Server (override target pin)</option>
            {pools.length > 0 && (
              <optgroup label="Egress Pools (IP rotation)">
                {pools.map((loc) => (
                  <option key={loc.id} value={loc.id}>
                    {formatLocationOption(loc)}
                  </option>
                ))}
              </optgroup>
            )}
            {agents.length > 0 && (
              <optgroup label="Network Agents">
                {agents.map((loc) => (
                  <option key={loc.id} value={loc.id}>
                    {formatLocationOption(loc)}
                  </option>
                ))}
              </optgroup>
            )}
          </select>
        </label>
      </div>
      <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-xs text-gray-400">
        <span>
          {value
            ? `Traffic will egress through ${selected?.name || value}.`
            : 'Runs from the ShakerScan server by default (or the target\u2019s pinned location, if set).'}
        </span>
        <div className="flex items-center gap-2">
          {selectedIps.length > 0 && (
            <>
              <span className="rounded bg-gray-900 px-2 py-0.5 font-mono text-[11px] text-emerald-300 border border-gray-700">
                Exit IP: {selectedIps.join(', ')}
              </span>
              <button
                type="button"
                onClick={handleCopyIps}
                className="rounded border border-gray-700 bg-gray-900 px-2 py-0.5 text-[11px] text-gray-300 hover:bg-gray-800 hover:text-white"
              >
                {copied ? 'Copied' : 'Copy IP'}
              </button>
            </>
          )}
          <a
            href="/_enterprise/#network-agents"
            className="text-blue-400 underline hover:text-blue-300"
          >
            Manage agents
          </a>
        </div>
      </div>
    </div>
  )
}
