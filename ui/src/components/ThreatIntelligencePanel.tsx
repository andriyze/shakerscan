'use client'

import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  Radio,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from 'lucide-react'
import { updateAutomationSettings } from '@/lib/api'
import { AdvisoryCatalog } from './AdvisoryCatalog'
import { copyText } from '@/lib/copyText'
import {
  getExposureBriefings,
  getExposureIntelStatus,
  installExposureIntelBundle,
  syncExposureIntelBundle,
  type ExposureBriefing,
  type ExposureBriefingCve,
  type ExposureBriefingsResponse,
  type ExposureIntelStatus,
} from '@/lib/serviceIntelligence'
import {
  filterBriefings,
  formatBriefingTitle,
  safeBriefingUrl,
  summarizeBriefings,
} from '@/lib/threatIntelFilter.mjs'
import { Button, Card, ToggleField, useToast } from '@/components/ui'

type SeverityFilter = 'all' | 'critical' | 'high' | 'medium' | 'low'

const SEVERITY_BADGE: Record<string, string> = {
  critical: 'border-red-500/40 bg-red-500/15 text-red-200',
  high: 'border-orange-500/40 bg-orange-500/15 text-orange-200',
  medium: 'border-amber-500/40 bg-amber-500/15 text-amber-200',
  low: 'border-sky-500/40 bg-sky-500/15 text-sky-200',
}

function severityBadgeClass(severity: string | null | undefined): string {
  const key = String(severity || '').toLowerCase()
  return SEVERITY_BADGE[key] || 'border-gray-700 bg-gray-800/70 text-gray-300'
}

function snapshotAge(generated?: string | null) {
  const elapsed = Date.now() - Date.parse(generated || '')
  if (!Number.isFinite(elapsed) || elapsed < 0) return ''
  const days = Math.floor(elapsed / 86400000)
  return days ? ` · ${days} day${days === 1 ? '' : 's'} ago` : ' · under 24 hours old'
}

function sourceLabel(source: string | null | undefined): string {
  if (source === 'external_bundle') return 'Signed external bundle'
  if (source === 'operator_pinned') return 'Operator-pinned snapshot'
  if (source === 'builtin') return 'Bundled image snapshot'
  return source || 'Snapshot'
}

function briefingSourceLabel(source: string | null | undefined): string {
  if (source === 'cloudflare_zero_wire') return 'Cloudflare Radar Zero Wire'
  return source || 'Curated briefing'
}

function formatTimestamp(iso: string | null | undefined): string {
  if (!iso) return 'Unknown'
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return iso
  return date.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

function formatEpss(epss: ExposureBriefingCve['epss']): string | null {
  if (!epss || typeof epss.score !== 'number') return null
  const pct = (epss.score * 100).toFixed(epss.score >= 0.1 ? 1 : 2)
  if (typeof epss.percentile === 'number') {
    return `${pct}% (P${Math.round(epss.percentile * 100)})`
  }
  return `${pct}%`
}

const CLI_INSTALL_COMMAND =
  'shakerscan intel install https://github.com/andriyze/shakerscan/releases/download/intel-latest/shakerscan-intel-latest.tar.gz'

export default function ThreatIntelligencePanel() {
  const toast = useToast()
  const fileInputRef = useRef<HTMLInputElement | null>(null)

  const [statusData, setStatusData] = useState<ExposureIntelStatus | null>(null)
  const [briefingsData, setBriefingsData] = useState<ExposureBriefingsResponse | null>(null)
  const [revision, setRevision] = useState(0)
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [savingToggle, setSavingToggle] = useState(false)
  const [uploading, setUploading] = useState(false)
  const [syncing, setSyncing] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [installMessage, setInstallMessage] = useState<string | null>(null)
  const [installError, setInstallError] = useState<string | null>(null)

  const [query, setQuery] = useState('')
  const [severity, setSeverity] = useState<SeverityFilter>('all')
  const [kevOnly, setKevOnly] = useState(false)
  const [withChecksOnly, setWithChecksOnly] = useState(false)

  const loadAbortRef = useRef<AbortController | null>(null)

  const loadData = useCallback(async (isRefresh = false) => {
    loadAbortRef.current?.abort()
    const controller = new AbortController()
    loadAbortRef.current = controller
    if (isRefresh) setRefreshing(true)
    else setLoading(true)
    setError(null)
    try {
      const [statusRes, briefingsRes] = await Promise.all([
        getExposureIntelStatus(controller.signal),
        getExposureBriefings({ signal: controller.signal }).catch(() => null),
      ])
      if (controller.signal.aborted) return
      setStatusData(statusRes)
      setRevision(value => value + 1)
      const consistent = statusRes.sources_status !== 'unavailable' && briefingsRes && briefingsRes.snapshot?.snapshot_sha256 === statusRes.in_force.snapshot_sha256
        && briefingsRes.sources.curated_briefings === statusRes.sources.curated_briefings
        && briefingsRes.sources.vendor_declared_ranges === statusRes.sources.vendor_declared_ranges
      setBriefingsData(consistent ? briefingsRes : null)
    } catch (err) {
      if (controller.signal.aborted || (err instanceof Error && err.name === 'AbortError')) return
      setStatusData(null)
      setBriefingsData(null)
      setError(err instanceof Error ? err.message : 'Failed to load threat intelligence data')
    } finally {
      if (!controller.signal.aborted) {
        setLoading(false)
        setRefreshing(false)
      }
    }
  }, [])

  useEffect(() => {
    void loadData(false)
    return () => loadAbortRef.current?.abort()
  }, [loadData])

  const allBriefings = useMemo<ExposureBriefing[]>(
    () => statusData?.sources.curated_briefings && briefingsData?.sources.curated_briefings ? briefingsData.briefings : [],
    [briefingsData, statusData],
  )
  const totalCvesByBriefing = useMemo(
    () => new Map(allBriefings.map((item) => [item.id, item.cves.length])),
    [allBriefings],
  )
  const summary = useMemo(() => summarizeBriefings(allBriefings), [allBriefings])
  const filteredBriefings = useMemo(
    () => filterBriefings(allBriefings, { query, severity, kevOnly, withChecksOnly }),
    [allBriefings, query, severity, kevOnly, withChecksOnly],
  )
  const visibleSummary = useMemo(() => summarizeBriefings(filteredBriefings), [filteredBriefings])
  const visibleCveCount = visibleSummary.cvesCount

  const sourcesAvailable = Boolean(statusData && statusData.sources_status !== 'unavailable')
  const curatedEnabled = Boolean(statusData?.sources?.curated_briefings)
  const vendorRangesEnabled = Boolean(statusData?.sources?.vendor_declared_ranges)
  const externalUpdatesEnabled = Boolean(statusData?.sources?.external_bundle_updates)

  const toggleSource = async (
    patch: {
      intel_curated_briefings?: boolean
      intel_vendor_declared_ranges?: boolean
      intel_external_bundle_updates?: boolean
    },
    successText: string,
  ) => {
    setSavingToggle(true)
    setError(null)
    try {
      await updateAutomationSettings(patch)
      toast.success(successText)
      await loadData(true)
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to update intelligence source setting'
      setError(msg)
      toast.error(msg)
    } finally {
      setSavingToggle(false)
    }
  }

  const handleBundleUpload = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0]
    event.target.value = ''
    if (!file) return
    setUploading(true)
    setInstallError(null)
    setInstallMessage(null)
    try {
      const res = await installExposureIntelBundle(file)
      const msg = `Installed signed bundle v${res.bundle_version ?? '?'} (${(res.record_count ?? 0).toLocaleString()} advisory records, signer ${res.key_id || 'verified'}). Reloaded live with no restart.`
      setInstallMessage(msg)
      toast.success(msg)
      await loadData(true)
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to install signed intelligence bundle'
      setInstallError(msg)
      toast.error(msg)
    } finally {
      setUploading(false)
    }
  }

  const handleBundleSync = async () => {
    setSyncing(true)
    setInstallError(null)
    setInstallMessage(null)
    try {
      const res = await syncExposureIntelBundle()
      const msg = `Synced signed bundle v${res.bundle_version ?? '?'} (${(res.record_count ?? 0).toLocaleString()} advisory records, signer ${res.key_id || 'verified'}). Reloaded live with no restart.`
      setInstallMessage(msg)
      toast.success(msg)
      await loadData(true)
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to sync latest signed intelligence bundle'
      setInstallError(msg)
      toast.error(msg)
    } finally {
      setSyncing(false)
    }
  }

  const copyCliCommand = async () => {
    const result = await copyText(CLI_INSTALL_COMMAND)
    if (result.ok) toast.success('Copied CLI command')
    else toast.error(`Copy failed: ${CLI_INSTALL_COMMAND}`)
  }

  const clearFilters = () => {
    setQuery('')
    setSeverity('all')
    setKevOnly(false)
    setWithChecksOnly(false)
  }

  const hasFilters = Boolean(query.trim() || severity !== 'all' || kevOnly || withChecksOnly)

  return (
    <div className="space-y-6" data-testid="threat-intelligence-panel">
      {/* Snapshot, trust model & update controls */}
      <Card>
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="flex items-center gap-2">
              <Radio className="h-4 w-4 text-sky-400" />
              <h2 className="text-base font-semibold text-gray-100">Intelligence overview</h2>
            </div>
            <p className="mt-1 max-w-2xl text-xs leading-5 text-gray-400">
              Each CVE can have several advisory records for different products or versions. Zero Wire covers a curated subset.
              Click <span className="font-medium text-gray-200">Sync latest bundle</span> to pull and Ed25519-verify the latest signed release from GitHub on demand, or upload a <span className="font-mono text-gray-300">.tar.gz</span> bundle manually for air-gapped hosts — nothing fetches automatically in the background.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              ref={fileInputRef}
              type="file"
              accept=".tar.gz,.tgz,application/gzip,application/x-gzip"
              onChange={handleBundleUpload}
              className="hidden"
              aria-label="Upload signed intelligence bundle"
            />
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => void loadData(true)}
              disabled={loading || refreshing || uploading || syncing}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />
              Refresh
            </Button>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => fileInputRef.current?.click()}
              disabled={!externalUpdatesEnabled || uploading || syncing}
              title={!externalUpdatesEnabled ? 'Enable "External intelligence bundle downloads & uploads" below first' : undefined}
            >
              <Upload className="h-3.5 w-3.5" />
              {uploading ? 'Verifying bundle…' : 'Upload .tar.gz'}
            </Button>
            <Button
              type="button"
              variant="primary"
              size="sm"
              onClick={() => void handleBundleSync()}
              disabled={!externalUpdatesEnabled || uploading || syncing}
              title={!externalUpdatesEnabled ? 'Enable "External intelligence bundle downloads & uploads" below first' : undefined}
            >
              <Download className={`h-3.5 w-3.5 ${syncing ? 'animate-bounce' : ''}`} />
              {syncing ? 'Syncing bundle…' : 'Sync latest bundle'}
            </Button>
          </div>
        </div>

        {!loading && sourcesAvailable && statusData?.in_force.status === 'available' && !externalUpdatesEnabled && (
          <div className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-md border border-gray-800 bg-gray-950/70 px-3 py-2 text-xs text-gray-300">
            <span>
              <strong>Offline release CVE data active:</strong> External bundle downloads and uploads are off by default. Enable them explicitly when you want to sync newer signed bundles or upload a <code className="font-mono text-gray-200">.tar.gz</code> archive.
            </span>
            <Button
              type="button"
              size="sm"
              variant="secondary"
              disabled={savingToggle}
              onClick={() => void toggleSource({ intel_external_bundle_updates: true }, 'External bundle updates enabled')}
            >
              Enable bundle updates
            </Button>
          </div>
        )}

        {error && (
          <div className="mt-4 flex items-center gap-2 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-200">
            <AlertTriangle className="h-4 w-4 shrink-0 text-red-400" />
            <span>{error}</span>
          </div>
        )}
        {installMessage && (
          <div className="mt-4 flex items-center gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200">
            <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
            <span>{installMessage}</span>
          </div>
        )}
        {installError && (
          <div className="mt-4 flex items-center gap-2 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-200">
            <ShieldAlert className="h-4 w-4 shrink-0 text-red-400" />
            <span>{installError}</span>
          </div>
        )}

        <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-md border border-gray-800 bg-gray-950/60 p-3">
            <div className="text-[11px] font-medium uppercase tracking-wider text-gray-500">Snapshot in force</div>
            <div className="mt-1 flex items-center gap-2">
              <span className={`inline-block h-2 w-2 rounded-full ${statusData?.in_force?.status === 'available' ? 'bg-emerald-400' : 'bg-amber-400'}`} />
              <span className="text-sm font-semibold text-gray-100">
                {loading ? 'Loading…' : statusData?.in_force.status === 'available' ? sourceLabel(statusData.in_force.source) : 'Unavailable'}
              </span>
            </div>
            <div className="mt-1 text-xs text-gray-400">
              Generated {loading ? '—' : formatTimestamp(statusData?.in_force?.generated_at)}
              {!loading && snapshotAge(statusData?.in_force.generated_at)}
            </div>
          </div>

          <div className="rounded-md border border-gray-800 bg-gray-950/60 p-3">
            <div className="text-[11px] font-medium uppercase tracking-wider text-gray-500">Advisory records</div>
            <div className="mt-1 text-sm font-semibold text-gray-100">
              {loading ? '—' : (statusData?.in_force?.record_count ?? 0).toLocaleString()}
            </div>
            <div className="mt-1 font-mono text-[11px] text-gray-500">
              {statusData?.in_force?.snapshot_sha256
                ? `sha256:${statusData.in_force.snapshot_sha256.slice(0, 14)}…`
                : 'No digest'}
            </div>
          </div>

          <div className="rounded-md border border-gray-800 bg-gray-950/60 p-3">
            <div className="text-[11px] font-medium uppercase tracking-wider text-gray-500">Zero Wire subset</div>
            <div className="mt-1 text-sm font-semibold text-gray-100">
              {loading || !briefingsData ? '—' : !curatedEnabled
                ? `${briefingsData.briefings_available} briefings available`
                : `${summary.briefingsCount} briefings · ${summary.cvesCount} CVEs`}
            </div>
            <div className="mt-1 text-xs text-gray-400">
              {loading || !briefingsData ? '—' : !curatedEnabled ? 'Matching off' : `${summary.kevCount} KEV · ${summary.withChecksCount} with bundled checks`}
            </div>
          </div>

          <div className="rounded-md border border-gray-800 bg-gray-950/60 p-3">
            <div className="text-[11px] font-medium uppercase tracking-wider text-gray-500">Bundle trust &amp; rollback</div>
            <div className="mt-1 text-sm font-semibold text-gray-100">
              {loading
                ? '—'
                : statusData?.bundle?.bundle_version
                  ? `Bundle v${statusData.bundle.bundle_version}`
                  : 'Image default'}
            </div>
            <div className="mt-1 text-xs text-gray-400">
              High-water: <span className="font-mono text-gray-300">{statusData?.high_water_version ?? 0}</span>
              {' · '}
              {statusData?.trusted_key_ids?.length ?? 0} trusted key{(statusData?.trusted_key_ids?.length ?? 0) === 1 ? '' : 's'}
            </div>
          </div>
        </div>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-md border border-gray-800/80 bg-gray-950/40 px-3 py-2 text-xs text-gray-400">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-gray-500">CLI install:</span>
            <code className="break-all rounded bg-gray-900 px-1.5 py-0.5 font-mono text-[11px] text-gray-200">
              {CLI_INSTALL_COMMAND}
            </code>
          </div>
          <button
            type="button"
            onClick={() => void copyCliCommand()}
            className="inline-flex items-center gap-1 text-xs text-blue-400 hover:text-blue-300"
          >
            <Copy className="h-3.5 w-3.5" />
            Copy
          </button>
        </div>
      </Card>

      {/* Source opt-in toggles */}
      <Card>
        <div className="mb-3 flex items-center gap-2">
          <ShieldCheck className="h-4 w-4 text-emerald-400" />
          <h3 className="text-sm font-semibold text-gray-100">Hunt and Exposure sources</h3>
        </div>
        <p className="mb-4 text-xs text-gray-400">
          {statusData && !sourcesAvailable
            ? 'Source settings unavailable. Optional sources are disabled until settings can be read. Refresh to retry.'
            : statusData?.in_force.status === 'available'
            ? `Offline database available · Vendor ranges ${statusData.sources.vendor_declared_ranges ? 'on' : 'off'} · Zero Wire ${curatedEnabled ? 'on' : 'off'}`
            : loading ? 'Checking snapshot…' : 'Offline database unavailable'}
        </p>
        <div className="space-y-3">
          <ToggleField
            label="External intelligence bundle downloads & uploads"
            description="Off by default — built-in release CVE data is always available offline. Enable this to allow on-demand downloads of signed bundles from GitHub Releases or manual .tar.gz bundle uploads via UI, API, or CLI."
            checked={externalUpdatesEnabled}
            disabled={loading || savingToggle || !sourcesAvailable}
            onChange={(next) =>
              void toggleSource(
                { intel_external_bundle_updates: next },
                next ? 'External bundle updates enabled' : 'External bundle updates disabled',
              )
            }
            className="p-3"
          />
          <ToggleField
            label="Curated vulnerability briefings (Cloudflare Radar Zero Wire)"
            description="Rank CVE candidates named in Cloudflare Radar Zero Wire briefings early and open Hunt leads for them. A briefing is a prioritisation signal — it is not evidence about a target and changes no score."
            checked={curatedEnabled}
            disabled={loading || savingToggle || !sourcesAvailable}
            onChange={(next) =>
              void toggleSource(
                { intel_curated_briefings: next },
                next ? 'Curated briefings enabled' : 'Curated briefings disabled',
              )
            }
            className="p-3"
          />
          <ToggleField
            label="Vendor-declared affected ranges"
            description="For CVEs NVD has not analysed yet, match services against the affected versions published by the vendor/CNA. These stay candidates and are labelled; device posture never uses them."
            checked={vendorRangesEnabled}
            disabled={loading || savingToggle || !sourcesAvailable}
            onChange={(next) =>
              void toggleSource(
                { intel_vendor_declared_ranges: next },
                next ? 'Vendor-declared ranges enabled' : 'Vendor-declared ranges disabled',
              )
            }
            className="p-3"
          />
        </div>
      </Card>

      {statusData?.in_force.status === 'available' && (
        <AdvisoryCatalog key={revision} digest={statusData.in_force.snapshot_sha256 ?? null} />
      )}
      <Card>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h3 className="text-base font-semibold text-gray-100">
              Cloudflare Radar Zero Wire briefings
            </h3>
            <p className="mt-1 text-xs text-gray-400">
              Only CVEs featured in curated briefings appear here. Search the advisory database above for other CVEs.
            </p>
          </div>
          {curatedEnabled && briefingsData && <div className="flex items-center gap-2 text-xs text-gray-400">
            <span className="rounded-full border border-gray-800 bg-gray-950 px-2.5 py-1">
              Showing <strong className="text-gray-200">{visibleCveCount}</strong> of {summary.cvesCount} CVEs across{' '}
              <strong className="text-gray-200">{filteredBriefings.length}</strong> briefing{filteredBriefings.length === 1 ? '' : 's'}
            </span>
          </div>}
        </div>

        {!loading && sourcesAvailable && !curatedEnabled && (
          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
            <span>
              <strong>Matching off.</strong> Briefings are hidden and excluded from Hunt and Exposure matching.
            </span>
            <Button
              type="button"
              size="sm"
              variant="secondary"
              disabled={savingToggle}
              onClick={() => void toggleSource({ intel_curated_briefings: true }, 'Curated briefings enabled')}
            >
              Enable matching
            </Button>
          </div>
        )}

        {curatedEnabled && !briefingsData && <p role="alert" className="mt-3 text-sm text-amber-300">
          Briefings unavailable for the active snapshot and source settings. Refresh to retry.
        </p>}
        {curatedEnabled && briefingsData && <>
        <div className="mt-4 flex flex-wrap items-center gap-2">
          <div className="relative min-w-[220px] flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-gray-500" />
            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter by CVE ID, briefing slug, product, or summary…"
              aria-label="Filter synced briefings and CVEs"
              className="w-full rounded-md border border-gray-800 bg-gray-950 py-1.5 pl-8 pr-3 text-xs text-gray-100 placeholder:text-gray-500 focus:border-blue-500 focus:outline-hidden"
            />
          </div>

          <div className="flex flex-wrap items-center gap-1" role="group" aria-label="Severity filter">
            {(['all', 'critical', 'high', 'medium', 'low'] as const).map((level) => (
              <button
                key={level}
                type="button"
                aria-pressed={severity === level}
                onClick={() => setSeverity(level)}
                className={`rounded-md border px-2.5 py-1 text-xs capitalize transition-colors ${
                  severity === level
                    ? 'border-blue-500 bg-blue-600/20 text-blue-100'
                    : 'border-gray-800 bg-gray-950/60 text-gray-400 hover:bg-gray-800/70 hover:text-gray-200'
                }`}
              >
                {level}
              </button>
            ))}
          </div>

          <button
            type="button"
            aria-pressed={kevOnly}
            onClick={() => setKevOnly((prev) => !prev)}
            className={`rounded-md border px-2.5 py-1 text-xs transition-colors ${
              kevOnly
                ? 'border-red-500/60 bg-red-500/20 text-red-100'
                : 'border-gray-800 bg-gray-950/60 text-gray-400 hover:bg-gray-800/70 hover:text-gray-200'
            }`}
          >
            KEV only ({summary.kevCount})
          </button>

          <button
            type="button"
            aria-pressed={withChecksOnly}
            onClick={() => setWithChecksOnly((prev) => !prev)}
            className={`rounded-md border px-2.5 py-1 text-xs transition-colors ${
              withChecksOnly
                ? 'border-emerald-500/60 bg-emerald-500/20 text-emerald-100'
                : 'border-gray-800 bg-gray-950/60 text-gray-400 hover:bg-gray-800/70 hover:text-gray-200'
            }`}
          >
            Has check ({summary.withChecksCount})
          </button>

          {hasFilters && (
            <button
              type="button"
              onClick={clearFilters}
              className="text-xs text-blue-400 hover:text-blue-300"
            >
              Clear filters
            </button>
          )}
        </div>

        {/* Briefings list */}
        {loading ? (
          <div className="mt-4 space-y-3">
            {[0, 1].map((idx) => (
              <div key={idx} className="h-28 animate-pulse rounded-lg border border-gray-800 bg-gray-950/50" />
            ))}
          </div>
        ) : filteredBriefings.length === 0 ? (
          <div className="mt-4 rounded-lg border border-dashed border-gray-800 bg-gray-950/40 px-4 py-8 text-center text-xs text-gray-400">
            {allBriefings.length === 0
              ? 'No Cloudflare Radar Zero Wire briefings are present in the currently loaded snapshot.'
              : 'No synced briefings or CVEs match your current filters.'}
          </div>
        ) : (
          <div className="mt-4 space-y-4">
            {filteredBriefings.map((briefing) => {
              const externalUrl = safeBriefingUrl(briefing.url)
              return (
                <div
                  key={briefing.id}
                  className="overflow-hidden rounded-lg border border-gray-800 bg-gray-950/50"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-gray-800/80 bg-gray-900/50 px-4 py-3">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <h4 className="text-sm font-semibold text-gray-100">
                          {formatBriefingTitle(briefing.id)}
                        </h4>
                        <span className="rounded-full border border-gray-700 bg-gray-900 px-2 py-0.5 font-mono text-[11px] text-gray-400">
                          {briefing.id}
                        </span>
                        {briefing.action && (
                          <span className="rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-200">
                            {briefing.action}
                          </span>
                        )}
                      </div>
                      <div className="mt-1 text-[11px] text-gray-500">
                        Published {briefing.published || 'Unknown'} · Source: {briefingSourceLabel(briefing.source)} ·{' '}
                        {(() => {
                          const totalForBriefing = totalCvesByBriefing.get(briefing.id) ?? briefing.cves.length
                          return hasFilters && totalForBriefing > briefing.cves.length
                            ? `${briefing.cves.length} of ${totalForBriefing} CVEs`
                            : `${briefing.cves.length} CVE${briefing.cves.length === 1 ? '' : 's'}`
                        })()}
                      </div>
                    </div>

                    {externalUrl && (
                      <a
                        href={externalUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex shrink-0 items-center gap-1 rounded-md border border-gray-700 bg-gray-900 px-2.5 py-1 text-xs font-medium text-blue-300 hover:bg-gray-800"
                      >
                        Zero Wire briefing
                        <ExternalLink className="h-3 w-3" />
                      </a>
                    )}
                  </div>

                  {briefing.cves.length === 0 ? (
                    <div className="px-4 py-3 text-xs text-gray-500">
                      No CVE IDs assigned in this briefing yet. Open the Zero Wire briefing for details.
                    </div>
                  ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="border-b border-gray-800/70 text-[11px] uppercase tracking-wider text-gray-500">
                          <th className="px-3 py-2 font-medium">CVE</th>
                          <th className="px-3 py-2 font-medium">Severity</th>
                          <th className="px-3 py-2 font-medium">Summary &amp; checks</th>
                          <th className="px-3 py-2 font-medium">Products</th>
                          <th className="px-3 py-2 font-medium">Exploitation</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-gray-800/60">
                        {briefing.cves.map((cve) => {
                          const epssLabel = formatEpss(cve.epss)
                          return (
                            <tr key={cve.id} className="align-top hover:bg-gray-900/40">
                              <td className="whitespace-nowrap px-3 py-2.5 font-mono font-medium text-gray-100">
                                {cve.id}
                              </td>
                              <td className="whitespace-nowrap px-3 py-2.5">
                                <span
                                  className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-medium uppercase ${severityBadgeClass(cve.severity)}`}
                                >
                                  {cve.severity || 'unknown'}
                                  {typeof cve.cvss_score === 'number' && (
                                    <span className="font-mono opacity-80">{cve.cvss_score.toFixed(1)}</span>
                                  )}
                                </span>
                              </td>
                              <td className="max-w-sm px-3 py-2.5 text-gray-300">
                                <p className="line-clamp-2 break-words leading-5">
                                  {cve.title || 'No summary in snapshot'}
                                </p>
                                {(cve.checks || []).length > 0 && (
                                  <div className="mt-1.5 flex flex-wrap gap-1">
                                    {cve.checks.slice(0, 3).map((chk) => (
                                      <span
                                        key={`${chk.kind}:${chk.id}`}
                                        className="rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] text-emerald-200"
                                      >
                                        check: {chk.id}
                                      </span>
                                    ))}
                                    {cve.checks.length > 3 && (
                                      <span className="text-[10px] text-gray-500">
                                        +{cve.checks.length - 3} check{cve.checks.length - 3 === 1 ? '' : 's'}
                                      </span>
                                    )}
                                  </div>
                                )}
                              </td>
                              <td className="px-3 py-2.5">
                                <div className="flex flex-wrap gap-1">
                                  {(cve.products || []).length > 0 ? (
                                    cve.products.slice(0, 3).map((product) => (
                                      <span
                                        key={product}
                                        className="rounded border border-gray-800 bg-gray-900 px-1.5 py-0.5 font-mono text-[11px] text-gray-300"
                                      >
                                        {product}
                                      </span>
                                    ))
                                  ) : (
                                    <span className="text-gray-600">—</span>
                                  )}
                                  {(cve.products || []).length > 3 && (
                                    <span className="text-[11px] text-gray-500">
                                      +{cve.products.length - 3}
                                    </span>
                                  )}
                                </div>
                              </td>
                              <td className="whitespace-nowrap px-3 py-2.5">
                                <div className="flex flex-col gap-1">
                                  {cve.known_exploited ? (
                                    <span className="inline-flex w-fit items-center gap-1 rounded border border-red-500/40 bg-red-500/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-red-200">
                                      CISA KEV
                                      {cve.known_exploited.ransomware ? ' · Ransomware' : ''}
                                    </span>
                                  ) : null}
                                  {epssLabel ? (
                                    <span className="font-mono text-[11px] text-gray-400">
                                      EPSS {epssLabel}
                                    </span>
                                  ) : !cve.known_exploited ? (
                                    <span className="text-gray-600">—</span>
                                  ) : null}
                                </div>
                              </td>
                            </tr>
                          )
                        })}
                      </tbody>
                    </table>
                  </div>
                  )}
                </div>
              )
            })}
          </div>
        )}
        </>}
      </Card>
    </div>
  )
}
