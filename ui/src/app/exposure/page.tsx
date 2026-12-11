'use client'

import { Suspense, useEffect, useState } from 'react'
import { RefreshCw } from 'lucide-react'
import Link from '@/components/WorkspaceLink'
import { getDomains, getExposureAssets, type ExposureAssetsResponse, type ExposureReview } from '@/lib/api'
import { useUrlFilters } from '@/lib/useUrlFilters'
import { Button, Card, EmptyState, ErrorState, PageHeader, Select } from '@/components/ui'
import { ServicesView } from './ServicesView'

const ACTION_PAGE_SIZE = 50
const REVIEW_TITLES = {
  stale_scan: 'Stale assets',
  failed_scan: 'Failed assessments',
  needs_verification: 'Findings that need verification',
  severe_findings: 'Open critical and high findings',
} satisfies Record<ExposureReview, string>

function AssetActionView({ reason, cohort }: {
  reason: ExposureReview
  cohort: NonNullable<Parameters<typeof getExposureAssets>[0]>['cohort']
}) {
  const [offset, setOffset] = useState(0)
  const [data, setData] = useState<ExposureAssetsResponse | null>(null)
  const [error, setError] = useState('')
  useEffect(() => {
    const controller = new AbortController()
    setError('')
    setData(null)
    getExposureAssets({ action_reason: reason, cohort, limit: ACTION_PAGE_SIZE, offset }, controller.signal)
      .then((result) => { if (!controller.signal.aborted) setData(result) })
      .catch((cause) => { if (!controller.signal.aborted) setError(String(cause)) })
    return () => controller.abort()
  }, [reason, cohort, offset])

  return (
    <section className="space-y-4">
      <PageHeader title={REVIEW_TITLES[reason]} actions={
        <Link href="/exposure" className="text-blue-300 underline">Service inventory</Link>
      } />
      {error ? <ErrorState message={error} /> : !data ? <p role="status">Loading assets…</p> : <>
        {typeof data.total === 'number' && <p className="text-sm text-gray-400">{data.total.toLocaleString()} matching {data.total === 1 ? 'asset' : 'assets'}</p>}
        {data.assets.length ? <Card className="divide-y divide-gray-800">
          {data.assets.map((asset) => {
            const count = reason === 'needs_verification' ? (asset.active_needs_verification || 0) : asset.active_critical + asset.active_high
            return <div key={asset.node_id || asset.id} className="flex flex-wrap justify-between gap-2 p-4">
              <span className="min-w-0 wrap-anywhere text-gray-200">{asset.label}</span>
              {reason === 'needs_verification' || reason === 'severe_findings'
                ? <Link href={asset.findings_href} className="text-blue-300 underline">{count.toLocaleString()} {count === 1 ? 'finding' : 'findings'}</Link>
                : asset.latest_scan_id && <Link href={`/scans/${encodeURIComponent(asset.latest_scan_id)}`} className="text-blue-300 underline">Latest scan</Link>}
            </div>
          })}
        </Card> : <EmptyState message="No matching assets" />}
        <div className="flex gap-2">
          <Button variant="secondary" disabled={offset === 0} onClick={() => setOffset(offset - ACTION_PAGE_SIZE)}>Previous</Button>
          <Button variant="secondary" disabled={typeof data.total === 'number' ? offset + ACTION_PAGE_SIZE >= data.total : !data.truncated} onClick={() => setOffset(offset + ACTION_PAGE_SIZE)}>Next</Button>
        </div>
      </>}
    </section>
  )
}

// Exposure is the service view: per target, each listener, the product and version observed on it,
// and the weaknesses known for that version. The earlier Triage, Map and Attack paths views were
// removed in 2.10 (they restated Targets and Findings); an old ?lens= link lands here.
function ExposureView() {
  const { filters, setFilters } = useUrlFilters()
  const domain = typeof filters.domain === 'string' ? filters.domain : ''
  const [domains, setDomains] = useState<string[]>([])
  const [revision, setRevision] = useState(0)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    getDomains().then((payload) => setDomains(payload.domains || [])).catch(() => {})
  }, [])

  const reason = filters.asset_action
  if (typeof reason === 'string' && Object.hasOwn(REVIEW_TITLES, reason)) {
    const raw = typeof filters.cohort === 'string' ? filters.cohort : 'all'
    const allowed = ['operational', 'non_operational', 'production', 'staging', 'lab', 'demo', 'calibration', 'internal', 'unclassified', 'all']
    const cohort = (allowed.includes(raw) ? raw : 'all') as NonNullable<Parameters<typeof getExposureAssets>[0]>['cohort']
    return <AssetActionView key={`${reason}:${cohort}`} reason={reason as ExposureReview} cohort={cohort} />
  }

  return (
    <div className="space-y-6">
      <PageHeader
        className="mb-0"
        title="Exposure"
        description="Services on your targets: each listener, the product and version observed on it, and the weaknesses known for that version."
        actions={<>
          <Select
            fullWidth={false}
            value={domain}
            onChange={(event) => setFilters({ domain: event.target.value || undefined, service_page: undefined, service_id: undefined })}
            aria-label="Filter by domain"
          >
            <option value="">All domains</option>
            {domains.map((item) => (
              <option key={item} value={item}>{item}</option>
            ))}
          </Select>
          <Button variant="secondary" onClick={() => setRevision((value) => value + 1)} disabled={busy}>
            <RefreshCw className={`h-4 w-4 ${busy ? 'animate-spin' : ''}`} aria-hidden="true" />
            Refresh
          </Button>
        </>}
      />
      <ServicesView rootDomain={domain || undefined} revision={revision} onBusyChange={setBusy} />
    </div>
  )
}

export default function ExposurePage() {
  // useUrlFilters reads useSearchParams, which the App Router requires to sit under a Suspense boundary.
  return (
    <Suspense fallback={null}>
      <ExposureView />
    </Suspense>
  )
}
