'use client'

import { useEffect, useMemo, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { useModalA11y } from '@/components/ui/useModalA11y'
import { ChevronLeft, ChevronRight, X } from 'lucide-react'
import Link from '@/components/WorkspaceLink'
import { getServiceIntelligence, submitVerifyScan, type ListenerGroup, type ServiceCandidate, type ServiceComponent, type ServicePage, type ServiceRecord, type ServiceTarget } from '@/lib/serviceIntelligence'
import { useUrlFilters } from '@/lib/useUrlFilters'
import { safeHttpUrl } from '@/lib/safeUrl'
import { Button, Card, EmptyState, ErrorState, Select } from '@/components/ui'
import { CopyButton } from '@/components/CopyButton'
import { useWorkspaceIsManaged } from '@/components/hunt/TerminalHuntStart'
import { seededHuntStartCommand } from '@/lib/huntRunModel.mjs'

const PAGE_SIZE = 10
const readable = (value: string) => value.replaceAll('_', ' ')
function when(value: string | null) {
  if (!value) return 'Unknown time'
  const date = new Date(value)
  return Number.isFinite(date.getTime()) ? date.toLocaleString() : 'Unknown time'
}
function listener(service: ServiceRecord) {
  // The listener is what identifies the row. The address is extra: only literal IPs are
  // retained, so a hostname-based observation has none, and leading every row with
  // "Address not retained" made an absence the loudest text on the page.
  return `${service.transport.toUpperCase()}/${service.port}`
}
function listenerWithAddress(service: ServiceRecord) {
  return service.address ? `${service.address} · ${listener(service)}` : listener(service)
}
function ago(value: string | null) {
  if (!value) return null
  const at = new Date(value).getTime()
  if (!Number.isFinite(at)) return null
  const minutes = Math.round((Date.now() - at) / 60_000)
  if (minutes < 1) return 'just now'
  if (minutes < 60) return `${minutes} min ago`
  const hours = Math.round(minutes / 60)
  if (hours < 48) return `${hours}h ago`
  return `${Math.round(hours / 24)}d ago`
}
const STATUS: Record<string, string> = {
  review_in_hunt: 'Review in Hunt', manual_review: 'Manual review', unsupported: 'Not implemented',
  refresh_evidence_first: 'Refresh evidence first', no_match_in_snapshot: 'No match in curated snapshot',
  snapshot_unavailable: 'Intelligence unavailable', identity_unknown: 'Product identity needed',
  candidates_found: 'Candidates require validation',
}

const VERIFY_STATUS: Record<string, string> = {
  check_matched: 'Check matched', check_not_matched: 'Not affected per this check', pending: 'Verify Scan running',
  inconclusive: 'Verify Scan inconclusive', available: 'Check available', unavailable: 'Check exists; not verifiable here',
  no_check: 'No check in this release',
}
const UNAVAILABLE: Record<string, string> = {
  listener_is_not_the_target_origin: 'A Scan runs against the target origin; this listener is on another port or host.',
  device_services_verify_in_the_device_workflow: 'Device services are verified from the device workflow.',
  refresh_evidence_first: 'Refresh the service evidence first.',
  exploit_class_needs_exploit_tier: 'This check sends attack payloads (rce, lfi, sqli, …); it runs only in a Scan with state-changing authority, started from the Scan form or API.',
}
const INCONCLUSIVE: Record<string, string> = {
  needs_oob_interaction: 'the check needs an out-of-band callback, which Scans do not enable',
  needs_redirects: 'the check follows redirects, which Scans disable, so a non-match is not reliable',
  exploit_class_needs_exploit_tier: 'the check is exploit-class and the Scan had no state-changing authority',
  needs_state_changing_http: 'the check sends requests that can change state and the Scan had no state-changing authority',
  credential_level_needs_state_changing_http: 'the check tries to sign in, which can lock accounts, and the Scan had no state-changing authority',
  intrusive: 'the check is intrusive and never runs in a Scan',
  not_in_template_bundle: 'the check is not in this release’s template bundle',
  not_every_check_requested: 'the Scan did not request every check for this CVE',
}
const SEVERITY_STYLE: Record<string, string> = {
  critical: 'bg-red-500/15 text-red-200', high: 'bg-orange-500/15 text-orange-200',
  medium: 'bg-amber-500/10 text-amber-200', low: 'bg-gray-800 text-gray-300',
}

// Verify runs exactly the check the intelligence names for this CVE, as an ordinary authorized Scan
// against the target's origin. A version match stays a candidate until a check settles it.
function CandidateVerification({ candidate }: { candidate: ServiceCandidate }) {
  const verification = candidate.verification
  const [confirming, setConfirming] = useState(false)
  const [busy, setBusy] = useState(false)
  const [started, setStarted] = useState<string | null>(null)
  const [failure, setFailure] = useState<string | null>(null)
  if (!verification) return null
  const label = VERIFY_STATUS[verification.status] || readable(verification.status)
  const start = async () => {
    if (!verification.request) return
    setBusy(true)
    setFailure(null)
    try {
      const result = await submitVerifyScan(verification.request)
      setStarted(result.scan_id || result.id || 'queued')
    } catch (cause) {
      setFailure(cause instanceof Error ? cause.message : 'Failed to start the verify Scan')
    } finally {
      setBusy(false)
      setConfirming(false)
    }
  }
  return <div className="mt-2 rounded-sm border border-gray-800 bg-gray-900/40 p-2 text-xs" data-testid="candidate-verification">
    <p className={verification.status === 'check_matched' ? 'font-medium text-red-200' : 'text-gray-300'}>{label}{verification.template_ids.length > 0 && <span className="text-gray-500"> · {verification.template_ids.join(', ')}</span>}</p>
    {verification.status === 'check_matched' && verification.finding_id && <p className="mt-1 text-gray-400">The check matched: <Link href={`/findings/${encodeURIComponent(verification.finding_id)}`} className="text-blue-300 hover:underline">open the finding</Link> (proof: {verification.proof_state || 'not supplied'}).</p>}
    {verification.status === 'check_not_matched' && <p className="mt-1 text-gray-400">The check ran and did not match. This is evidence about this check only, not a clean assessment of the service.</p>}
    {verification.status === 'inconclusive' && <p className="mt-1 text-amber-200">The checks did not settle this candidate ({(verification.reason || 'reason not recorded').split(', ').map((item) => INCONCLUSIVE[item] || readable(item)).join('; ')}); the candidate is unchanged.</p>}
    {verification.scan_id && <Link href={`/scans/${encodeURIComponent(verification.scan_id)}`} className="mt-1 inline-block text-blue-300 hover:underline">Open the verify Scan</Link>}
    {verification.status === 'unavailable' && <p className="mt-1 text-gray-500">{UNAVAILABLE[verification.unavailable_reason || ''] || readable(verification.unavailable_reason || 'unavailable')}</p>}
    {verification.request && !['pending', 'check_matched'].includes(verification.status) && !started && (confirming
      ? <div className="mt-2 space-y-2"><p className="text-amber-200">This starts an active Scan that runs only {verification.template_ids.join(', ')} against {String(verification.request.target)}, under the target&apos;s standing authorization and budgets.</p><div className="flex gap-2"><Button disabled={busy} onClick={start}>{busy ? 'Starting…' : 'Start verify Scan'}</Button><Button onClick={() => setConfirming(false)}>Cancel</Button></div></div>
      : <Button className="mt-2" onClick={() => setConfirming(true)}>{verification.status === 'available' ? 'Verify with this check' : 'Verify again'}</Button>)}
    {started && <p role="status" className="mt-2 text-teal-200">Verify Scan queued{started !== 'queued' && <> · <Link href={`/scans/${encodeURIComponent(started)}`} className="text-blue-300 hover:underline">open it</Link></>}. Refresh this page when it completes.</p>}
    {failure && <p role="alert" className="mt-2 text-red-300">{failure}</p>}
  </div>
}

// The inventory also lists the host record a web target belongs to. With no address, evidence,
// warning or finding of its own it only repeats the target next to it, as an empty card.
function repeatsListedTarget(target: ServiceTarget, targets: ServiceTarget[]) {
  if (target.kind !== 'web' || target.locator || target.services.length > 0) return false
  if (target.warnings.length > 0 || target.unlinked_findings_count > 0) return false
  const name = target.label.trim().toLowerCase()
  return targets.some((other) => {
    if (other === target || !other.locator) return false
    try { return new URL(other.locator).hostname.toLowerCase() === name } catch { return false }
  })
}

// Older engines return no groups: one row per observation keeps the page usable.
function groupsFor(target: ServiceTarget): ListenerGroup[] {
  if (target.listener_groups) return target.listener_groups
  return target.services.map((service) => ({
    key: service.id, transport: service.transport, port: service.port, service: service.service,
    product: service.product, version: service.version, service_ids: [service.id], primary_service_id: service.id,
    max_severity: null, known_exploited: service.cve_candidates.filter((candidate) => candidate.known_exploited).length,
    candidate_count: service.cve_candidates.length, finding_count: service.findings.length, checks_available: 0,
    check_matched: 0, identity_stale: service.identity_stale, last_seen_at: service.last_seen_at,
    quiet: ['inconclusive', 'not_observed'].includes(service.presence) && service.findings.length === 0 && service.cve_candidates.length === 0,
  }))
}

const ROLE: Record<string, string> = {
  edge: 'Edge / proxy', web_server: 'Web server', framework: 'Framework', application: 'Application',
  plugin: 'Plugin', service: 'Service',
}
const VERSION_STATUS: Record<string, string> = {
  reported: 'reported by the product', inferred_range: 'inferred, not reported', unknown: 'version unknown',
}
const APPLICABILITY: Record<string, string> = {
  affected: 'Affected (reported version in range)', not_affected: 'Not affected', unresolved: 'Unresolved',
}
const UNRESOLVED: Record<string, string> = {
  product_probable: 'product only probable', version_not_reported: 'version not reported',
  version_inferred: 'version inferred, not reported', distribution_package: 'distribution package may carry a backport',
  advisory_range_unresolved: 'advisory range not comparable',
}

function ComponentRow({ component }: { component: ServiceComponent }) {
  return <div className="rounded-sm border border-gray-800 p-3" data-testid="service-component">
    <div className="flex flex-wrap items-baseline justify-between gap-2">
      <h4 className="font-medium text-gray-200">{component.product}{component.version ? ` ${component.version}` : ''}<span className="ml-2 text-xs font-normal text-gray-500">{ROLE[component.role] || readable(component.role)} · {component.base_path}</span></h4>
      <span className={`rounded-sm px-2 py-1 text-xs ${component.product_status === 'identified' ? 'bg-teal-500/10 text-teal-200' : 'bg-gray-800 text-gray-300'}`}>{component.product_status === 'identified' ? 'Identified' : 'Probable'}</span>
    </div>
    <p className="mt-1 text-xs text-gray-400">Version: {VERSION_STATUS[component.version_status] || readable(component.version_status)}{component.package_version ? ` · package ${component.package_version}` : ''}{component.distribution ? ` · ${component.distribution} package: a backported fix is possible` : ''}</p>
    {(['product', 'version'] as const).map(field => {
      const claim = component.claims[field]
      if (!claim) return null
      const provider = claim.provider && claim.provider !== 'unknown' ? readable(claim.provider) : null
      return <p key={field} className="mt-1 break-words text-xs text-gray-400" data-testid={`${field}-evidence`}>
        {field === 'product' ? 'Product' : 'Version'} evidence · {readable(component.freshness[field])} ·{' '}
        <time dateTime={claim.observed_at || undefined}>{when(claim.observed_at)}</time>
        {provider && ` · ${provider}`} · {readable(claim.basis)}{claim.source_field && ` (${claim.source_field})`}
        {claim.recipe_version && ` · recipe ${claim.recipe_version}`}
        {claim.connected_address && ` · ${claim.connected_address}`}{claim.host && ` · Host ${claim.host}`}{claim.sni && ` · SNI ${claim.sni}`}
      </p>
    })}
    {component.changes.map((change, index) => <p key={index} className="mt-1 text-xs text-amber-200">{change.kind === 'version_changed' ? `Version changed ${change.from} → ${change.to}` : 'New on this listener'} · {when(change.observed_at)}</p>)}
    {component.advisories_not_affected && component.advisories_not_affected.count > 0 && <p className="mt-1 text-xs text-gray-500">{component.advisories_not_affected.count} advisories for this product exclude the reported version.</p>}
  </div>
}

function ServiceComponents({ service }: { service: ServiceRecord }) {
  const components = service.components || []
  const unknowns = (service.component_unknowns || []).filter((item) => item.field === 'product')
  return <>
    <p className="text-gray-400">Each piece of software behind this listener, with its own evidence. A probable product or an inferred version is never treated as exact.</p>
    {components.length === 0 && <p className="text-gray-500">No component identified. The product behind this listener is unknown.</p>}
    {components.map((component) => <ComponentRow key={component.id} component={component} />)}
    {unknowns.map((item) => <p key={`${item.role}:${item.base_path}`} className="text-xs text-gray-400">Unknown {ROLE[item.role]?.toLowerCase() || item.role} at {item.base_path}: no identity signal observed.</p>)}
    {(service.advisory_follow_up || []).length > 0 && <>
      <h4 className="pt-2 font-medium text-white">Missing evidence for advisory applicability</h4>
      {(service.advisory_follow_up || []).map((item) => <p key={`${item.component_id}:${item.need}`} className="text-xs text-gray-400">{item.product} ({item.base_path}): {item.detail} {item.advisories} advisor{item.advisories === 1 ? 'y' : 'ies'} waiting{item.capability ? ` · ${item.capability}` : ''}</p>)}
    </>}
  </>
}

function ServiceDetails({
  service,
  target,
  onClose,
  onPrev,
  onNext,
  positionLabel,
  retryCandidates,
}: {
  service: ServiceRecord
  target: ServiceTarget
  onClose: () => void
  onPrev?: () => void
  onNext?: () => void
  positionLabel?: string
  retryCandidates?: () => void
}) {
  const [tab, setTab] = useState('overview')
  const managed = useWorkspaceIsManaged()
  const panel = useRef<HTMLDivElement>(null)
  const scrollBody = useRef<HTMLDivElement>(null)

  useModalA11y(true, panel, onClose)
  useEffect(() => {
    setTab('overview')
    if (scrollBody.current) scrollBody.current.scrollTop = 0
  }, [service.id])

  const tabs = ['overview', 'components', 'weaknesses', 'activities', 'evidence'] as const
  const componentsCount = (service.components || []).length
  const weaknessesCount = service.candidates_omitted ? service.candidate_count : service.cve_candidates.length
  const activitiesCount = service.activities.length
  const evidenceCount = service.evidence.length + service.history.length
  const tabCounts: Record<(typeof tabs)[number], number | undefined> = {
    overview: undefined,
    components: componentsCount > 0 ? componentsCount : undefined,
    weaknesses: weaknessesCount || undefined,
    activities: activitiesCount > 0 ? activitiesCount : undefined,
    evidence: evidenceCount > 0 ? evidenceCount : undefined,
  }
  const kevCount = service.cve_candidates.filter((candidate) => candidate.known_exploited).length
  const verifiableCount = service.cve_candidates.filter((candidate) => candidate.verification?.status === 'available').length
  const topCandidates = [...service.cve_candidates]
    .sort((a, b) => {
      const aKev = a.known_exploited ? 1 : 0
      const bKev = b.known_exploited ? 1 : 0
      if (aKev !== bKev) return bKev - aKev
      return (b.cvss_score ?? -1) - (a.cvss_score ?? -1)
    })
    .slice(0, 3)
  const sources = service.binding_status === 'historical_locator'
    ? service.evidence : service.evidence.filter(item => !item.historical_locator)
  const latestScanEvidence = sources.findLast(item => item.scan_id)
  const latestHuntEvidence = sources.findLast(item => item.hunt_id)
  if (typeof document === 'undefined') return null
  return createPortal(
    <aside
      ref={panel}
      tabIndex={-1}
      role="dialog"
      aria-modal="true"
      aria-label="Selected service"
      data-testid="service-details"
      className="fixed inset-y-0 right-0 z-40 flex w-full max-w-2xl flex-col border-l border-gray-800 bg-gray-950 shadow-2xl shadow-black/80 outline-hidden"
    >
      <div className="shrink-0 border-b border-gray-800 bg-gray-900/95 px-5 py-4">
        <div className="flex flex-col-reverse gap-2.5 sm:flex-row sm:items-start sm:justify-between sm:gap-3">
          <div className="w-full min-w-0 sm:w-auto sm:flex-1">
            <p className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-xs text-gray-400">
              <span className="min-w-0 [overflow-wrap:anywhere]">{target.root_domain || 'Device inventory'}</span>
              <span aria-hidden="true">→</span>
              <span className="min-w-0 [overflow-wrap:anywhere]">{target.locator || target.label}</span>
              <span aria-hidden="true">→</span>
              <span className="whitespace-nowrap">{listenerWithAddress(service)}</span>
            </p>
            <h3 className="mt-1.5 text-lg font-semibold text-white">
              {service.product || service.service} {service.version || '· version unknown'}
            </h3>
            <p className="mt-0.5 text-xs text-gray-400">Observation relationship—not a proven attack path.</p>
          </div>
          <div className="flex shrink-0 items-center gap-1.5 self-end sm:self-auto">
            {(onPrev || onNext) && (
              <div className="mr-1 inline-flex items-center gap-1 rounded-md border border-gray-800 bg-gray-950 px-1 py-0.5 text-xs text-gray-400">
                <button
                  type="button"
                  onClick={onPrev}
                  disabled={!onPrev}
                  aria-label="Previous service"
                  className="rounded p-1 hover:bg-gray-800 hover:text-white disabled:opacity-35"
                >
                  <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
                {positionLabel && <span className="px-1 tabular-nums">{positionLabel}</span>}
                <button
                  type="button"
                  onClick={onNext}
                  disabled={!onNext}
                  aria-label="Next service"
                  className="rounded p-1 hover:bg-gray-800 hover:text-white disabled:opacity-35"
                >
                  <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            )}
            <Button variant="secondary" size="sm" onClick={onClose}>
              <X className="h-3.5 w-3.5" aria-hidden="true" />
              Close details
            </Button>
          </div>
        </div>
        {service.binding_status === 'historical_locator' && (
          <p role="status" className="mt-3 rounded-sm border border-amber-500/30 p-2.5 text-xs text-amber-200">
            Historical or unbound target locator. These observations are not rebound to the current target address.
          </p>
        )}
        <div className="mt-3 flex flex-wrap gap-1.5" role="tablist" aria-label="Service details">
          {tabs.map((item) => {
            const count = tabCounts[item]
            return (
              <button
                key={item}
                type="button"
                role="tab"
                aria-selected={tab === item}
                id={`service-tab-${item}`}
                aria-controls={`service-panel-${item}`}
                onClick={() => setTab(item)}
                className={`inline-flex items-center gap-1.5 rounded-sm px-3 py-1.5 text-xs font-medium focus-visible:outline-solid focus-visible:outline-2 ${tab === item ? 'bg-teal-500/15 text-teal-200 ring-1 ring-inset ring-teal-500/30' : 'text-gray-400 hover:bg-gray-800 hover:text-gray-200'}`}
              >
                <span>{item === 'evidence' ? 'Evidence / history' : item[0].toUpperCase() + item.slice(1)}</span>
                {count !== undefined && (
                  <span className={`rounded-full px-1.5 text-[10px] font-semibold tabular-nums ${tab === item ? 'bg-teal-500/20 text-teal-100' : 'bg-gray-800 text-gray-400'}`}>
                    {count}
                  </span>
                )}
              </button>
            )
          })}
        </div>
      </div>

      <div ref={scrollBody} role="tabpanel" id={`service-panel-${tab}`} aria-labelledby={`service-tab-${tab}`} className="flex-1 overflow-y-auto p-5 space-y-4 text-sm">
        {service.candidates_omitted && (retryCandidates ? (
          <div role="alert" className="text-amber-300">
            CVE details unavailable. The service may have changed.{' '}
            <button type="button" className="underline" onClick={retryCandidates}>Retry details</button>
          </div>
        ) : <p role="status">Loading CVE candidate details…</p>)}
        {tab === 'overview' && <>
          {/* Signal-first summary tiles */}
          <div className="grid grid-cols-3 gap-2.5">
            <button
              type="button"
              onClick={() => setTab('weaknesses')}
              className="rounded-lg border border-gray-800 bg-gray-900/60 p-3 text-left transition-colors hover:border-gray-700 hover:bg-gray-900"
            >
              <div className="text-[11px] font-medium uppercase tracking-wide text-gray-500">Linked findings</div>
              <div className={`mt-1 text-xl font-semibold tabular-nums ${service.findings.length > 0 ? 'text-amber-200' : 'text-gray-300'}`}>
                {service.findings.length}
              </div>
              <div className="mt-0.5 text-[11px] text-gray-500">
                {service.findings.length > 0 ? 'Active on this listener' : 'None linked directly'}
              </div>
            </button>
            <button
              type="button"
              onClick={() => setTab('weaknesses')}
              className="rounded-lg border border-gray-800 bg-gray-900/60 p-3 text-left transition-colors hover:border-gray-700 hover:bg-gray-900"
            >
              <div className="text-[11px] font-medium uppercase tracking-wide text-gray-500">CVE candidates</div>
              <div className={`mt-1 text-xl font-semibold tabular-nums ${kevCount > 0 ? 'text-red-300' : weaknessesCount ? 'text-amber-200' : 'text-gray-300'}`}>
                {weaknessesCount ?? '—'}
              </div>
              <div className="mt-0.5 text-[11px] text-gray-500">
                {service.candidates_omitted ? 'Summary only' : kevCount > 0
                  ? `${kevCount} known exploited`
                  : verifiableCount > 0
                    ? `${verifiableCount} verifiable check${verifiableCount === 1 ? '' : 's'}`
                    : 'Version matches only'}
              </div>
            </button>
            <button
              type="button"
              onClick={() => setTab('components')}
              className="rounded-lg border border-gray-800 bg-gray-900/60 p-3 text-left transition-colors hover:border-gray-700 hover:bg-gray-900"
            >
              <div className="text-[11px] font-medium uppercase tracking-wide text-gray-500">Components</div>
              <div className="mt-1 text-xl font-semibold tabular-nums text-gray-200">{componentsCount}</div>
              <div className="mt-0.5 text-[11px] text-gray-500">
                {componentsCount > 0 ? 'Observed behind port' : 'No stack fingerprinted'}
              </div>
            </button>
          </div>

          {/* Linked active findings — immediately actionable */}
          <div className="rounded-lg border border-gray-800 bg-gray-900/40 p-3.5 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <h4 className="text-xs font-semibold uppercase tracking-wide text-gray-400">Linked active findings</h4>
              {service.findings.length > 5 && (
                <button type="button" onClick={() => setTab('weaknesses')} className="text-xs text-blue-300 hover:underline">
                  View all {service.findings.length} →
                </button>
              )}
            </div>
            {service.findings.length === 0 ? (
              <p className="text-xs text-gray-500">No active finding is linked specifically to this listener.</p>
            ) : (
              <ul className="divide-y divide-gray-800/70">
                {service.findings.slice(0, 5).map((finding) => (
                  <li key={finding.id} className="flex items-center justify-between gap-3 py-2 first:pt-0 last:pb-0">
                    <Link href={`/findings/${encodeURIComponent(finding.id)}`} className="min-w-0 flex-1 truncate text-sm text-blue-300 hover:underline">
                      {finding.title}
                    </Link>
                    <span className="flex shrink-0 items-center gap-1.5 text-xs">
                      <span className={`rounded-sm px-1.5 py-0.5 uppercase ${SEVERITY_STYLE[finding.severity] || 'bg-gray-800 text-gray-300'}`}>
                        {finding.severity}
                      </span>
                      <span className="text-gray-500">{finding.proof_state || finding.last_verification_verdict || 'unverified'}</span>
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>

          {/* Top CVE candidates — highest-priority version matches */}
          {topCandidates.length > 0 && (
            <div className="rounded-lg border border-gray-800 bg-gray-900/40 p-3.5 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <h4 className="text-xs font-semibold uppercase tracking-wide text-gray-400">Top CVE candidates</h4>
                <button type="button" onClick={() => setTab('weaknesses')} className="text-xs text-blue-300 hover:underline">
                  Review all {weaknessesCount} in Weaknesses →
                </button>
              </div>
              <div className="space-y-2">
                {topCandidates.map((candidate) => (
                  <div key={candidate.id} className="rounded-md border border-gray-800/80 bg-gray-950/60 p-2.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      {safeHttpUrl(candidate.advisory_url) ? (
                        <a href={safeHttpUrl(candidate.advisory_url)!} target="_blank" rel="noopener noreferrer" className="text-xs font-semibold text-blue-300 hover:underline">
                          {candidate.id}
                        </a>
                      ) : (
                        <span className="text-xs font-semibold text-gray-200">{candidate.id}</span>
                      )}
                      <span className={`rounded-sm px-1.5 py-0.5 text-[11px] uppercase ${SEVERITY_STYLE[candidate.severity] || 'bg-gray-800 text-gray-300'}`}>
                        {candidate.severity}{typeof candidate.cvss_score === 'number' ? ` · ${candidate.cvss_score.toFixed(1)}` : ''}
                      </span>
                      {candidate.known_exploited && (
                        <span className="rounded-sm bg-red-500/15 px-1.5 py-0.5 text-[11px] font-medium text-red-200">CISA KEV</span>
                      )}
                      {candidate.verification?.status === 'available' && (
                        <span className="rounded-sm bg-teal-500/15 px-1.5 py-0.5 text-[11px] text-teal-200">Check available</span>
                      )}
                    </div>
                    <p className="mt-1 line-clamp-2 text-xs text-gray-300">{candidate.title}</p>
                  </div>
                ))}
              </div>
              <p className="text-[11px] text-gray-500">Banner/version matches stay candidates until verified by a check or Hunt.</p>
            </div>
          )}

          {/* Observed stack chips */}
          {componentsCount > 0 && (
            <div className="rounded-lg border border-gray-800 bg-gray-900/40 p-3.5 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <h4 className="text-xs font-semibold uppercase tracking-wide text-gray-400">Observed software</h4>
                <button type="button" onClick={() => setTab('components')} className="text-xs text-blue-300 hover:underline">
                  Component evidence →
                </button>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {Array.from(
                  new Map(
                    (service.components || []).map((component) => [
                      `${String(component.product || '').toLowerCase()}|${String(component.version || '').toLowerCase()}|${String(component.role || '').toLowerCase()}`,
                      component,
                    ]),
                  ).values(),
                ).map((component) => (
                  <span
                    key={component.id}
                    className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-xs ${component.product_status === 'identified' ? 'border-teal-500/30 bg-teal-500/10 text-teal-100' : 'border-gray-800 bg-gray-900 text-gray-300'}`}
                  >
                    <span className="font-medium">{component.product}{component.version ? ` ${component.version}` : ''}</span>
                    <span className="text-[11px] text-gray-400">{ROLE[component.role] || readable(component.role)}</span>
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* Quick next actions */}
          {(service.hunt_href || latestScanEvidence?.scan_id || latestHuntEvidence?.hunt_id) && (
            <div className="flex flex-wrap items-center gap-2">
              {service.hunt_href && !managed && (
                <Link href={service.hunt_href} className="inline-flex items-center rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500">
                  Prepare investigation in Hunt
                </Link>
              )}
              {latestScanEvidence?.scan_id && (
                <Link href={`/scans/${encodeURIComponent(latestScanEvidence.scan_id)}`} className="inline-flex items-center rounded-md border border-gray-700 bg-gray-900 px-3 py-1.5 text-xs font-medium text-gray-200 hover:bg-gray-800">
                  Open latest source scan
                </Link>
              )}
              {latestHuntEvidence?.hunt_id && (
                <Link href={`/hunt?target=${encodeURIComponent(target.id)}&run=${encodeURIComponent(latestHuntEvidence.hunt_id)}`} className="inline-flex items-center rounded-md border border-gray-700 bg-gray-900 px-3 py-1.5 text-xs font-medium text-gray-200 hover:bg-gray-800">
                  Open source Hunt
                </Link>
              )}
            </div>
          )}

          {/* Compact signal-only context strip + optional raw metadata */}
          <div className="rounded-lg border border-gray-800/80 bg-gray-900/30 p-3.5 space-y-2 text-xs">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-gray-300">
              <span>
                <span className="text-gray-500">Status:</span>{' '}
                {readable(service.presence).includes(service.state) ? readable(service.presence) : `${readable(service.presence)} (${service.state})`}
              </span>
              {service.encrypted !== null && (
                <span>
                  <span className="text-gray-500">Transport:</span>{' '}
                  <span className={service.encrypted ? 'text-emerald-300' : 'text-amber-300'}>
                    {service.encrypted ? 'Encrypted' : 'Cleartext'}
                  </span>
                </span>
              )}
              <span>
                <span className="text-gray-500">Last seen:</span> {ago(service.last_seen_at) || when(service.last_seen_at)}
              </span>
              {service.identity_stale && (
                <span className="rounded-sm bg-amber-500/15 px-1.5 py-0.5 text-amber-200">Identity stale</span>
              )}
            </div>
            {service.application_origin && (
              <p className="break-all text-gray-300">
                <span className="text-gray-500">Origin:</span> {service.application_origin}
              </p>
            )}
            {service.cpes.length > 0 && (
              <p className="break-all font-mono text-[11px] text-gray-400">
                CPE: {service.cpes.join(', ')}
              </p>
            )}
            <details className="pt-1 text-gray-400">
              <summary className="cursor-pointer text-gray-500 hover:text-gray-300">Observation metadata</summary>
              <dl className="mt-2 grid gap-2 sm:grid-cols-2">
                {[
                  ['Identity evidence', readable(service.identity_basis)],
                  ['Freshness', readable(service.freshness)],
                  ['Detection', `${service.detection_method || 'Method not retained'}${service.detection_confidence != null ? ` · Confidence ${service.detection_confidence}/10` : ''}`],
                  ['Last observed', when(service.last_seen_at)],
                  ['Identity observed', when(service.identity_observed_at)],
                  ['Source execution', readable(service.observation_status)],
                ].map(([label, value]) => (
                  <div key={label} className="rounded border border-gray-800/70 bg-gray-950/60 px-2.5 py-1.5">
                    <dt className="text-[11px] text-gray-500">{label}</dt>
                    <dd className="mt-0.5 wrap-break-word text-gray-300">{value}</dd>
                  </div>
                ))}
              </dl>
            </details>
          </div>
        </>}
        {tab === 'components' && <ServiceComponents service={service} />}
        {tab === 'weaknesses' && <>
          <p className="text-gray-400">{STATUS[service.intelligence_status] || readable(service.intelligence_status)}. Matching a banner or version never verifies a vulnerability.</p>
          {service.candidates_truncated && <p className="text-amber-300">Candidate list truncated; inspect the pinned snapshot for further matches.</p>}
          {service.cve_candidates.map((candidate) => <div key={candidate.id} className="rounded-sm border border-gray-800 p-3">
            {safeHttpUrl(candidate.advisory_url) ? <a href={safeHttpUrl(candidate.advisory_url)!} target="_blank" rel="noopener noreferrer" className="font-medium text-blue-300 hover:underline">{candidate.id}</a> : <span className="font-medium text-gray-200">{candidate.id}</span>}
            <span className="ml-2 rounded-sm bg-amber-500/10 px-2 py-1 text-xs text-amber-200">Candidate · {candidate.severity}{typeof candidate.cvss_score === 'number' ? ` · CVSS ${candidate.cvss_score.toFixed(1)}` : ''}</span>
            {candidate.known_exploited && <span className="ml-2 rounded-sm bg-red-500/15 px-2 py-1 text-xs font-medium text-red-200">Known exploited (CISA KEV{candidate.known_exploited.date_added ? `, added ${candidate.known_exploited.date_added}` : ''}){candidate.known_exploited.ransomware ? ' · used in ransomware' : ''}</span>}
            {candidate.range_source === 'cna' && <span data-testid="candidate-vendor-range" title="NVD has not analysed this CVE yet; the affected range is the one its publisher declared." className="ml-2 rounded-sm bg-gray-500/15 px-2 py-1 text-xs font-medium text-gray-300">Vendor-declared range</span>}
            {candidate.briefing && (safeHttpUrl(candidate.briefing.url) ? <a href={safeHttpUrl(candidate.briefing.url)!} target="_blank" rel="noopener noreferrer" data-testid="candidate-briefing" className="ml-2 rounded-sm bg-amber-500/15 px-2 py-1 text-xs font-medium text-amber-200 hover:underline">Briefed {candidate.briefing.published}{candidate.briefing.action ? ` · ${candidate.briefing.action}` : ''}</a> : <span data-testid="candidate-briefing" className="ml-2 rounded-sm bg-amber-500/15 px-2 py-1 text-xs font-medium text-amber-200">Briefed {candidate.briefing.published}{candidate.briefing.action ? ` · ${candidate.briefing.action}` : ''}</span>)}
            {candidate.epss && <span className="ml-2 rounded-sm bg-gray-800 px-2 py-1 text-xs text-gray-300" title="EPSS: probability of exploitation activity in the next 30 days">EPSS {(candidate.epss.score * 100).toFixed(1)}%{typeof candidate.epss.percentile === 'number' ? ` (top ${Math.max(0.1, (1 - candidate.epss.percentile) * 100).toFixed(1)}%)` : ''}</span>}
            {candidate.applicability_status && <span className={`ml-2 rounded-sm px-2 py-1 text-xs ${candidate.applicability_status === 'affected' ? 'bg-red-500/10 text-red-200' : 'bg-gray-800 text-gray-300'}`}>{APPLICABILITY[candidate.applicability_status]}{candidate.unresolved_reason ? `: ${UNRESOLVED[candidate.unresolved_reason] || readable(candidate.unresolved_reason)}` : ''}</span>}
            {candidate.new_since_observation && <span className="ml-2 rounded-sm bg-amber-500/10 px-2 py-1 text-xs text-amber-200">Published after this identity was observed</span>}
            {candidate.component && <p className="mt-2 text-xs text-gray-500">Component: {candidate.component.product}{candidate.component.version ? ` ${candidate.component.version}` : ''} · {ROLE[candidate.component.role] || candidate.component.role} · {candidate.component.base_path}</p>}
            <p className="mt-2 text-gray-200">{candidate.title}</p>
            <p className="mt-1 text-xs text-gray-400">{readable(candidate.match_type)} · identity confidence: {candidate.confidence} · {readable(candidate.local_validation)}</p>
            <p className="mt-2 text-gray-400">Prerequisites: {candidate.prerequisites.join('; ')}.</p>
            {candidate.identity_stale && <p className="text-amber-300">Product evidence is stale or undated.</p>}
            {(candidate.checks || []).length > 0 && <p className="mt-2 text-xs text-gray-400">Checks for this CVE in this release: {(candidate.checks || []).map((check) => check.id).join(', ')} (they run only as part of an authorized Scan).</p>}
            <CandidateVerification candidate={candidate} />
            <div className="mt-2 flex flex-wrap items-center gap-2 text-xs">
              {managed ? (() => {
                const cliCommand = seededHuntStartCommand({ targetId: target.id, targetKind: target.kind, seedAdvisoryIds: [candidate.id] })
                return (
                  <span className="inline-flex items-center gap-1.5 text-gray-400">
                    <span>Hunt CLI:</span>
                    <code className="rounded-sm bg-gray-900 px-1.5 py-0.5 font-mono text-gray-200">{cliCommand}</code>
                    <CopyButton text={cliCommand} label={`Copy Hunt command for ${candidate.id}`} />
                  </span>
                )
              })() : (
                <Link
                  href={`/hunt?target=${encodeURIComponent(target.id)}&advisory=${encodeURIComponent(candidate.id)}`}
                  className="text-blue-300 hover:underline"
                >
                  Prepare Hunt for {candidate.id}
                </Link>
              )}
            </div>
            {candidate.exploit_references.length === 0 ? <p className="mt-2 text-xs text-gray-500">No exploit reference in this snapshot. This is not evidence that none exists.</p> : <div className="mt-2 space-y-1">{candidate.exploit_references.map((ref) => <p key={ref.url}>{safeHttpUrl(ref.url) ? <a href={safeHttpUrl(ref.url)!} target="_blank" rel="noopener noreferrer" className="text-blue-300 hover:underline">{ref.source} · {readable(ref.kind)}</a> : <span className="text-gray-300">{ref.source} · {readable(ref.kind)}</span>}<span className="ml-2 text-xs text-gray-500">Reference only; never executed here</span></p>)}</div>}
          </div>)}
          <h4 className="pt-2 font-medium text-white">Exactly linked active findings</h4>
          {service.findings.length === 0 && <p className="text-gray-500">No active finding could be unambiguously linked to this service. This is not a clean assessment.</p>}
          {service.findings.map((finding) => <p key={finding.id}><Link href={`/findings/${encodeURIComponent(finding.id)}`} className="text-blue-300 hover:underline">{finding.title}</Link><span className="ml-2 text-xs text-gray-500">{finding.severity} · {finding.proof_state || finding.last_verification_verdict || 'Proof not supplied'}</span></p>)}
        </>}
        {tab === 'activities' && <>
          <p className="text-gray-400">Suggestions only. Opening Hunt does not start testing or approve any action. Hunt requires an active planner session.</p>
          {service.activities.map((activity) => <div key={activity.id} className="rounded-sm border border-gray-800 p-3">
            <div className="flex flex-wrap justify-between gap-2"><h4 className="font-medium text-gray-200">{activity.title}</h4><span className="text-xs text-amber-200">{STATUS[activity.status] || readable(activity.status)}</span></div>
            <p className="mt-1 text-gray-400">{activity.reason}</p>
            {activity.capability && <p className="mt-2 text-xs text-gray-500">Canonical capability: {activity.capability} · risk: {activity.risk_tier} · approval: {activity.required_approval || 'Current run policy'}</p>}
          </div>)}
          {service.hunt_href && !managed && <Link href={service.hunt_href} className="inline-block rounded-sm bg-blue-600 px-4 py-2 text-white hover:bg-blue-500">Prepare investigation in Hunt</Link>}
        </>}
        {tab === 'evidence' && <>
          {service.evidence_truncated && <p className="text-amber-300">Only the most recent evidence/history entries are shown.</p>}
          {service.evidence.map((evidence, index) => <div key={`${evidence.ref}:${index}`} className="rounded-sm border border-gray-800 p-3">
            <p className="break-all font-mono text-xs text-gray-300">{evidence.ref}</p>
            <p className="mt-1 text-gray-500">{evidence.historical_locator && 'Previous locator · '}{when(evidence.observed_at)} · {evidence.vantage || 'Runner not retained'} · {evidence.status}</p>
            {evidence.sha256 && <p className="mt-1 break-all text-xs text-gray-500">SHA-256: {evidence.sha256}</p>}
            {evidence.hunt_id && <Link href={`/hunt?target=${encodeURIComponent(target.id)}&run=${encodeURIComponent(evidence.hunt_id)}`} className="mt-2 inline-block text-blue-300 hover:underline">Open source Hunt</Link>}
            {evidence.scan_id && <Link href={`/scans/${encodeURIComponent(evidence.scan_id)}`} className="mt-2 inline-block text-blue-300 hover:underline">Open source scan</Link>}
          </div>)}
          <h4 className="pt-2 font-medium text-white">Observed history</h4>
          {service.history.map((item, index) => <p key={`${item.evidence_ref}:${index}`} className="text-gray-400">{item.historical_locator && 'Previous locator · '}{when(item.observed_at)} · {item.service} {item.product || ''} {item.version || 'version unknown'} · {item.state}</p>)}
        </>}
      </div>
    </aside>,
    document.body,
  )
}

export function ServicesView({ rootDomain, revision, onBusyChange }: { rootDomain?: string; revision: number; onBusyChange: (busy: boolean) => void }) {
  const { filters, setFilters } = useUrlFilters()
  const kind = filters.service_kind === 'web' || filters.service_kind === 'device' ? filters.service_kind : 'all'
  // Highest risk first by default: the server ranks the whole scope before paging.
  const sort: 'risk' | 'default' = filters.service_sort === 'default' ? 'default' : 'risk'
  const intelFilter = filters.service_intel === 'kev' || filters.service_intel === 'briefed' || filters.service_intel === 'any' ? filters.service_intel : 'all'
  const intelTags: Array<'briefed' | 'kev'> | undefined = intelFilter === 'any' ? ['kev', 'briefed'] : intelFilter === 'kev' ? ['kev'] : intelFilter === 'briefed' ? ['briefed'] : undefined
  const query = typeof filters.service_query === 'string' ? filters.service_query : ''
  const pageValue = Number(filters.service_page)
  const page = Number.isInteger(pageValue) && pageValue >= 1 && pageValue <= 100001 ? pageValue : 1
  const selectedId = typeof filters.service_id === 'string' ? filters.service_id : ''
  const [search, setSearch] = useState(query)
  const [data, setData] = useState<ServicePage | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [retry, setRetry] = useState(0)
  const [rankPolls, setRankPolls] = useState(0)
  // Targets whose inconclusive listeners (UDP probes with no answer) are shown; hidden by default
  // unless a finding is linked, since a long list of them buries what was actually observed.
  const [showQuiet, setShowQuiet] = useState<Set<string>>(new Set())
  const [showEmptyTargets, setShowEmptyTargets] = useState(false)
  const [hydratedServices, setHydratedServices] = useState<Record<string, ServiceRecord>>({})
  const [failedDetailId, setFailedDetailId] = useState<string | null>(null)
  useEffect(() => { setSearch(query) }, [query])
  useEffect(() => {
    const controller = new AbortController()
    setLoading(true)
    setData(null)
    setError(null)
    setHydratedServices({})
    setFailedDetailId(null)
    onBusyChange(true)
    setRankPolls(0)
    getServiceIntelligence({ rootDomain, targetKind: kind, search: query, sort, intel: intelTags, candidateDetail: 'summary', limit: PAGE_SIZE, offset: (page - 1) * PAGE_SIZE, signal: controller.signal })
      .then((result) => { if (!controller.signal.aborted) setData(result) })
      .catch((cause) => { if (!controller.signal.aborted) setError(cause instanceof Error ? cause.message : 'Failed to load services') })
      .finally(() => { if (!controller.signal.aborted) { setLoading(false); onBusyChange(false) } })
    return () => { controller.abort(); onBusyChange(false) }
  }, [rootDomain, kind, sort, intelFilter, query, page, revision, retry, onBusyChange])
  // While the server is still ranking the scope, ask again quietly with backoff (2 s doubling to
  // 30 s) and replace the page once it is ranked; stops on unmount or when the query changes.
  const warming = data?.ranking?.state === 'warming'
  useEffect(() => {
    if (!warming) return
    const controller = new AbortController()
    const timer = window.setTimeout(() => {
      getServiceIntelligence({ rootDomain, targetKind: kind, search: query, sort, intel: intelTags, candidateDetail: 'summary', limit: PAGE_SIZE, offset: (page - 1) * PAGE_SIZE, signal: controller.signal })
        .then((result) => { if (!controller.signal.aborted) { setData(result); setRankPolls((count) => count + 1) } })
        .catch(() => { if (!controller.signal.aborted) setRankPolls((count) => count + 1) })
    }, Math.min(2000 * 2 ** rankPolls, 30000))
    return () => { window.clearTimeout(timer); controller.abort() }
    // eslint-disable-next-line react-hooks/exhaustive-deps -- intelTags derives from intelFilter
  }, [warming, rankPolls, rootDomain, kind, sort, intelFilter, query, page])
  const selectedTarget = data?.targets.find((target) => target.services.some((service) => service.id === selectedId))
  const selectedSummary = selectedTarget?.services.find((service) => service.id === selectedId)
  const selected = selectedSummary ? (hydratedServices[selectedSummary.id] || selectedSummary) : undefined
  useEffect(() => {
    if (!selectedSummary || !selectedTarget || !selectedSummary.candidates_omitted ||
        hydratedServices[selectedSummary.id] || failedDetailId === selectedSummary.id) {
      return
    }
    const controller = new AbortController()
    getServiceIntelligence({ targetId: selectedTarget.id, targetKind: selectedTarget.kind, candidateDetail: 'full', limit: 1, offset: 0, signal: controller.signal })
      .then((result) => {
        if (controller.signal.aborted) return
        const target = result.targets.find((item) => item.id === selectedTarget.id && item.kind === selectedTarget.kind)
        const detail = target?.services.find((item) => item.id === selectedSummary.id)
        if (!detail || detail.candidates_omitted) {
          setFailedDetailId(selectedSummary.id)
          return
        }
        setHydratedServices((prev) => ({ ...prev, [detail.id]: detail }))
      })
      .catch(() => {
        if (!controller.signal.aborted) setFailedDetailId(selectedSummary.id)
      })
    return () => controller.abort()
  }, [selectedSummary, selectedTarget, hydratedServices, failedDetailId])
  const updateFilters = (updates: Record<string, string | undefined>) => setFilters({ service_page: undefined, service_id: undefined, ...updates })
  const listed = useMemo(() => (data ? data.targets.filter((target) => !repeatsListedTarget(target, data.targets)) : []), [data])
  const repeated = data ? data.targets.length - listed.length : 0
  const activeTargets = listed.filter((target) => target.services.length > 0 || target.warnings.length > 0 || target.unlinked_findings_count > 0)
  const emptyTargets = listed.filter((target) => target.services.length === 0 && target.warnings.length === 0 && target.unlinked_findings_count === 0)
  const foldEmptyTargets = activeTargets.length > 0 && emptyTargets.length >= 4
  const displayedTargets = foldEmptyTargets && !showEmptyTargets ? activeTargets : listed
  const orderedServiceIds = useMemo(() => {
    const ids: string[] = []
    for (const target of listed) {
      for (const group of groupsFor(target)) {
        const isQuietGroup = group.quiet && !showQuiet.has(target.id) && !group.service_ids.includes(selectedId)
        if (!isQuietGroup && group.primary_service_id) ids.push(group.primary_service_id)
      }
    }
    return ids
  }, [listed, showQuiet, selectedId])
  const selectedIdx = selected ? orderedServiceIds.indexOf(selected.id) : -1
  const prevServiceId = selectedIdx > 0 ? orderedServiceIds[selectedIdx - 1] : undefined
  const nextServiceId = selectedIdx >= 0 && selectedIdx < orderedServiceIds.length - 1 ? orderedServiceIds[selectedIdx + 1] : undefined
  return (
    <section className="space-y-4" aria-label="Service Intelligence">
      <Card className="p-4">
        <h2 className="font-semibold text-white">Service Intelligence</h2>
        <p className="mt-1 text-sm text-gray-400">Domain → target → listener → service/version → candidate weaknesses → investigation activities.</p>
        <form className="mt-4 flex flex-wrap items-end gap-3" onSubmit={(event) => { event.preventDefault(); updateFilters({ service_query: search.trim() || undefined }) }}>
          <label className="text-xs text-gray-400">Target kind<span className="mt-1 block"><Select fullWidth={false} aria-label="Service target kind" value={kind} onChange={(event) => updateFilters({ service_kind: event.target.value === 'all' ? undefined : event.target.value })} className="min-w-[10.5rem]"><option value="all">Web and devices</option><option value="web">Web targets</option><option value="device">Devices</option></Select></span></label>
          <label className="text-xs text-gray-400">Order<span className="mt-1 block"><Select fullWidth={false} aria-label="Service target sort order" value={sort} onChange={(event) => updateFilters({ service_sort: event.target.value === 'risk' ? undefined : event.target.value })} className="min-w-[10.5rem]"><option value="risk">Highest risk first</option><option value="default">Default order</option></Select></span></label>
          <label className="text-xs text-gray-400">Threat intel<span className="mt-1 block"><Select fullWidth={false} aria-label="Filter by threat intelligence" value={intelFilter} onChange={(event) => updateFilters({ service_intel: event.target.value === 'all' ? undefined : event.target.value })} className="min-w-[11rem]"><option value="all">All targets</option><option value="any">KEV or briefed</option><option value="kev">Known exploited (KEV)</option><option value="briefed">Briefed (Zero Wire)</option></Select></span></label>
          <label className="text-xs text-gray-400">Target name or locator<input aria-label="Search service targets" value={search} maxLength={200} onChange={(event) => setSearch(event.target.value)} className="mt-1 block w-64 rounded-sm border border-gray-700 bg-gray-900 p-2 text-sm text-white" placeholder="Search targets" /></label>
          <Button type="submit">Search</Button>
        </form>
      </Card>
      {loading && <p role="status" className="text-sm text-gray-400">Loading retained service evidence…</p>}
      {error && <ErrorState message={error} onRetry={() => setRetry((value) => value + 1)} />}
      {data && <>
        {data.ranking?.state === 'warming' && <p role="status" data-testid="ranking-notice" className="text-sm text-amber-200">Ranking {data.ranking.ranked} of {data.ranking.total} assets… {page > 1 ? 'this page is filled in once ranking completes' : intelTags ? 'showing matches among the assets ranked so far' : 'showing inventory order'}. This page updates when ranking completes.</p>}
        <p className="text-sm text-gray-400" data-testid="service-target-count">{warming && intelTags ? 'At least ' : ''}{data.total_targets - repeated} matching target{data.total_targets - repeated === 1 ? '' : 's'} · {data.targets.reduce((sum, target) => sum + target.services.length, 0)} service observations on this page. Counts are separate from web vulnerability scores.</p>
        <details className="rounded-sm border border-gray-800 p-3 text-xs text-gray-400"><summary className="cursor-pointer">Intelligence: {data.intelligence.status} · {data.intelligence.record_count} records · {data.intelligence.source === 'external_bundle' ? `signed bundle v${data.intelligence.bundle?.bundle_version ?? '?'}` : data.intelligence.source === 'operator_pinned' ? 'operator-pinned snapshot' : 'built-in snapshot'} · generated {when(data.intelligence.generated_at)}</summary><div className="mt-2 space-y-1">{data.intelligence.bundle && !['absent', 'verified'].includes(data.intelligence.bundle.status) && <p className="text-amber-200">An installed intelligence bundle is not in use: {readable(data.intelligence.bundle.status)}.</p>}{[...data.intelligence.limitations, ...data.limitations].map((item) => <p key={item}>{item}</p>)}</div></details>
        {data.intelligence.status !== 'available' && <p role="status" className="text-sm text-amber-200">Intelligence is unavailable or failed integrity checks. Empty candidate lists must not be read as a clean result.</p>}
        {listed.length === 0 && !warming && <EmptyState message="No targets on this page" hint="Clear a filter or return to the first page. Missing service evidence is not a clean scan." />}
        {displayedTargets.map((target) => <Card key={`${target.kind}:${target.id}`} className="overflow-hidden" data-testid="service-target">
          <div className="border-b border-gray-800 p-4"><h3 className="wrap-break-word font-medium text-white">{target.root_domain ? `${target.root_domain} → ` : ''}{target.label}</h3><p className="mt-1 wrap-anywhere text-xs text-gray-500">{[target.kind, target.locator, `${target.source_count} evidence source${target.source_count === 1 ? '' : 's'}`].filter(Boolean).join(' · ')}</p>{target.warnings.map((warning) => <p key={warning} className="mt-2 text-xs text-amber-200">{warning}</p>)}{target.unlinked_findings_count > 0 && <p role="status" className="mt-2 rounded-sm border border-amber-500/30 bg-amber-500/5 p-2 text-xs text-amber-200"><strong className="font-semibold">{target.unlinked_findings_count} active finding{target.unlinked_findings_count === 1 ? '' : 's'} not shown below.</strong> Scoped to this target but not tied to one listener. <Link href={`/findings?${target.kind === 'device' ? 'device_target_id' : 'target_id'}=${encodeURIComponent(target.id)}`} className="font-medium text-blue-300 underline hover:text-blue-200">Open Findings for this target</Link>.</p>}{target.findings_truncated && <p className="mt-2 text-xs text-amber-200">Active-finding association window is truncated.</p>}</div>
          {target.services.length === 0 ? <p className="p-4 text-sm text-gray-500">No positive service evidence retained in this window. Run an authorized Scan or Hunt with the relevant discovery policy to collect evidence.</p> : (() => {
            const byId = new Map(target.services.map((service) => [service.id, service]))
            const all = groupsFor(target)
            const isQuiet = (group: ListenerGroup) => group.quiet && !group.service_ids.includes(selectedId)
            const quietCount = all.filter(isQuiet).length
            const showingQuiet = showQuiet.has(target.id)
            const groups = showingQuiet ? all : all.filter((group) => !isQuiet(group))
            const notable = groups.filter((group) => group.finding_count > 0 || group.candidate_count > 0).length
            const addressed = target.services.filter((service) => service.address).length
            return <>
              <p className="border-b border-gray-800 px-4 py-2 text-xs text-gray-400">{groups.length} listener{groups.length === 1 ? '' : 's'}{notable > 0 ? <> · <span className="text-amber-200">{notable} with linked findings or candidates</span></> : ' · nothing linked to any of them'}{addressed === 0 && ' · no network address retained for this target'}{quietCount > 0 && <> · <button type="button" onClick={() => setShowQuiet((current) => { const next = new Set(current); if (next.has(target.id)) next.delete(target.id); else next.add(target.id); return next })} className="text-blue-300 hover:underline">{showingQuiet ? `hide ${quietCount} inconclusive` : `show ${quietCount} inconclusive`}</button></>}</p>
              <div className="overflow-x-auto"><table className="w-full min-w-[40rem] text-left text-sm"><thead className="border-b border-gray-800 text-xs text-gray-500"><tr>{['Listener', 'Identity', 'Severity', 'Linked', 'Last seen', ''].map((label, index) => <th key={index} scope="col" className="whitespace-nowrap px-4 py-3">{label || 'Details'}</th>)}</tr></thead><tbody className="divide-y divide-gray-800">{groups.map((group) => {
                const primary = byId.get(group.primary_service_id)
                const findingCount = Math.max(group.finding_count, primary?.findings.length ?? 0)
                const quiet = findingCount === 0 && group.candidate_count === 0
                const seen = ago(group.last_seen_at)
                const selectedHere = group.service_ids.includes(selectedId)
                return <tr
                  key={group.key}
                  onClick={() => setFilters({ service_id: selectedHere ? undefined : group.primary_service_id })}
                  className={`cursor-pointer transition-colors ${selectedHere ? 'bg-teal-500/10' : 'hover:bg-gray-800/50'}`}
                  data-testid="listener-row"
                >
                  <td className="px-4 py-3"><p className={quiet ? 'text-gray-400' : 'font-medium text-gray-100'}>{group.transport.toUpperCase()}/{group.port} · {group.service}</p><p className="mt-1 text-xs text-gray-500">{primary ? readable(primary.presence) : ''}{primary?.address && <> · {primary.address}</>}{group.service_ids.length > 1 && <> · {group.service_ids.length} observations</>}</p></td>
                  <td className="px-4 py-3 text-gray-300">{group.product ? <>{group.product}{group.version && <> {group.version}</>}</> : <span className="text-gray-600">&mdash;</span>}<p className="mt-1 text-xs text-gray-500">{primary ? readable(primary.identity_basis) : ''}{group.identity_stale && <> · <span className="text-gray-400">identity stale</span></>}</p></td>
                  <td className="px-4 py-3">{group.max_severity ? <span className={`rounded-sm px-2 py-1 text-xs ${SEVERITY_STYLE[group.max_severity] || ''}`}>{group.max_severity}</span> : <span className="text-gray-600">&mdash;</span>}</td>
                  <td className="px-4 py-3">{findingCount > 0 ? <span className="font-medium text-amber-200">{findingCount} finding{findingCount === 1 ? '' : 's'}</span> : <span className="text-gray-600">&mdash;</span>}<p className="mt-1 text-xs text-gray-500">{group.candidate_count > 0 ? `${group.candidate_count} CVE candidate${group.candidate_count === 1 ? '' : 's'}` : ''}{(group.distribution_build_candidates ?? 0) > 0 && <span data-testid="distribution-build-candidates"> · {group.distribution_build_candidates === group.candidate_count ? 'all' : group.distribution_build_candidates} probable: distribution build, check vendor backports</span>}{group.known_exploited > 0 && <span className="text-red-300"> · {group.known_exploited} known exploited</span>}{group.checks_available > 0 && <span> · {group.checks_available} with a check</span>}{group.check_matched > 0 && <span className="text-red-300"> · {group.check_matched} check matched</span>}</p></td>
                  <td className="whitespace-nowrap px-4 py-3 text-gray-400">{seen || (primary ? readable(primary.freshness) : '')}<p className="mt-1 text-xs text-gray-500">{primary ? readable(primary.observation_status) : ''}</p></td>
                  <td className="px-4 py-3"><button type="button" aria-label={`Inspect ${group.transport}/${group.port} on ${target.label}`} aria-expanded={selectedHere} onClick={(event) => { event.stopPropagation(); setFilters({ service_id: selectedHere ? undefined : group.primary_service_id }) }} className={`rounded-sm px-2.5 py-1 text-xs font-medium focus-visible:outline-solid focus-visible:outline-2 ${selectedHere ? 'bg-teal-500/20 text-teal-200 ring-1 ring-inset ring-teal-500/40' : 'text-blue-300 hover:bg-gray-700'}`}>{selectedHere ? 'Inspecting' : 'Inspect'}</button></td>
                </tr>
              })}</tbody></table></div>
            </>
          })()}
        </Card>)}
        {foldEmptyTargets && (
          <div className="flex items-center justify-between rounded-lg border border-gray-800/80 bg-gray-900/40 px-4 py-2.5 text-xs text-gray-400">
            <span>{emptyTargets.length} target{emptyTargets.length === 1 ? '' : 's'} on this page have no retained listeners in this window.</span>
            <button
              type="button"
              onClick={() => setShowEmptyTargets((curr) => !curr)}
              className="font-medium text-blue-300 hover:underline"
            >
              {showEmptyTargets ? 'Hide empty targets' : `Show ${emptyTargets.length} empty target${emptyTargets.length === 1 ? '' : 's'}`}
            </button>
          </div>
        )}
        {selected && selectedTarget && (
          <ServiceDetails
            service={selected}
            target={selectedTarget}
            onClose={() => setFilters({ service_id: undefined })}
            onPrev={prevServiceId ? () => setFilters({ service_id: prevServiceId }) : undefined}
            onNext={nextServiceId ? () => setFilters({ service_id: nextServiceId }) : undefined}
            positionLabel={selectedIdx >= 0 ? `${selectedIdx + 1} / ${orderedServiceIds.length}` : undefined}
            retryCandidates={failedDetailId === selected.id ? () => setFailedDetailId(null) : undefined}
          />
        )}
        {selectedId && !selected && <p role="status" className="text-sm text-amber-200">The selected service is not in this evidence window. Refresh or inspect its owning target; no stale details are displayed.</p>}
        <div className="flex items-center justify-between"><Button variant="secondary" disabled={page <= 1} onClick={() => setFilters({ service_page: page <= 2 ? undefined : String(page - 1), service_id: undefined })}>Previous</Button><span className="text-sm text-gray-400">Target page {page}</span><Button variant="secondary" disabled={!data.has_more || warming} onClick={() => setFilters({ service_page: String(page + 1), service_id: undefined })}>Next</Button></div>
      </>}
    </section>
  )
}
