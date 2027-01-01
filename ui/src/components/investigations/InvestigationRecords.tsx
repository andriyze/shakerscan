'use client'

import type { ReactNode } from 'react'
import Link from '@/components/WorkspaceLink'
import { Card, EmptyState, FindingStatusBadge, ProofStateBadge, ScanStatusBadge, SeverityBadge } from '@/components/ui'
import { HuntRunList, huntRunHref } from '@/components/hunt/HuntRunList'
import { formatDate, type Scan } from '@/lib/api'
import { budgetUsage } from '@/lib/huntRunModel.mjs'
import { isTargetId } from '@/lib/targetSearchModel.mjs'
import { boundedDisplayText } from '@/lib/targetChoices'
import type { InvestigationData } from './useInvestigation'

const link = 'text-sm font-medium text-blue-300 hover:underline focus-visible:ring-2 focus-visible:ring-blue-400'

function RecordList({ title, href, children, empty }: {
  title: string; href: string; children: ReactNode; empty: boolean
}) {
  return <div className="space-y-3">
    <Link href={href} className={link}>Open {title.toLowerCase()} for this target →</Link>
    {empty ? <EmptyState message="No matching records in this view" /> : <Card>{children}</Card>}
  </div>
}

function assurance(scan: Scan) {
  if (scan.application_observed === false || scan.risk_assessment_state === 'not_examined') return 'Application not examined'
  return scan.assurance_score != null ? `Examination strength ${scan.assurance_score}/100` : 'Examination strength unavailable'
}

export function InvestigationRecords({ tab, data, targetId }: { tab: string; data: InvestigationData; targetId: string }) {
  const { scans, hunts, findings, events } = data
  if (tab === 'hunts') return <RecordList title="Hunts" href={`/hunt?target_id=${targetId}`} empty={!hunts.length}>
    <HuntRunList runs={hunts} showTarget={false} />
  </RecordList>
  if (tab === 'scans') return <RecordList title="Scans" href={`/scans?target_id=${targetId}`} empty={!scans.length}>
    <ul className="divide-y divide-gray-800">
      {scans.map(scan => <li key={scan.id} className="flex flex-wrap items-center justify-between gap-2 p-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <ScanStatusBadge status={scan.status} />
            <Link href={`/scans/${encodeURIComponent(scan.id)}`} className={link}>Scan {scan.id.slice(0, 8)}</Link>
          </div>
          <p className="text-xs text-gray-400">{formatDate(scan.created_at)} · {scan.findings_count} findings</p>
          {scan.status === 'completed' && <p className="text-xs text-gray-300">{assurance(scan)}</p>}
        </div>
        <Link href={`/scans/${encodeURIComponent(scan.id)}?tab=coverage`} className={link}>Coverage</Link>
      </li>)}
    </ul>
  </RecordList>
  if (tab === 'findings') return <RecordList title="Findings" href={`/findings?target_id=${targetId}`} empty={!findings.length}>
    <ul className="divide-y divide-gray-800">
      {findings.map(finding => <li key={finding.id} className="space-y-2 p-3">
        <div className="flex flex-wrap gap-2">
          <SeverityBadge severity={finding.severity} />
          <FindingStatusBadge status={finding.status} />
          <ProofStateBadge proofState={finding.proof_state} />
        </div>
        <Link href={`/findings/${encodeURIComponent(finding.id)}`} className={`block wrap-anywhere ${link}`}>{finding.title}</Link>
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-gray-400">
          <span>Last seen {formatDate(finding.last_seen_at)}</span>
          <Link href={`/evidence?finding_id=${encodeURIComponent(finding.id)}`} className={link}>Inspect evidence</Link>
        </div>
      </li>)}
    </ul>
  </RecordList>

  // The mission timeline includes Scan and evidence events. Actual Hunt runs have a separate ledger.
  const recordedScans = new Set(events.map(event => event.scan_id))
  const history = [
    ...scans.filter(scan => !recordedScans.has(scan.id)).map(scan => ({
      id: `scan:${scan.id}`, when: scan.created_at, title: 'Scan', status: scan.status,
      message: `Scan ${scan.id.slice(0, 8)}`, href: `/scans/${encodeURIComponent(scan.id)}`,
    })),
    ...events.map(event => ({
      id: `event:${event.event_id}`, when: event.created_at, title: event.action_name || event.command || event.kind,
      status: event.status, message: event.operator_message,
      href: isTargetId(event.scan_id) ? `/scans/${event.scan_id}` : null,
    })),
    ...hunts.map(hunt => ({
      id: `hunt:${hunt.hunt_id}`, when: hunt.updated_at || hunt.created_at, title: 'Hunt',
      status: hunt.status, message: hunt.objective, href: huntRunHref(hunt),
    })),
  ].sort((a, b) => (Date.parse(b.when || '') || 0) - (Date.parse(a.when || '') || 0))
  return <RecordList title="Timeline" href={`/timeline?target=${targetId}`} empty={!history.length}>
    <ol className="divide-y divide-gray-800">
      {history.map(item => <li key={item.id} className="space-y-1 p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          {item.href ? <Link href={item.href} className={link}>{item.title}</Link> : <span className="text-sm text-gray-100">{item.title}</span>}
          <span className="text-xs capitalize text-gray-400">{item.status?.replaceAll('_', ' ')}</span>
        </div>
        {item.message && <p className="wrap-anywhere text-sm text-gray-300">{boundedDisplayText(item.message, 280)}</p>}
        {item.when && <p className="text-xs text-gray-400">{formatDate(item.when)}</p>}
      </li>)}
    </ol>
  </RecordList>
}

export function InvestigationScope({ data, targetId }: { data: InvestigationData; targetId: string }) {
  const { asset, hunts, scans, events } = data
  const origin = asset?.origins?.find(o => o.id === targetId)
  const authorized = origin ? origin.authorized : asset?.target.id === targetId ? Boolean(asset.authorization) : undefined
  const hunt = hunts[0]
  const completed = scans.find(scan => scan.status === 'completed')
  const evidence = [...new Set(events.flatMap(event => event.evidence_object_ids || []).filter(isTargetId))]
  return <aside aria-label="Scope and evidence" className="no-print min-w-0 space-y-3">
    <Card className="space-y-2 p-4">
      <h3 className="text-sm font-medium text-white">Scope</h3>
      <p className="break-all font-mono text-xs text-gray-400">{targetId}</p>
      <p className="text-sm text-gray-300">{authorized == null ? 'Authorization unknown' : authorized ? 'Standing authorization recorded' : 'No standing authorization recorded'}</p>
      <Link href={`/targets/${targetId}/asset`} className={link}>Review target permissions →</Link>
    </Card>
    {hunt && <Card className="space-y-2 p-4">
      <h3 className="text-sm font-medium text-white">Latest Hunt budget</h3>
      <p className="text-xs text-gray-400">{hunt.hunt_id.slice(0, 8)} · {hunt.budget_profile}</p>
      {budgetUsage(hunt).rows.slice(0, 3).map(row => <div key={row.name}>
        <div className="mb-1 flex flex-wrap justify-between gap-1 text-xs text-gray-300">
          <span className="capitalize">{row.label}</span>
          <span className="tabular-nums">{row.used} / {row.limit}</span>
        </div>
        <div aria-hidden="true" className="h-1 overflow-hidden rounded bg-gray-800">
          <div className="h-full bg-blue-400" style={{ width: `${row.ratio * 100}%` }} />
        </div>
      </div>)}
      <Link href={`${huntRunHref(hunt)}#details`} className={link}>Full budget and coverage →</Link>
    </Card>}
    {completed && <Card className="space-y-2 p-4">
      <h3 className="text-sm font-medium text-white">Last completed scan</h3>
      <p className="text-xs text-gray-400">{formatDate(completed.completed_at || completed.created_at)}</p>
      <p className="text-sm text-gray-200">{assurance(completed)}</p>
      <Link href={`/scans/${encodeURIComponent(completed.id)}?tab=coverage`} className={link}>Check coverage gaps →</Link>
    </Card>}
    <Card className="space-y-2 p-4">
      <h3 className="text-sm font-medium text-white">Evidence and artifacts</h3>
      {hunt && <Link href={huntRunHref(hunt, 'requests')} className={`block ${link}`}>Hunt requests</Link>}
      {completed && <Link href={`/scans/${encodeURIComponent(completed.id)}`} className={`block ${link}`}>Scan report and exports</Link>}
      {evidence.slice(0, 4).map(id => <Link key={id} href={`/evidence?object_id=${id}`} className={`block ${link}`}>Evidence {id.slice(0, 8)}</Link>)}
      <p className="text-xs text-gray-400">Recent records only. Open a finding for its evidence history.</p>
    </Card>
  </aside>
}
