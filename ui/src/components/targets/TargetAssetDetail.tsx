'use client'

import { useCallback, useEffect, useState } from 'react'
import { SharedServicePorts } from './SharedServicePorts'
import { TargetSkillEditor } from './TargetSkillEditor'
import { TargetActionsEditor } from './TargetActionsEditor'
import { TargetLearnedKnowledge } from './TargetLearnedKnowledge'
import { PendingProposalBadge, TargetPendingProposals } from './TargetPendingProposals'
import { TargetHuntPermissions } from './TargetHuntPermissions'
import { TargetInterpretations } from './TargetInterpretations'
import { TargetKnowledgeChanges } from './TargetKnowledgeChanges'
import { TargetDiscoveredSecrets } from './TargetDiscoveredSecrets'
import { TargetLivenessCard } from './TargetLivenessCard'
import { AssetCollections } from '@/components/collections/AssetCollections'
import { AssetCredentials } from '@/components/collections/AssetCredentials'
import { useRouter } from 'next/navigation'
import { getTargetProposals } from '@/lib/instructionProposalsApi'
import { anchorKind, REVIEW_ANCHOR, reviewTarget, type InstructionProposal } from '@/lib/instructionProposalsModel.mjs'
import { scrollBehavior } from '@/lib/motion.mjs'
import Link from '@/components/WorkspaceLink'
import { Button, Card, CardSkeleton, EmptyState, ErrorState, Field, Input, Modal, PageHeader, RecordNotFound, Select } from '@/components/ui'
import { isNotFoundError } from '@/lib/fetchLayer.mjs'
import { authorizedByPhrase } from '@/lib/assetAuthorization.mjs'
import { formatDate, restoreTarget, updateTargetMetadata } from '@/lib/api'
import { featureEnabled } from '@/lib/workspaceCapabilities'
import { useCan, usePageAllowed } from '@/lib/useSessionCapabilities'
import {
  ARCHIVE_REASON_OPTIONS, archiveTargetAsset, authorizeTargetAsset, enableTargetNetworkView, getTargetAsset, getTargetAssetHistory, renameTargetAsset,
  type ArchiveReason, type AssetDetail, type AssetHistory, type AssetHistoryKind,
} from '@/lib/targetAssetApi'

const HISTORY_KIND_WORDS: Record<string, string> = {
  web_dast: 'Web scan', scan: 'Web scan', device_posture: 'Network discovery', device_probe: 'Device check',
  device_web_dast: 'Device web scan', model_intake: 'Model intake', scans: 'Scan', findings: 'Finding', hunts: 'Hunt',
}

/** What a history row is, in words: a stored kind such as "web_dast" is not shown as is. */
function historyRecordKind(
  item: { run_kind?: string | null; scan_type?: string | null; severity?: string | null },
  rowKind: string,
): string {
  if (rowKind === 'hunts') return 'Hunt'
  if (rowKind === 'findings') return item.severity ? `${item.severity.charAt(0).toUpperCase()}${item.severity.slice(1)} finding` : 'Finding'
  const raw = String(item.run_kind || item.scan_type || rowKind)
  return HISTORY_KIND_WORDS[raw] || raw.replaceAll('_', ' ')
}

export function TargetAssetDetail({ id }: {id: string}) {
  const router = useRouter()
  const [data,setData] = useState<AssetDetail | null>(null)
  const [error,setError] = useState<string | null>(null)
  const [missing,setMissing] = useState(false)
  const [busy,setBusy] = useState(false)
  const [refresh,setRefresh] = useState(0)
  const [edit,setEdit] = useState<'name' | 'authority' | null>(null)
  const [archiveDialog,setArchiveDialog] = useState<{reason: ArchiveReason; note: string} | null>(null)
  const [details,setDetails] = useState<{owner: string; environment: string; cohort: string} | null>(null)
  const [value,setValue] = useState('')
  const [confirmed,setConfirmed] = useState(false)
  const canEdit = useCan('targets.edit')
  const canScan = useCan('scans.start')
  const canReadSecrets = useCan('secrets.read')
  const pageAllowed = usePageAllowed()
  const [historyKind,setHistoryKind] = useState<AssetHistoryKind>('all')
  const [historyOffset,setHistoryOffset] = useState(0)
  const [history,setHistory] = useState<AssetHistory | null>(null)
  const [historyError,setHistoryError] = useState<string | null>(null)
  const [originSecretCounts,setOriginSecretCounts] = useState<Record<string, number>>({})
  const [expandedOriginSkills,setExpandedOriginSkills] = useState<Record<string, boolean>>({})
  const [showAllOriginSecrets,setShowAllOriginSecrets] = useState(false)
  // Proposals waiting for review on this target, and a counter that tells the instruction and
  // saved-action cards to read again after a decision applied one.
  const [proposals,setProposals] = useState<InstructionProposal[] | null>(null)
  const [proposalError,setProposalError] = useState<string | null>(null)
  const [decisions,setDecisions] = useState(0)
  const [atReview,setAtReview] = useState(false)
  const recordOriginSecrets = useCallback((originId: string, count: number) => {
    setOriginSecretCounts((current) => current[originId] === count ? current : {...current,[originId]: count})
  },[])

  useEffect(() => {
    const controller = new AbortController()
    getTargetAsset(id,controller.signal).then((result) => {if (!controller.signal.aborted) {setData(result);setError(null)}})
      .catch((cause) => {if (!controller.signal.aborted) {setMissing(isNotFoundError(cause));setError(cause instanceof Error ? cause.message : 'Could not load target')}})
    return () => controller.abort()
  },[id,refresh])
  const assetId = data?.target.id
  const reviewScope = reviewTarget(id, data)
  const documentTargetId = reviewScope?.id
  useEffect(() => {
    if (!assetId) return
    // Reuse non-empty initial history embedded in GET /targets/{id}/asset to avoid a redundant
    // second waterfall request on page mount while still fetching when embedded history is empty.
    if (historyKind === 'all' && historyOffset === 0 && Array.isArray(data?.history?.items) && data.history.items.length > 0) {
      setHistory(data.history)
      setHistoryError(null)
      return
    }
    const controller = new AbortController(); setHistory(null);setHistoryError(null)
    getTargetAssetHistory(assetId,historyKind,historyOffset,controller.signal)
      .then((result) => {if (!controller.signal.aborted) setHistory(result)})
      .catch((cause) => {if (!controller.signal.aborted) setHistoryError(cause instanceof Error ? cause.message : 'Could not load history')})
    return () => controller.abort()
  },[assetId,historyKind,historyOffset,refresh,data?.history])

  useEffect(() => {
    if (!documentTargetId) return
    const controller = new AbortController(); setProposals(null); setProposalError(null)
    getTargetProposals(documentTargetId,controller.signal)
      .then((result) => {if (!controller.signal.aborted) {setProposals(result.proposals);setProposalError(null)}})
      .catch((cause) => {if (!controller.signal.aborted) setProposalError(cause instanceof Error ? cause.message : 'Could not load proposals')})
    return () => controller.abort()
  },[documentTargetId,decisions])
  // Arriving from a Hunt's review link: the anchor exists only once the proposals are loaded.
  useEffect(() => {
    if (proposals === null || typeof window === 'undefined' || window.location.hash !== `#${REVIEW_ANCHOR}`) return
    setAtReview(true)
    requestAnimationFrame(() => document.getElementById(REVIEW_ANCHOR)?.scrollIntoView({behavior: scrollBehavior(), block: 'start'}))
  },[proposals])

  const openNetwork = useCallback(async (hunt = false) => {
    if (!data) return
    setBusy(true);setError(null)
    try {
      if (!data.target.connected_device) await enableTargetNetworkView(data.target.id)
      router.push(hunt ? `/hunt?target=${encodeURIComponent(data.target.id)}` : `/devices/${data.target.id}?action=scan`)
    } catch (cause) {setError(cause instanceof Error ? cause.message : 'Could not open network workflow')}
    finally {setBusy(false)}
  },[data,router])
  async function save() {
    if (!data || !value.trim()) return
    setBusy(true)
    try {
      if (edit === 'name') await renameTargetAsset(data.target.id,value.trim())
      else {if (!confirmed) return; await authorizeTargetAsset(data.target.id,value.trim(),data.target.environment)}
      setEdit(null);setRefresh((current) => current+1);setError(null)
    } catch (cause) {setError(cause instanceof Error ? cause.message : 'Could not update target')}
    finally {setBusy(false)}
  }
  async function saveDetails() {
    if (!data || !details) return
    setBusy(true)
    try {
      await updateTargetMetadata(data.target.id, {owner: details.owner.trim(), environment: details.environment, cohort: details.cohort})
      setDetails(null);setRefresh((current) => current+1);setError(null)
    } catch (cause) {setError(cause instanceof Error ? cause.message : 'Could not update target details')}
    finally {setBusy(false)}
  }
  async function archiveThisTarget() {
    if (!data || !archiveDialog) return
    setBusy(true)
    try {
      await archiveTargetAsset(data.target.id, { reason: archiveDialog.reason, note: archiveDialog.note.trim() || undefined })
      setArchiveDialog(null);setRefresh((current) => current+1);setError(null)
    } catch (cause) {setError(cause instanceof Error ? cause.message : 'Could not archive target')}
    finally {setBusy(false)}
  }
  async function restoreThisTarget() {
    if (!data) return
    setBusy(true)
    try {
      await restoreTarget(data.target.id)
      setRefresh((current) => current+1);setError(null)
    } catch (cause) {setError(cause instanceof Error ? cause.message : 'Could not restore target')}
    finally {setBusy(false)}
  }
  if (!data && missing) return <RecordNotFound title="Target not found" message="There is no target at this address." listHref="/targets" listLabel="Back to targets" />
  if (!data) return error ? <ErrorState message={error} onRetry={() => {setError(null);setRefresh((current) => current+1)}} /> : <CardSkeleton count={4} />
  const secretOrigins = data.origins.filter(origin => origin.current_membership && origin.id !== data.target.id)
  const originSecretsListed = secretOrigins.some(origin => (originSecretCounts[origin.id] ?? 0) > 0)
  const target = data.target
  const reviewTargetId = reviewScope?.id || target.id
  const reviewTargetName = reviewScope?.name || target.name || target.locator
  const reviewAnchor = anchorKind(proposals)
  const decided = () => setDecisions((value) => value + 1)
  const authorizedOrigins = data.origins.filter(origin => origin.is_active && origin.authorized).length
  const cohortLabel = target.cohort && target.cohort !== target.environment ? ` · cohort ${target.cohort}` : ''
  return <div>
    <div className="mb-4"><Link href="/targets" className="text-sm text-blue-300">← Targets</Link></div>
    <PageHeader title={target.name || target.locator} description={`${target.locator} · ${target.environment}${target.owner ? ` · owner ${target.owner}` : ''}${cohortLabel} · one asset across application and network views`} actions={<div className="flex flex-wrap gap-2">
      {canEdit && <><Button variant="secondary" onClick={() => {setEdit('name');setValue(target.name || target.locator)}}>Rename</Button>
      <Button variant="secondary" onClick={() => setDetails({owner: target.owner || '', environment: target.environment || '', cohort: target.cohort || 'unclassified'})}>Edit details</Button>
      {target.is_active
        ? <Button variant="secondary" onClick={() => setArchiveDialog({ reason: target.liveness?.status === 'no_dns' ? 'no_dns' : target.liveness?.status === 'unreachable' ? 'unreachable' : 'manual', note: '' })}>Archive</Button>
        : <Button variant="secondary" loading={busy} onClick={() => void restoreThisTarget()}>Restore</Button>}</>}
      {featureEnabled('devices') && target.is_active && canScan && pageAllowed('/devices') && <><Button variant="secondary" loading={busy} onClick={() => void openNetwork(true)}>Network Hunt</Button><Button loading={busy} onClick={() => void openNetwork()}>Start network scan</Button></>}
    </div>} />
    {!target.is_active && (
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-100" role="status">
        <div>
          <p className="font-medium">This target is archived{target.archive?.reason ? ` (${String(target.archive.reason).replaceAll('_', ' ')})` : ''}.</p>
          <p className="mt-0.5 text-xs text-amber-200/80">
            Future scans and automatic re-discovery are paused. Historical scans, Hunts, and findings remain preserved below.
            {target.archive?.at ? ` Archived ${formatDate(target.archive.at)}.` : ''}
            {target.archive?.note ? ` Note: ${target.archive.note}` : ''}
          </p>
        </div>
        {canEdit && <Button size="sm" variant="secondary" loading={busy} onClick={() => void restoreThisTarget()}>Restore target</Button>}
      </div>
    )}
    {error && <div className="mb-4" role="alert"><ErrorState message={error} /></div>}
    {proposalError && <p role="alert" className="mb-4 text-sm text-red-300">Could not load the proposals waiting for review: {proposalError}</p>}
    <Card className="mb-6"><div className="flex flex-wrap items-start justify-between gap-4"><div><p className="text-sm text-gray-300">Asset ID <span className="font-mono text-xs text-gray-500">{target.id}</span></p><p className="mt-2 text-sm text-gray-400">{target.connected_device ? [target.device_class,target.manufacturer,target.model,target.firmware_version].filter(Boolean).join(' · ') : 'No device-specific profile yet. Enabling the network view reuses this target.'}</p><p className="mt-2 text-xs text-gray-500">Credentials, collections, findings, and execution history are shared. Each application origin keeps its exact scope.</p></div><div className="text-sm">{data.authorization ? <span className="text-emerald-300">Authorized{authorizedByPhrase(data.authorization.approved_by)}</span> : <>{authorizedOrigins > 0 && <p className="mb-2 max-w-xs text-xs text-teal-300">{authorizedOrigins === 1 ? 'One web address is' : `${authorizedOrigins} web addresses are`} authorized on {authorizedOrigins === 1 ? 'its' : 'their'} own; scans of {authorizedOrigins === 1 ? 'it' : 'them'} run under that authority. Authorizing the asset also covers the host and its other services.</p>}{canEdit && target.is_active && <Button variant="secondary" onClick={() => {setEdit('authority');setValue('operator');setConfirmed(false)}}>Authorize asset</Button>}</>}{target.connected_device && <div className="mt-3"><Link href={`/devices/${target.id}`} className="text-blue-300">Connected Devices view →</Link></div>}</div></div></Card>
    <TargetLivenessCard targetId={target.id} liveness={target.liveness} />
    <section className="mb-6"><h2 className="mb-3 text-lg font-semibold text-white">Application origins</h2>{data.origins.length === 0 ? <EmptyState message="No application origins recorded" hint="A network scan can discover HTTP services. Adding a URL on this host attaches it to this same asset." /> : <Card className="overflow-hidden p-0"><div className="overflow-x-auto"><table className="w-full text-left text-sm"><thead className="bg-gray-900 text-xs uppercase text-gray-500"><tr><th className="px-4 py-3">Origin</th><th className="px-4 py-3">Last assessment</th><th className="px-4 py-3">Scope / actions</th></tr></thead><tbody className="divide-y divide-gray-800">{data.origins.map((origin) => <tr key={origin.id}><td className="px-4 py-3"><Link href={`/targets/${origin.id}/asset`} className="break-all text-blue-300">{origin.url}</Link><p className="mt-1 text-xs text-gray-500">{origin.name || 'Application service'}</p></td><td className="px-4 py-3 text-gray-400">{origin.last_scanned_at ? formatDate(origin.last_scanned_at) : 'Not scanned'}{origin.last_grade && <span className="ml-2">{origin.last_grade}</span>}</td><td className="px-4 py-3">{!origin.current_membership ? <span className="text-xs text-amber-200">Historical address; no inherited credentials or authority</span> : origin.is_active ? <>{canScan && <Link href={`/scan/new?${new URLSearchParams({target:origin.url})}`} className="text-blue-300">Configure web scan</Link>}<span className={`ml-2 text-xs ${origin.authorized ? 'text-emerald-300' : 'text-gray-500'}`}>{origin.authorized ? 'Authorized' : 'Not authorized'}</span></> : <span className="text-gray-500">Inactive service</span>}<div className="mt-2">{(data.origins.length <= 2 || expandedOriginSkills[origin.id]) ? <TargetSkillEditor compact targetId={origin.id} targetName={origin.name || origin.url} /> : <button type="button" onClick={() => setExpandedOriginSkills((cur) => ({...cur, [origin.id]: true}))} className="text-xs text-gray-400 hover:text-blue-300">Load origin instructions…</button>}</div></td></tr>)}</tbody></table></div></Card>}</section>
    <SharedServicePorts knowledge={data.service_intelligence} targetId={target.id} />
    <section className="mb-6"><div className="mb-3 flex flex-wrap items-center justify-between gap-3"><h2 className="text-lg font-semibold text-white">Asset history</h2><Select fullWidth={false} aria-label="History kind" value={historyKind} onChange={(event) => {setHistoryKind(event.target.value as AssetHistoryKind);setHistoryOffset(0)}}><option value="all">All activity</option><option value="scans">Scans</option><option value="hunts">Hunts</option><option value="findings">Findings</option></Select></div>{historyError ? <ErrorState message={historyError} /> : !history ? <CardSkeleton count={1} /> : history.items.length === 0 ? <EmptyState message="No history for this selection" /> : <Card className="overflow-hidden p-0"><div className="overflow-x-auto"><table className="w-full text-left text-sm"><thead className="bg-gray-900 text-xs uppercase text-gray-500"><tr><th className="px-4 py-3">Record / service</th><th className="px-4 py-3">Status &amp; outcome</th><th className="px-4 py-3">When</th></tr></thead><tbody className="divide-y divide-gray-800">{history.items.map((item) => {
      const rowKind = item.record_kind || (historyKind === 'all' ? 'scans' : historyKind)
      return <tr key={`${rowKind}-${item.id}`}><td className="px-4 py-3"><div className={rowKind === 'scans' ? 'break-all text-gray-200' : 'break-words text-gray-200'}>{rowKind === 'scans' ? <Link href={`/scans/${item.id}`} className="text-blue-300 hover:underline">{item.target_url || item.id}</Link> : rowKind === 'findings' ? <Link href={`/findings/${item.id}`} className="text-blue-300 hover:underline">{item.title || item.id}</Link> : <Link href={`/hunt?target=${encodeURIComponent(item.target_id || target.id)}&run=${encodeURIComponent(item.id)}`} className="text-blue-300 hover:underline">{item.title || item.objective || item.id}</Link>}</div><div className="mt-1 text-xs text-gray-500">{historyRecordKind(item, rowKind)} · {item.target_id === target.id ? 'Host' : 'Application service'}{item.findings_count != null && rowKind !== 'findings' ? ` · ${item.findings_count} findings` : ''}</div></td><td className="px-4 py-3 text-gray-400"><span>{item.status === 'active' && rowKind === 'findings' ? 'Open' : (item.status || 'Recorded')}</span>{rowKind === 'scans' && (item.risk_assessment_state === 'not_examined' || item.application_observed === false) ? <span className="ml-2 text-xs text-amber-300">Not examined</span> : item.grade ? <span className="ml-2 font-medium text-gray-200">Grade {item.grade}</span> : null}{rowKind === 'scans' && item.assurance_score != null ? <span className="ml-2 text-xs text-gray-500">Assurance {item.assurance_score}</span> : null}{rowKind === 'findings' && item.proof_state === 'verified' ? <span className="ml-2 rounded-full bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-emerald-300">Proven</span> : null}{rowKind === 'findings' && (item.resurfaced_count ?? 0) > 0 ? <span className="ml-2 text-xs text-orange-300">Resurfaced ×{item.resurfaced_count}</span> : null}</td><td className="px-4 py-3 text-xs text-gray-500">{formatDate(item.created_at)}</td></tr>
    })}</tbody></table></div></Card>}<div className="mt-4 flex items-center justify-between"><Button variant="secondary" disabled={!history || historyOffset===0} onClick={() => setHistoryOffset(Math.max(0,historyOffset-25))}>Previous</Button><span className="text-xs text-gray-500">{history ? `${history.total} records` : 'Loading…'}</span><Button variant="secondary" disabled={!history || historyOffset+25>=history.total} onClick={() => setHistoryOffset(historyOffset+25)}>Next</Button></div></section>
    <section className="mb-6"><h2 className="mb-3 text-lg font-semibold text-white">Shared inputs</h2><div className="space-y-4"><AssetCredentials assetId={target.id} credentials={data.credentials} /><AssetCollections assetId={target.id} assetLocator={target.locator} origins={data.origins} collections={data.request_collections} onChanged={() => setRefresh(value => value + 1)} /></div></section>
    {reviewScope?.isServiceOrigin && <div data-testid="service-review-scope" className="mb-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-blue-500/30 bg-blue-500/10 px-4 py-2.5 text-sm text-blue-100">
      <span>Showing instructions, saved actions, learned knowledge, and pending proposals for <span className="font-mono text-xs">{reviewScope.originUrl || reviewScope.name}</span>.</span>
      <Link href={`/targets/${target.id}/asset`} className="text-xs text-blue-300 hover:underline">View host asset →</Link>
    </div>}
    <TargetSkillEditor targetId={reviewTargetId} targetName={reviewTargetName} refreshKey={decisions}
      pendingBadge={<PendingProposalBadge proposals={proposals} kind="instructions" />}
      pendingReview={<TargetPendingProposals proposals={proposals} kind="instructions" anchor={reviewAnchor === 'instructions'} open={atReview} onDecided={decided} />} />
    <TargetActionsEditor targetId={reviewTargetId} refreshKey={decisions}
      pendingBadge={<PendingProposalBadge proposals={proposals} kind="saved_action" />}
      pendingReview={<TargetPendingProposals proposals={proposals} kind="saved_action" anchor={reviewAnchor !== 'instructions'} open={atReview} onDecided={decided} />} />
    <TargetLearnedKnowledge targetId={reviewTargetId} refreshKey={decisions} />
    <TargetHuntPermissions targetId={target.id} />
    <TargetInterpretations targetId={target.id} />
    <TargetKnowledgeChanges targetId={target.id} />
    {/* The host's own card says "None found yet" only when no origin card below lists secrets. */}
    {canReadSecrets && <TargetDiscoveredSecrets targetId={target.id} hideWhenEmpty={originSecretsListed} />}
    {canReadSecrets && (secretOrigins.length <= 3 || showAllOriginSecrets) && secretOrigins.map(origin =>
      <TargetDiscoveredSecrets key={origin.id} targetId={origin.id} origin={origin.url} hideWhenEmpty onLoaded={(count) => recordOriginSecrets(origin.id, count)} />)}
    {canReadSecrets && secretOrigins.length > 3 && !showAllOriginSecrets && (
      <div className="mb-6">
        <Button size="sm" variant="secondary" onClick={() => setShowAllOriginSecrets(true)}>
          Check discovered secrets across {secretOrigins.length} application origins
        </Button>
      </div>
    )}
    <Modal open={edit !== null} title={edit === 'name' ? 'Rename asset' : 'Authorize asset and services'} onClose={() => {if (!busy) setEdit(null)}}><div className="space-y-4"><Field label={edit === 'name' ? 'Name' : 'Approved by'}><Input value={value} onChange={(event) => setValue(event.target.value)} /></Field>{edit === 'authority' && <label className="flex items-start gap-2 text-sm text-gray-300"><input type="checkbox" className="mt-1" checked={confirmed} onChange={(event) => setConfirmed(event.target.checked)} /><span>I am authorized to test this host and its linked services. Reuse this authority until revoked; explicit service restrictions still apply. It covers the credentials attached to this target.</span></label>}<Button disabled={!value.trim() || (edit === 'authority' && !confirmed)} loading={busy} onClick={() => void save()}>Save</Button></div></Modal>
    <Modal open={details !== null} title="Edit target details" onClose={() => {if (!busy) setDetails(null)}}>{details && <div className="space-y-4">
      <Field label="Owner"><Input value={details.owner} placeholder="team or person" onChange={(event) => setDetails({...details, owner: event.target.value})} /></Field>
      <Field label="Environment"><Select aria-label="Environment" value={details.environment} onChange={(event) => setDetails({...details, environment: event.target.value})}><option value="">unset</option><option value="production">production</option><option value="staging">staging</option><option value="development">development</option><option value="lab">lab</option></Select></Field>
      <Field label="Reporting cohort"><Select aria-label="Reporting cohort" value={details.cohort} onChange={(event) => setDetails({...details, cohort: event.target.value})}><option value="unclassified">unclassified</option><option value="production">production</option><option value="staging">staging</option><option value="lab">lab</option><option value="demo">demo</option><option value="calibration">calibration</option><option value="internal">internal</option></Select></Field>
      <p className="text-xs text-gray-500">The cohort decides which dashboard view counts this target; lab and calibration data never mix into the operational view.</p>
      <Button loading={busy} onClick={() => void saveDetails()}>Save</Button>
    </div>}</Modal>
    <Modal open={archiveDialog !== null} title="Archive target" onClose={() => {if (!busy) setArchiveDialog(null)}}>{archiveDialog && <div className="space-y-4">
      <p className="text-sm text-gray-300">Archive <strong className="break-all text-white">{target.locator}</strong>? Future schedules and automatic subdomain re-discovery pause while keeping all scan, Hunt, and finding history intact.</p>
      <Field label="Reason"><Select aria-label="Archive reason" value={archiveDialog.reason} onChange={(event) => setArchiveDialog({...archiveDialog, reason: event.target.value as ArchiveReason})}>{ARCHIVE_REASON_OPTIONS.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}</Select></Field>
      <Field label="Note (optional)"><Input value={archiveDialog.note} maxLength={500} placeholder="e.g. Retired after DNS cleanup" onChange={(event) => setArchiveDialog({...archiveDialog, note: event.target.value})} /></Field>
      <div className="flex justify-end gap-2"><Button variant="secondary" disabled={busy} onClick={() => setArchiveDialog(null)}>Cancel</Button><Button loading={busy} onClick={() => void archiveThisTarget()}>Archive target</Button></div>
    </div>}</Modal>
  </div>
}
