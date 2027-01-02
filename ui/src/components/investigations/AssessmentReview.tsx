'use client'

import { useEffect, useMemo, useState } from 'react'
import Link from '@/components/WorkspaceLink'
import { Button, Card, ConfirmDialog, Select } from '@/components/ui'
import { API_URL, getApiErrorMessage } from '@/lib/apiConfig'
import { pathSegment } from '@/lib/apiPath.mjs'
import { useCan, usePageAllowed } from '@/lib/useSessionCapabilities'
import { navigationAllowed } from '@/lib/workspaceCapabilities'
import { assessmentFindingChanged, assertCompleteAssessment } from '@/lib/assessmentReport'
import { AssessmentExportPanel } from './AssessmentExportPanel'

type Run = { id: string; created_at: string; coverage_status?: string }
type Version = Run & { digest: string; finding_count: number }
type Reviewer = { id: string; route: string; origin: string; model: string }
type Opinion = { reviewer: Reviewer; finding_id: string; severity: string; verdict: string; explanation: string; limitations: string }
type Workspace = { scans: Run[]; hunts: Run[]; snapshots: Version[]; providers: Reviewer[] }
type Finding = {
  id: string; fingerprint: string; title: string; severity: string; proof: string; status: string
  retest: string | null; retest_verdict?: string | null; checked: string | null; sources: string[]; evidence_digest: string
  observations: Record<string, unknown>; references: { id: string; digest: string | null }[]
  review_input: Record<string, unknown>
}
type Comparison = {
  scan_id: string; hunt_id: string; scan_seconds: number | null; hunt_seconds: number | null
  scan: number; hunt: number; comparable: boolean; degraded: boolean
  shared?: number; scan_only?: number; hunt_only?: number; combined?: number; increase_percent?: number | null
}
type Snapshot = Version & { target_id: string; findings: Finding[]; reviews: Opinion[]; comparison: Comparison | null }

async function read<T>(url: string, options: RequestInit): Promise<T> {
  const response = await fetch(url, { ...options, cache: 'no-store' })
  if (!response.ok) throw new Error(await getApiErrorMessage(response, 'Assessment unavailable. Check permissions and engine version.'))
  return response.json()
}

const when = (run: Run) => new Date(run.created_at).toLocaleString() + ' · ' + run.id.slice(0, 8)
const facts = (f: Finding) => [
  f.proof, f.status,
  f.retest && 'Retest status · ' + f.retest.replaceAll('_', ' '),
  f.retest_verdict && 'Retest verdict · ' + f.retest_verdict.replaceAll('_', ' '),
].filter(Boolean).join(' · ')

function Contribution({ result: c }: { result: Comparison }) {
  const elapsed = (value: number | null) => value == null ? 'unavailable' : value + 's'
  return <Card className="space-y-3 p-4">
    <h3 className="font-semibold text-white">What did Hunt add?</h3>
    <div className="flex flex-wrap gap-x-6 gap-y-3">
      {Object.entries({ Scan: c.scan, Hunt: c.hunt, Shared: c.shared, 'Scan only': c.scan_only,
        'Hunt only': c.hunt_only, Combined: c.combined }).map(([key, n]) => n != null &&
        <div key={key}><p className="text-xs text-gray-400">{key}</p><p className="text-lg font-semibold tabular-nums">{n}</p></div>)}
    </div>
    {c.comparable ? <p className="text-sm text-gray-300">{c.increase_percent != null && <strong className="text-emerald-400">+{c.increase_percent}% over Scan. </strong>}
      Distinct verified fingerprints for this pair. Several can share one root cause. Hunt credit includes engine and external decisions. First discovery and planner attribution are unknown.</p>
      : <p className="text-sm text-amber-300">Incremental contribution withheld. {c.degraded ? 'The Scan reported partial coverage.' : 'Comparable conditions were not confirmed.'}</p>}
    <div className="flex flex-wrap gap-3 text-xs text-blue-400">
      <Link href={'/scans/' + c.scan_id}>Scan runtime · {elapsed(c.scan_seconds)}</Link>
      <Link href={'/hunt?run=' + c.hunt_id}>Hunt elapsed time · {elapsed(c.hunt_seconds)}</Link>
      <span className="text-gray-400">Model cost unavailable in these records</span>
    </div>
  </Card>
}

function Evidence({ finding, canCompare }: { finding: Finding; canCompare: boolean }) {
  return <div className="space-y-1 wrap-anywhere text-xs text-gray-300">
    <p>{finding.severity} · {facts(finding)}</p>
    {canCompare && finding.sources.length > 0 && <p>Proof source · {finding.sources.join(', ')}</p>}
    {finding.checked && <p>Last verification · {new Date(finding.checked).toLocaleString()}</p>}
    {Object.entries(finding.observations).map(([key, value]) => <p key={key}>{key.replaceAll('_', ' ')} · {String(value)}</p>)}
    <code className="block text-gray-400">SHA-256 · {finding.evidence_digest}</code>
    {finding.references.map(ref => <p key={ref.id}>Object {ref.id} · {ref.digest ?? 'No stored digest'}</p>)}
  </div>
}

function EvidenceRegister({ snapshot, baseline, providers, busy, review, canCompare }: {
  snapshot: Snapshot; baseline: Snapshot | null; providers: Reviewer[]; busy: boolean; canCompare: boolean
  review: (finding: Finding, provider: Reviewer) => void
}) {
  const canReview = useCan('findings.triage') && (canCompare || !snapshot.comparison)
  const [query, setQuery] = useState('')
  const [limit, setLimit] = useState(25)
  const [source, setSource] = useState('')
  const [route, setRoute] = useState('')
  const reviewer = providers.find(p => p.route === route)
  const items = useMemo(() => {
    const old = new Map(baseline?.findings.map(f => [f.fingerprint, f]))
    const result = snapshot.findings.map(f => {
      const before = old.get(f.fingerprint)
      old.delete(f.fingerprint)
      const changed = before && assessmentFindingChanged(before, f, canCompare)
      return { before, f: f as Finding | undefined, change: !baseline ? '' : !before ? 'New' : changed ? 'Changed' : 'Unchanged' }
    })
    for (const before of old.values()) result.push({ before, f: undefined, change: 'Missing · review required' })
    return result.filter(({ f, before }) => (!source || f?.sources.includes(source))
      && (f ?? before)!.title.toLowerCase().includes(query.toLowerCase()))
  }, [snapshot, baseline, query, source, canCompare])
  return <Card className="space-y-3 p-4">
    <h3 className="font-semibold text-white">Evidence register · {items.length}</h3>
    <p className="text-xs text-gray-400">The target’s state at capture. {canCompare && snapshot.comparison && 'Source tags identify proof in the selected runs. '}Missing evidence does not establish a fix.</p>
    <div className="no-print flex flex-wrap items-center gap-2">
      <input aria-label="Filter findings" placeholder="Filter findings" value={query} onChange={e => setQuery(e.target.value)}
        className="min-w-0 rounded-lg border border-gray-700 bg-gray-950 px-3 py-2 text-sm" />
      {canCompare && snapshot.comparison && <Select aria-label="Filter by proof source" fullWidth={false} value={source} onChange={e => setSource(e.target.value)}>
        <option value="">All sources</option><option value="scan">Scan proof</option><option value="hunt">Hunt proof</option>
      </Select>}
    </div>
    {canReview && <div className="no-print space-y-2 rounded-lg bg-gray-950/50 p-3 text-xs text-gray-400">
      <h4 className="font-medium text-gray-100">Independent opinion</h4>
      {providers.length ? <Select aria-label="Independent reviewer" value={route} onChange={e => setRoute(e.target.value)}>
        <option value="">Select an approved reviewer…</option>
        {providers.map(p => <option key={p.route} value={p.route}>{p.id} · {p.model} · {p.origin}</option>)}
      </Select> : <p>Configure a model on the engine to enable independent review.</p>}
      <p>Open a finding to inspect the exact input. The reviewer sees only structured observations and proof flags. Opinions cannot change proof or close a finding.</p>
    </div>}
    {items.slice(0, limit).map(({ f, before, change }) => {
      const item = (f ?? before)!
      const opinions = snapshot.reviews.filter(r => r.finding_id === f?.id)
      const disagreement = new Set(opinions.map(o => o.verdict + '/' + o.severity)).size > 1
      return <details key={item.id} className="border-t border-gray-800 pt-3">
        <summary className="cursor-pointer wrap-anywhere text-sm text-gray-200">
          <span className="font-medium">{item.title}</span>
          <span className="ml-2 text-xs text-gray-400">{item.severity} · {item.proof}{canCompare && item.sources.map(s => ' · ' + s).join('')}</span>
          {change && <span className="ml-2 text-xs text-blue-300">{change}</span>}
          {disagreement && <span className="ml-2 text-xs text-amber-300">Reviewers disagree</span>}
        </summary>
        <div className="mt-3 grid gap-4 sm:grid-cols-2">
          {before && <div><p className="mb-2 text-xs font-medium text-gray-400">Baseline</p><Evidence finding={before} canCompare={canCompare} /></div>}
          {f && <div><p className="mb-2 text-xs font-medium text-gray-400">Selected version</p><Evidence finding={f} canCompare={canCompare} /></div>}
        </div>
        {f && <Link className="mt-3 inline-block text-xs text-blue-400" href={'/findings/' + f.id}>Open current finding</Link>}
        <div className="mt-3 grid gap-3 md:grid-cols-2">{opinions.map(o => <div className="wrap-anywhere rounded-lg bg-gray-800/60 p-3 text-xs" key={o.reviewer.route}>
          <p className="font-semibold">{o.reviewer.model} · {o.verdict} · {o.severity}</p>
          <p className="my-2">{o.explanation}</p><p className="text-gray-400">{o.limitations}</p>
        </div>)}</div>
        {f && canReview && reviewer && !opinions.some(o => o.reviewer.route === reviewer.route) &&
          <Button className="no-print mt-2" size="sm" variant="secondary" disabled={busy} onClick={() => review(f, reviewer)}>Preview reviewer input</Button>}
      </details>
    })}
    {limit < items.length && <Button size="sm" variant="secondary" onClick={() => setLimit(n => n + 25)}>Show more</Button>}
  </Card>
}

export function AssessmentReview({ targetId }: { targetId: string }) {
  const allowed = usePageAllowed()
  const canCompare = ['/scans', '/hunt'].every(path => navigationAllowed(path) && allowed(path))
  return <ReviewPanel key={targetId + ':' + canCompare} targetId={targetId} canCompare={canCompare} />
}

function ReviewPanel({ targetId, canCompare }: { targetId: string; canCompare: boolean }) {
  const canEdit = useCan('targets.edit')
  const canDelete = useCan('records.delete')
  const endpoint = `${API_URL}/targets/${pathSegment(targetId)}/assessments`
  const [data, setData] = useState<Workspace>()
  const [selected, setSelected] = useState('')
  const [prior, setPrior] = useState('')
  const [runs, setRuns] = useState({ scan: '', hunt: '', confirmed: false })
  const { scan, hunt, confirmed } = runs
  const [generation, reload] = useState(0)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [loadedPair, setPair] = useState<{ current: Snapshot; baseline: Snapshot | null }>()
  const [confirm, setConfirm] = useState<'delete' | { f: Finding; p: Reviewer }>()
  useEffect(() => {
    const controller = new AbortController()
    const options = { signal: controller.signal }
    setPair(undefined)
    setError('')
    async function load() {
      const info = await read<Workspace>(endpoint, options)
      if (options.signal.aborted) return
      setData(info)
      // The latest 100 choices may have changed while this request was in flight.
      // A comparability confirmation belongs only to the exact pair still listed.
      setRuns(current => {
        const scan = info.scans.some(r => r.id === current.scan) ? current.scan : ''
        const hunt = info.hunts.some(r => r.id === current.hunt) ? current.hunt : ''
        return scan === current.scan && hunt === current.hunt ? current : { scan, hunt, confirmed: false }
      })
      const listed = (key: string) => info.snapshots.some(s => s.id === key)
      const id = listed(selected) ? selected : info.snapshots[0]?.id
      // The gateway may have withdrawn access to a pair since the last refresh.
      // Never automatically compare a new version with an inaccessible baseline.
      if (selected !== (id ?? '') || (prior && (!listed(prior) || prior === id))) {
        setConfirm(undefined)
        setSelected(id ?? '')
        setPrior('')
        return
      }
      if (!id) return
      async function version(key: string) {
        const result = await read<Snapshot>(endpoint + '/snapshots/' + pathSegment(key), options)
        const entry = info.snapshots.find(s => s.id === key)
        if (!entry || result.id !== key || result.target_id !== targetId || entry.digest !== result.digest) {
          throw new Error('Assessment changed. Select an available version.')
        }
        // Older engines return the frozen count in history only. Always check
        // the list against that independent count, including for the baseline.
        if (result.finding_count !== undefined && result.finding_count !== entry.finding_count) {
          throw new Error('Assessment finding count changed. Reload the saved version.')
        }
        const version = { ...result, finding_count: entry.finding_count }
        assertCompleteAssessment(version)
        return version
      }
      const [current, baseline] = await Promise.all([version(id), prior ? version(prior) : null])
      if (!options.signal.aborted) setPair({ current, baseline })
    }
    void load().catch(e => { if (!options.signal.aborted) setError(e.message) })
    return () => controller.abort()
  }, [endpoint, generation, prior, selected, targetId])

  async function save(path: string, body?: object) {
    setBusy(true)
    setError('')
    try {
      const result = await read<{ id?: string }>(endpoint + path, body
        ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }
        : { method: 'DELETE' })
      if (!body || result.id) {
        setSelected(result.id ?? '')
        setPrior(body ? selected : '')
      }
      reload(n => n + 1)
    } catch (e) { setError((e as Error).message) }
    finally { setBusy(false); setConfirm(undefined) }
  }
  const choose = (choices: Run[], key: 'scan' | 'hunt', label: string) =>
    <Select aria-label={label} disabled={busy} value={runs[key]} onChange={e => setRuns({ ...runs, [key]: e.target.value, confirmed: false })}>
      <option value="">Optional {label}</option>
      {choices.map(r => <option key={r.id} value={r.id}>{when(r)} {r.coverage_status}</option>)}
    </Select>
  const versions = data?.snapshots.map(s => <option key={s.id} value={s.id}>{when(s)} · {s.finding_count} findings</option>)
  const pair = loadedPair?.current.id === selected && (loadedPair.baseline?.id ?? '') === prior ? loadedPair : null
  return <div className="space-y-4 text-sm text-gray-200">
    {error && <div role="alert" className="rounded-lg border border-amber-700/60 p-3 text-amber-200">{error}
      <Button size="sm" variant="ghost" onClick={() => reload(n => n + 1)}>Reload</Button></div>}
    {!data && !error && <p role="status">Loading assessment history…</p>}
    {data && <Card className="no-print space-y-3 p-4">
      <div className="flex items-center justify-between"><h3 className="font-semibold text-white">Assessment history</h3>
        <Button disabled={busy} variant="ghost" size="sm" onClick={() => reload(n => n + 1)}>Refresh</Button></div>
      {canEdit && <>
        <p className="text-xs text-gray-400">Freeze the target’s current findings and evidence references.{canCompare && ' Select two completed runs to include a comparison.'}</p>
        {canCompare && <div className="grid gap-2 md:grid-cols-2">{choose(data.scans, 'scan', 'Scan')}{choose(data.hunts, 'hunt', 'Hunt')}</div>}
        {scan && hunt && <label className="flex items-start gap-2 text-xs"><input type="checkbox" disabled={busy} checked={confirmed} onChange={e => setRuns({ ...runs, confirmed: e.target.checked })} />
          I confirmed the same application revision, initial state, access, policy and equivalent budgets.</label>}
        <Button size="sm" loading={busy} disabled={Boolean(scan) !== Boolean(hunt)} onClick={() => save('/snapshots',
          { scan_id: scan || null, hunt_id: hunt || null, comparable: confirmed })}>Save assessment version</Button>
      </>}
      {data.snapshots.length > 0 ? <>
        <div className="grid gap-3 border-t border-gray-800 pt-3 md:grid-cols-2">
          <label>Selected version<Select disabled={busy} value={selected} onChange={e => { setSelected(e.target.value); setPrior('') }}>{versions}</Select></label>
          <label>Compare against<Select disabled={busy} value={prior} onChange={e => setPrior(e.target.value)}>
            <option value="">No baseline</option>{versions?.filter(v => v.key !== selected)}
          </Select></label>
        </div>
        {data.snapshots.length === 100 && <p>Showing the latest 100 versions.</p>}
      </> : <p className="text-xs text-gray-400">No saved versions yet.</p>}
    </Card>}
    {pair && data && <>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="wrap-anywhere text-xs text-gray-400">Captured {when(pair.current)} · SHA-256 {pair.current.digest}</p>
        {canDelete && <Button className="no-print" variant="ghost" size="sm" disabled={busy} onClick={() => setConfirm('delete')}>Delete version</Button>}
      </div>
      {canCompare && pair.current.comparison && <Contribution result={pair.current.comparison} />}
      <EvidenceRegister key={selected} snapshot={pair.current} baseline={pair.baseline} providers={data.providers} busy={busy} canCompare={canCompare} review={(f, p) => setConfirm({ f, p })} />
      {confirm && <ConfirmDialog open title={confirm === 'delete' ? 'Delete this assessment version?' : 'Request an independent opinion?'}
        message={confirm === 'delete' ? 'Permanently removes this snapshot and its reviews. Original findings and runs stay unchanged.' :
          <span className="block space-y-2 wrap-anywhere"><span>{confirm.p.model} · {confirm.p.origin}</span>
            <code tabIndex={0} className="block max-h-[40dvh] overflow-y-auto overscroll-contain whitespace-pre-wrap">{JSON.stringify(confirm.f.review_input, null, 2)}</code>
            <span>Only these fields and the standard review instructions will be sent. Provider charges may apply.</span></span>}
        busy={busy} danger={confirm === 'delete'} confirmLabel={confirm === 'delete' ? 'Delete version' : 'Send for review'}
        onCancel={() => setConfirm(undefined)} onConfirm={() => confirm === 'delete' ? save('/snapshots/' + pathSegment(selected)) :
          save('/reviews', { snapshot_id: selected, digest: pair.current.digest, finding_id: confirm.f.id, provider: confirm.p.id, route: confirm.p.route })} />}
    </>}
    <AssessmentExportPanel key={selected} snapshot={pair?.current ?? null} baseline={pair?.baseline ?? null} canCompare={canCompare} />
  </div>
}
