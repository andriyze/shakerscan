import type { Finding, Scan } from './api'
import type { HuntV2 } from './huntV2'
import { pendingDecisions } from './huntRunModel.mjs'
import { huntTargetTitle } from './huntListModel.mjs'
import { reviewHref, type InstructionProposal } from './instructionProposalsModel.mjs'
import { isTargetId } from './targetSearchModel.mjs'

export const queueLabels = {
  permission: 'Permission requests',
  budget: 'Exhausted budgets',
  interrupted: 'Interrupted runs',
  finding: 'Finding review',
  knowledge: 'Knowledge proposals',
  report_review: 'Report approval',
  report_ready: 'Ready for delivery',
}

export type QueueKind = keyof typeof queueLabels
export interface QueueItem {
  id: string
  kind: QueueKind
  targetId?: string
  label: string
  title: string
  when?: string | null
  href: string
  action: string
}

export interface PendingPermission {
  id: string
  hunt_id: string
  status: string
  title: string
  created_at: string
  kind: string
}

export interface ReviewNotice {
  campaign_id: string
  version: number
  kind: 'report_review' | 'report_ready'
  created_at: number
  link: string
}

// Only the exact console route for this campaign and version is a valid handoff.
// Never make a link from a URL supplied by a model or a report.
export function reportItem(notice: ReviewNotice): QueueItem | null {
  const { campaign_id: campaign, version, kind } = notice
  if (!/^cmp_[a-f0-9]{16}$/.test(campaign) || !Number.isSafeInteger(version) || version < 1
    || (kind !== 'report_review' && kind !== 'report_ready')) return null
  const href = `/_enterprise/#reports?campaign=${campaign}&review=${version}`
  if (notice.link !== href) return null
  return {
    id: `report:${campaign}:${version}`, kind, href, label: campaign,
    when: Number.isSafeInteger(notice.created_at) && notice.created_at > 0 && notice.created_at < 1e12
      ? new Date(notice.created_at * 1000).toISOString() : null,
    title: `Report v${version} · ${kind === 'report_review' ? 'awaiting approval' : 'approved for delivery'}`,
    action: 'Open report',
  }
}

export function operatorQueue({
  hunts = [], permissions = [], proposals = [], findings = [], scans = [], reports = [], targetId,
}: {
  hunts?: HuntV2[]
  permissions?: PendingPermission[]
  proposals?: InstructionProposal[]
  findings?: Finding[]
  scans?: Scan[]
  reports?: ReviewNotice[]
  targetId?: string
}): QueueItem[] {
  const items: QueueItem[] = []
  // The permission feed identifies the owning Hunt. The subject can name a different
  // target (such as a credential's home). Never use the subject to infer ownership.
  const byRun = new Map(hunts.map(hunt => [hunt.hunt_id, hunt]))
  const budgetRequests = new Set<string>()
  for (const request of permissions) {
    if (request.status !== 'pending' || !isTargetId(request.hunt_id)) continue
    const hunt = byRun.get(request.hunt_id)
    if (request.kind === 'budget.raise') budgetRequests.add(request.hunt_id)
    items.push({
      kind: 'permission', id: `permission:${request.id}`, targetId: hunt?.target_id,
      label: hunt ? huntTargetTitle(hunt) : `Hunt ${request.hunt_id.slice(0, 8)}`,
      title: request.title || 'Permission requested', when: request.created_at,
      action: 'Review in Hunt', href: `/hunt?run=${request.hunt_id}`,
    })
  }
  for (const hunt of byRun.values()) {
    if (!isTargetId(hunt.hunt_id)) continue
    const budget = pendingDecisions(hunt).some(item => item.kind === 'budget')
    if (budget && budgetRequests.has(hunt.hunt_id)) continue
    if (!budget && hunt.status !== 'failed') continue
    items.push({
      kind: budget ? 'budget' : 'interrupted', id: `hunt:${hunt.hunt_id}`, targetId: hunt.target_id,
      label: huntTargetTitle(hunt), when: hunt.updated_at || hunt.completed_at || hunt.created_at,
      title: `${budget ? 'Budget exhausted' : 'Hunt failed'} · ${hunt.objective || hunt.hunt_id.slice(0, 8)}`,
      action: 'Open Hunt', href: `/hunt?run=${hunt.hunt_id}`,
    })
  }
  for (const scan of scans) {
    if (scan.status !== 'failed' || !isTargetId(scan.id)) continue
    items.push({
      id: `scan:${scan.id}`, kind: 'interrupted', targetId: scan.target_id || undefined,
      label: scan.target_name || scan.target_url, title: `Scan failed · ${scan.id.slice(0, 8)}`,
      when: scan.completed_at || scan.created_at, action: 'Review activity', href: `/scans/${scan.id}?tab=activity`,
    })
  }
  for (const f of findings) {
    const explicit = f.analyst_verdict === 'needs_review' || f.analyst_verdict === 'retest_needed'
    if (!isTargetId(f.id) || f.status !== 'active' || (!explicit && (f.analyst_verdict || f.proof_state !== 'suspected'))) continue
    const reason = f.analyst_verdict === 'retest_needed' ? 'Retest requested' : explicit ? 'Needs review' : 'Suspected'
    items.push({
      id: `finding:${f.id}`, kind: 'finding', targetId: f.target_id, label: f.target_name || f.target_url || f.target_id || 'Finding',
      title: `${reason} · ${f.title}`, when: f.analyst_verdict_at || f.last_seen_at,
      action: 'Review finding', href: `/findings/${f.id}`,
    })
  }
  for (const p of proposals) {
    if (!isTargetId(p.target_id) || p.status !== 'pending') continue
    items.push({
      id: `proposal:${p.id}`, kind: 'knowledge', targetId: p.target_id, label: p.target_name || p.target_url || p.target_id,
      title: `${p.kind === 'saved_action' ? 'Saved action' : 'Instructions'} · ${p.title}`,
      when: p.created_at, action: 'Review on target', href: reviewHref(p.target_id),
    })
  }
  for (const notice of reports) {
    const item = reportItem(notice)
    if (item) items.push(item)
  }
  const priorities: Record<QueueKind, number> = {
    permission: 0, budget: 1, report_review: 2, report_ready: 3, knowledge: 4, finding: 5, interrupted: 6,
  }
  return items.filter(item => !targetId || item.targetId === targetId)
    .sort((a, b) => priorities[a.kind] - priorities[b.kind]
      || (Date.parse(a.when || '') || 0) - (Date.parse(b.when || '') || 0)
      || a.id.localeCompare(b.id))
}

export function nextQueueItem(items: QueueItem[], current?: string): QueueItem | undefined {
  if (!items.length) return undefined
  return items[(items.findIndex(item => item.id === current) + 1) % items.length]
}
