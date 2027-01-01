'use client'

import { useState } from 'react'
import { getFindings, getMissionTimeline, getScans } from '@/lib/api'
import { API_URL } from '@/lib/apiConfig'
import { getJson } from '@/lib/fetchLayer.mjs'
import { isListV1, listV1Params } from '@/lib/listPage.mjs'
import { listHuntsV2 } from '@/lib/huntV2'
import { getTargetAsset } from '@/lib/targetAssetApi'
import { getPendingProposals, getTargetProposals } from '@/lib/instructionProposalsApi'
import { navigationAllowed, workspaceIsManaged } from '@/lib/workspaceCapabilities'
import { useCan, usePageAllowed, useSessionCapabilities } from '@/lib/useSessionCapabilities'
import { usePoll } from '@/lib/usePoll'
import { operatorQueue, type PendingPermission, type ReviewNotice } from '@/lib/operatorQueue'

async function permissions(signal: AbortSignal) {
  const params = new URLSearchParams({ ...listV1Params({ limit: 100 }), status: 'pending' })
  const body = await getJson<unknown>(`${API_URL}/hunts/permission-requests?${params}`, { signal })
  if (!isListV1<PendingPermission>(body)) throw new Error('Permission feed unavailable')
  return body
}

async function reports(signal: AbortSignal) {
  const response = await fetch('/_enterprise/reports/reviews/inbox', {
    signal, cache: 'no-store', redirect: 'error', headers: { Accept: 'application/json' },
  })
  // Older gateways have no report inbox.
  if (response.status === 404 || response.status === 403) return null
  if (!response.ok) throw new Error('Report inbox unavailable')
  const result = await response.json() as { items: ReviewNotice[]; truncated: boolean }
  if (!Array.isArray(result?.items)) throw new Error('Report inbox unavailable')
  return result
}

interface Access {
  hunts: boolean
  scans: boolean
  proposals: boolean
  findings: boolean
  timeline: boolean
  reports: boolean
}

async function loadRecords(targetId: string | undefined, access: Access, signal: AbortSignal) {
  const unavailable: string[] = []
  const limited: string[] = []
  // One unavailable feed must neither hide other decisions nor imply that the queue is empty.
  async function read<T>(name: string, enabled: boolean, fetchPage: () => Promise<T>, partial?: (page: T) => boolean) {
    if (!enabled) return null
    try {
      const page = await fetchPage()
      if (partial?.(page)) limited.push(name)
      return page
    } catch (error) {
      if (signal.aborted) throw error
      unavailable.push(name)
      return null
    }
  }

  const limit = targetId ? 25 : 100
  const huntsPage = (label: string, status?: 'failed' | 'budget_exhausted') =>
    read(label, access.hunts && (!status || !targetId), () => listHuntsV2({
      targetId, status, sortBy: 'updated_at', sortOrder: 'desc', limit,
    }, signal), page => page.total > page.hunts.length)

  // A target workspace only joins permission requests to *its* returned runs. Global
  // inbox reads failed/budget rows separately so busy healthy runs cannot displace them.
  const [asset, scans, hunts, failed, exhausted, findings, timeline, requests, proposals, notices] = await Promise.all([
    read('Target details', Boolean(targetId), () => getTargetAsset(targetId!, signal)),
    read(targetId ? 'Scans' : 'Failed scans', access.scans, () => getScans({
      target_id: targetId, limit, status: targetId ? undefined : 'failed',
    }, signal), page => (page.total ?? (page.scans.length === limit ? limit + 1 : 0)) > page.scans.length),
    huntsPage('Recent Hunts'), huntsPage('Failed Hunts', 'failed'), huntsPage('Budget stops', 'budget_exhausted'),
    read('Findings', access.findings, () => getFindings({
      status: 'active', target_id: targetId, include_archived_targets: Boolean(targetId),
      limit, sort_by: 'last_seen', sort_order: 'desc',
    }, signal), page => page.total > page.findings.length),
    read('Timeline', Boolean(targetId) && access.timeline, () => getMissionTimeline({ target_id: targetId, limit }, signal),
      page => page.events.length === limit),
    read('Permissions', access.hunts, () => permissions(signal), page => page.has_more),
    read('Proposals', access.proposals, () => targetId ? getTargetProposals(targetId, signal) : getPendingProposals(100, signal),
      page => page.has_more),
    read('Reports', !targetId && access.reports, () => reports(signal), page => Boolean(page?.truncated)),
  ])
  const inScope = (row: { target_id?: string | null }) => !targetId || row.target_id === targetId
  const runList = hunts?.hunts.filter(inScope) ?? []
  const scanList = scans?.scans.filter(inScope) ?? []
  const findingList = findings?.findings.filter(inScope) ?? []
  const queue = operatorQueue({
    targetId, hunts: [...(failed?.hunts ?? []), ...(exhausted?.hunts ?? []), ...runList],
    findings: findingList, scans: scanList, proposals: proposals?.proposals,
    permissions: requests?.items, reports: notices?.items,
  })
  return {
    scans: scanList, hunts: runList, findings: findingList, events: timeline?.events.filter(inScope) ?? [],
    asset, queue, unavailable, limited, updatedAt: new Date(),
  }
}

export type InvestigationData = Awaited<ReturnType<typeof loadRecords>>

export function useInvestigation(targetId?: string) {
  const role = useSessionCapabilities().role
  const allowed = usePageAllowed()
  const canSee = (path: string) => navigationAllowed(path) && allowed(path)
  const access: Access = {
    hunts: canSee('/hunt'), scans: canSee('/scans'), findings: canSee('/findings'),
    proposals: useCan('knowledge.decide') && canSee('/targets'),
    // Enterprise exposes the activity API even when there is no standalone Timeline page.
    timeline: allowed('/timeline') && (navigationAllowed('/timeline') || workspaceIsManaged()),
    reports: workspaceIsManaged() && (role === 'operator' || role === 'admin'),
  }
  const key = JSON.stringify([targetId, access])
  const [answer, setAnswer] = useState<{ key: string; data: InvestigationData }>()
  const poll = usePoll(async signal => {
    const data = await loadRecords(targetId, access, signal)
    if (!signal.aborted) setAnswer({ key, data })
  }, { intervalMs: 30_000, deps: [key] })
  return { data: answer?.key === key ? answer.data : undefined, access, ...poll }
}
