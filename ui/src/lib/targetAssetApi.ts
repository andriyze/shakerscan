import { pathSegment } from './apiPath.mjs'
import { API_URL } from './apiConfig'
import { apiFailure } from './apiFailure'
import { fetchHeavyRead } from './busyRetry.mjs'
import { getJson } from './fetchLayer.mjs'
import { isListV1, listV1Params } from './listPage.mjs'
import type { CredentialProfile } from './credentialApi'
import type { SharedServiceKnowledge } from '@/components/targets/SharedServicePorts'

export interface TargetAsset {
  id: string
  asset_id: string
  name: string | null
  url: string
  locator: string
  root_domain?: string
  is_active: boolean
  environment: string
  owner?: string | null
  cohort?: string | null
  port_hints?: number[]
  has_target_skill?: boolean
  connected_device: boolean
  device_class?: string | null
  manufacturer?: string | null
  model?: string | null
  firmware_version?: string | null
  origin_count?: number
  service_count?: number
  active_findings_count?: number
  network_score?: number | null
  network_grade?: string | null
  network_last_scan_id?: string | null
  network_last_scanned_at?: string | null
  /** Inventory listing only: linked web apps, newest scan, findings and authorization. */
  origins?: InventoryOrigin[]
  severity_counts?: Partial<Record<'critical' | 'high' | 'medium' | 'low' | 'info', number>>
  last_scanned_at?: string | null
  scanning?: boolean
  /** The host asset's own standing authorization, which its linked web apps inherit. */
  authorized?: boolean
  /** Active linked web apps the scan path treats as authorized (inherited or their own receipt). */
  authorized_origin_count?: number
  /** DNS, reachable and live, from the latest liveness check (docs/target-liveness.md). */
  liveness?: TargetLiveness
  /** Structured archive metadata when the target is archived. */
  archive?: TargetArchiveInfo | null
  created_at: string
  updated_at: string
}

export type ArchiveReason = 'unreachable' | 'no_dns' | 'decommissioned' | 'out_of_scope' | 'duplicate' | 'manual'
export const ARCHIVE_REASON_OPTIONS: Array<{ value: ArchiveReason; label: string }> = [
  { value: 'unreachable', label: 'Unreachable' },
  { value: 'no_dns', label: 'No DNS record' },
  { value: 'decommissioned', label: 'Decommissioned' },
  { value: 'out_of_scope', label: 'Out of scope' },
  { value: 'duplicate', label: 'Duplicate' },
  { value: 'manual', label: 'Manual / other' },
]

export interface TargetArchiveInfo {
  at?: string | null
  reason?: ArchiveReason | string | null
  note?: string | null
  by?: string | null
  previous_liveness?: string | null
}

export type LivenessStatus = 'live' | 'reachable' | 'unreachable' | 'no_dns' | 'dns_error' | 'blocked' | 'unchecked'
export interface LivenessPort {
  port: number; mode: 'http' | 'https' | 'tcp'; address: string | null
  tcp: 'open' | 'refused' | 'timeout' | 'unreachable' | 'error' | 'not_tried'
  answered: boolean; http_status?: number; note?: 'tls_failed' | 'no_answer' | 'not_http'
}
export interface TargetLiveness {
  status: LivenessStatus
  dns: 'resolves' | 'no_record' | 'error' | null
  reachable: boolean | null
  live: boolean | null
  reason: string | null
  checked_at: string | null
  unreachable_since?: string | null
  consecutive_failures?: number
  trigger: 'add' | 'pre_scan' | 'schedule' | 'manual' | null
  addresses: string[]
  ports: LivenessPort[]
}

export interface InventoryOrigin {
  id: string
  url: string
  name: string | null
  is_active: boolean
  last_scanned_at?: string | null
  last_grade?: string | null
  last_score?: number | null
  active_findings_count?: number | null
  /** Whether a scan of this web app runs under a standing authorization. */
  authorized?: boolean
}

/** Counts for each filter value over the current search, before the other filters apply. */
export interface InventoryFacets {
  total: number
  environment: Record<string, number>
  authorization: {authorized: number; unauthorized: number}
  findings: {any: number; critical_high: number; none: number}
  activity: {scanned: number; never: number; scanning: number}
  asset_type: {web: number; network: number}
  /** Engines from 2.12 on. */
  liveness?: Record<LivenessStatus, number>
  /** Engines from 2.20.3 on: archived targets count so toolbar stays visible when all active targets are archived. */
  archived_total?: number
}

export interface AssetOrigin {
  id: string
  url: string
  name: string | null
  is_active: boolean
  current_membership: boolean
  authorized?: boolean
  last_scanned_at?: string | null
  last_score?: number | null
  last_grade?: string | null
  active_findings_count: number
}
export interface AssetHistoryItem {
  id: string
  target_id: string
  record_kind?: 'scans' | 'findings' | 'hunts'
  target_url?: string
  title?: string
  objective?: string | null
  status?: string | null
  severity?: string
  scan_type?: string
  run_kind?: string
  score?: number | null
  grade?: string | null
  assurance_score?: number | null
  risk_assessment_state?: string | null
  application_observed?: boolean | null
  findings_count?: number | null
  proof_state?: string | null
  resurfaced_count?: number | null
  last_verification_verdict?: string | null
  hunt_run_id?: string | null
  created_at: string
  completed_at?: string | null
}
export type AssetHistoryKind = 'all' | 'scans' | 'findings' | 'hunts'
export interface AssetHistory {
  asset_id: string
  kind: AssetHistoryKind
  items: AssetHistoryItem[]
  total: number
  limit: number
  offset: number
}
export interface AssetDetail {
  service_intelligence?: SharedServiceKnowledge
  target: TargetAsset
  requested_target_id: string
  origins: AssetOrigin[]
  services: Array<{id: string; transport: string; port: number; state: string; service_name: string; product?: string | null; version?: string | null; web_origin?: string | null; last_seen_at?: string | null}>
  credentials: CredentialProfile[]
  request_collections: Array<{id: string; name: string; format: string; home_target_id: string; request_count: number; safe_request_count: number; potentially_mutating_request_count: number; is_active: boolean; updated_at?: string}>
  active_findings: Record<string, number>
  history: AssetHistory
  authorization?: {approval_receipt_id: string; approved_by: string; inherited?: boolean; authority_target_id?: string} | null
}

async function request<T>(path: string, init?: RequestInit, heavy = false): Promise<T> {
  const options: RequestInit = { cache: 'no-store', ...init }
  // A heavy read waits out admission (429/503 + Retry-After) instead of failing.
  const response = heavy ? await fetchHeavyRead(`${API_URL}${path}`, options) : await fetch(`${API_URL}${path}`, options)
  if (!response.ok) throw await apiFailure(response, 'Target request failed')
  return response.json() as Promise<T>
}
const json = (method: string, body: unknown): RequestInit => ({ method, headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body) })

// discoverable: the server's Public Suffix List check that POST /discovery would accept the
// domain (false for an IP or a group that is itself a public suffix, such as github.io).
export interface TargetAssetGroup {
  root_domain: string; discoverable?: boolean; targets: TargetAsset[]
  /** list/v1: the group's full size, and whether `targets` holds only the first member_limit. */
  member_count?: number; members_truncated?: boolean
  /** Server-aggregated active finding severities across all members in this group. */
  severity_counts?: Record<string, number>
}

export interface InventoryQuery {
  search?: string; offset?: number; limit?: number; connected_only?: boolean; include_inactive?: boolean; archived_only?: boolean
  include_services?: boolean; exclude_alt_ports?: boolean; group_by?: 'domain'; asset_type?: 'web' | 'network'; environment?: string
  authorization?: 'authorized' | 'unauthorized'; findings?: 'any' | 'critical_high' | 'none'
  activity?: 'never' | 'scanned' | 'scanning'; include_facets?: boolean
  liveness?: LivenessStatus; domain?: string
  sort?: 'name' | 'risk' | 'recent' | 'created' | '-name' | '-risk' | '-recent' | '-created'
  /** list/v1 */
  cursor?: string; count?: 'none' | 'estimate' | 'exact'; member_limit?: number
}
export interface InventoryPage {
  targets: TargetAsset[]; groups?: TargetAssetGroup[]; total_groups?: number; total: number
  offset: number; limit: number; facets?: InventoryFacets
}

export function getTargetAssets(params: InventoryQuery = {}, signal?: AbortSignal): Promise<InventoryPage> {
  const search = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) if (value !== undefined && value !== '') search.set(key, String(value))
  return request(`/targets/inventory?${search}`, { signal }, true)
}
export const getTargetAsset = (id: string, signal?: AbortSignal) => request<AssetDetail>(`/targets/${pathSegment(id)}/asset`, { signal })
export const getTargetAssetHistory = (id: string, kind: AssetHistoryKind, offset = 0, signal?: AbortSignal) => request<AssetHistory>(`/targets/${pathSegment(id)}/history?${new URLSearchParams({kind,offset:String(offset),limit:'25'})}`, { signal })
export const enableTargetNetworkView = (id: string, deviceClass = 'generic') => request<{asset_id: string; device_id: string}>(`/targets/${pathSegment(id)}/device-profile`, json('POST', {device_class: deviceClass}))
/** Run the target's liveness check now (a check younger than 30 s is returned instead). */
export const checkTargetLiveness = (id: string) =>
  request<{target_id: string; checked: boolean; liveness: TargetLiveness}>(`/targets/${pathSegment(id)}/liveness`, {method: 'POST'})
export const renameTargetAsset = (id: string, name: string) => request(`/targets/${pathSegment(id)}`, json('PATCH', {name}))
export const authorizeTargetAsset = (id: string, approvedBy: string, environment?: string) => request(`/targets/${pathSegment(id)}/authorization`, json('POST', {approved_by: approvedBy, environment, risk_tier:'active'}))
const authorizeBatch = (input: {
  after_target_id?: string
  target_ids?: string[]
  root_domain?: string
  approved_by: string
  environment?: string
  risk_tier?: 'active' | 'intrusive'
  limit?: number
}) => request<{
  status: string
  authorized_count: number
  already_authorized_count: number
  failed_count: number
  remaining_unauthorized: number
  next_after_target_id?: string | null
  target_ids: string[]
  failed: { target_id: string; error: string }[]
}>('/targets/authorization/bulk', json('POST', input))
// Only split an explicit, reviewed list. Never extend a domain approval to a
// fresh query or silently override an API caller's smaller limit.
export async function bulkAuthorizeTargets(input: Parameters<typeof authorizeBatch>[0]) {
  const ids = [...new Set(input.target_ids)]
  if (ids.length <= 500 || input.root_domain != null || input.limit != null) {
    return authorizeBatch(input)
  }
  const total = await authorizeBatch({ ...input, target_ids: ids.slice(0, 500) })
  for (let offset = 500; offset < ids.length; offset += 500) {
    try {
      const next = await authorizeBatch({ ...input, target_ids: ids.slice(offset, offset + 500) })
      total.authorized_count += next.authorized_count
      total.already_authorized_count += next.already_authorized_count
      total.failed_count += next.failed_count
      total.remaining_unauthorized += next.remaining_unauthorized
      total.target_ids.push(...next.target_ids)
      total.failed.push(...next.failed)
    } catch {
      throw new Error(`Batch interrupted. Earlier batches authorized ${total.authorized_count} targets and reported ${total.failed_count} failures. Refresh and review the remaining targets before retrying.`)
    }
  }
  total.status = total.failed_count === 0 ? 'ok'
    : total.authorized_count || total.already_authorized_count ? 'partial' : 'failed'
  return total
}

export const revokeTargetAsset = (id: string, revokedBy: string, reason: string) => request<{revoked: number}>(`/targets/${pathSegment(id)}/authorization`, json('DELETE', {revoked_by: revokedBy, reason}))

export const archiveTargetAsset = (id: string, input?: { reason?: ArchiveReason; note?: string; archived_by?: string }) =>
  request<{ id: string; status: string; archive?: TargetArchiveInfo; schedules_paused: number; targets_archived: number }>(
    `/targets/${pathSegment(id)}/archive`,
    input ? json('POST', input) : { method: 'POST' },
  )

export interface BulkTargetOutcome {
  status: string
  failed_count?: number
  failed?: { target_id: string; error: string }[]
  not_found_count?: number
}

export const bulkArchiveTargets = (input: {
  target_ids?: string[]
  liveness?: LivenessStatus[]
  root_domain?: string
  min_consecutive_failures?: number
  reason?: ArchiveReason
  note?: string
  archived_by?: string
  limit?: number
}) => request<BulkTargetOutcome & {
  reason: string
  archived_count: number
  already_archived_count: number
  targets_archived: number
  schedules_paused: number
  target_ids: string[]
}>('/targets/archive/bulk', json('POST', input))

export const bulkRestoreTargets = (targetIds: string[]) =>
  request<BulkTargetOutcome & {
    restored_count: number
    already_active_count: number
    services_restored: number
    target_ids: string[]
  }>('/targets/restore/bulk', json('POST', { target_ids: targetIds }))

/** Register a host-level target; port hints guide its network scans. */
export const createHostTarget = (input: {locator: string; name?: string; environment: string; approvedBy?: string; portHints?: number[]}) =>
  request<{id: string; asset_id: string; url: string; status: 'created' | 'already_exists'}>('/targets/hosts', json('POST', {
    locator: input.locator, name: input.name, environment: input.environment,
    approved_by: input.approvedBy, port_hints: input.portHints || [],
  }))

/** Register a web app. Without a scheme the scanner detects HTTP or HTTPS on the first scan. */
export const createWebTarget = (url: string, environment: string, name?: string) =>
  request<{id: string; url: string; status?: 'created' | 'already_exists'; dns_fallback?: unknown}>('/targets', json('POST', {url, name, cohort: environment}))

/** Discover open ports and web services; discovered web apps link to the host automatically. */
export const startTargetDiscovery = (id: string, portHints: number[] = []) =>
  request<{scan_id?: string; id?: string}>(`/targets/${pathSegment(id)}/network-scans`, json('POST', {
    profile: 'inventory', include_web_dast: false, confirm_authorized: true, port_hints: portHints,
  }))

export async function registerTargetAsset(input: {locator: string; name?: string; environment: string; approvedBy?: string; portHints?: number[]}): Promise<string> {
  const value = input.locator.trim()
  const isOrigin = /^https?:\/\//i.test(value)
  const created = isOrigin
    ? await request<{id: string}>('/targets', json('POST', {url:value,name:input.name,cohort:input.environment}))
    : await request<{id: string}>('/targets/hosts', json('POST', {locator:value,name:input.name,environment:input.environment,port_hints:input.portHints || []}))
  const detail = await getTargetAsset(created.id)
  if (input.approvedBy) {
    try { await authorizeTargetAsset(detail.target.id,input.approvedBy,input.environment) }
    catch (error) { throw new Error(`Target saved, but authorization was not recorded: ${error instanceof Error ? error.message : 'scope review failed'}`) }
  }
  return detail.target.id
}

/** One bounded page of a target search, for typeahead pickers (never the whole inventory). */
export interface TargetSearchPage {
  targets: TargetAsset[]
  /** More assets match than this page holds: the operator should type more. */
  hasMore: boolean
  /** Where the next page starts: a list/v1 cursor, or a legacy offset; null at the end. */
  next: string | number | null
}

/**
 * A typeahead page from the inventory: list/v1 (`count=none`, no total computed) on an engine that
 * serves it; an older engine ignores the opt-in and answers its legacy shape, read the same way.
 * `position` is the previous page's `next` (a cursor on list/v1, an offset on the legacy shape).
 */
export async function searchTargetAssets(
  { search = '', limit = 25, includeServices = false, includeInactive = false, webOnly = false, excludeAltPorts = false, position = null }:
  {
    search?: string; limit?: number; includeServices?: boolean; includeInactive?: boolean
    /** Only active http(s) web targets (the server applies the picker's web rule; a 2.10 engine
     *  ignores it and the caller's own filter still applies). */
    webOnly?: boolean
    /** Suppress auto-discovered non-default port origins (e.g. Cloudflare :2052/:2082/:8080) from
     *  general picker searches; automatically turned off when the user types a ":port" fragment. */
    excludeAltPorts?: boolean
    position?: string | number | null
  } = {},
  signal?: AbortSignal,
): Promise<TargetSearchPage> {
  const cursor = typeof position === 'string' ? position : null
  const params = new URLSearchParams(listV1Params({ limit, cursor }))
  if (typeof position === 'number' && position > 0) params.set('offset', String(position))
  const term = search.trim()
  if (term) params.set('search', term.slice(0, 500))
  if (includeServices) params.set('include_services', 'true')
  if (includeInactive) params.set('include_inactive', 'true')
  if (webOnly) params.set('web_only', 'true')
  if (excludeAltPorts) params.set('exclude_alt_ports', 'true')
  const body = await getJson(`${API_URL}/targets/inventory?${params}`, { signal, heavy: true, maxAgeMs: 15_000, label: 'Target search failed' })
  if (isListV1<TargetAsset>(body)) {
    return { targets: body.items, hasMore: Boolean(body.has_more), next: body.has_more ? body.next_cursor : null }
  }
  const legacy = body as InventoryPage
  const targets = legacy.targets || []
  const offset = (typeof position === 'number' ? position : 0) + targets.length
  const hasMore = targets.length > 0 && Number(legacy.total || 0) > offset
  return { targets, hasMore, next: hasMore ? offset : null }
}
