import { API_URL, getApiErrorMessage } from './apiConfig'
import { queryString } from './apiPath.mjs'
import { fetchHeavyRead } from './busyRetry.mjs'

export interface ServiceEvidence {
  ref: string
  historical_locator?: boolean
  scan_id: string | null
  hunt_id?: string | null
  action_id: string | null
  sha256: string | null
  observed_at: string | null
  vantage: string | null
  status: string
}
export interface ServiceCandidate {
  id: string
  title: string
  severity: string
  advisory_url: string
  match_type: string
  confidence: string
  applicability: 'candidate'
  version_evaluation: string
  local_validation: string
  identity_stale: boolean
  prerequisites: string[]
  exploit_references: Array<{ url: string; source: string; kind: string; review_status: string }>
  // Exploitation context from the pinned snapshot (2.10): CVSS base score, CISA KEV membership,
  // EPSS likelihood, and checks the image's own templates carry. Absent on an older engine.
  cvss_score?: number | null
  known_exploited?: { date_added: string | null; ransomware: boolean } | null
  range_source?: 'nvd' | 'cna'
  briefing?: { source: string; id: string; published: string; action: string | null; url: string } | null
  epss?: { score: number; percentile: number | null } | null
  checks?: Array<{ kind: string; id: string; safety?: 'exploit' | 'probe' }>
  // 2.11: whether the named check ran in a verify Scan and what it found. Absent on an older engine.
  verification?: ServiceVerification
  // 2.12: applicability per component. Absent on an older engine.
  applicability_status?: 'affected' | 'not_affected' | 'unresolved'
  unresolved_reason?: string | null
  component_id?: string | null
  component?: { role: string; product: string; base_path: string; version: string | null; package_version: string | null }
  new_since_observation?: boolean
}
export interface ComponentClaim {
  provider?: string
  basis: string
  source_field: string | null
  recipe: string | null
  recipe_version: string | null
  signals: string[]
  evidence_ref: string | null
  observed_at: string | null
  connected_address: string | null
  host: string | null
  sni: string | null
}
// 2.12: one piece of software behind a listener (edge, web server, application, plugin...).
export interface ServiceComponent {
  id: string
  role: 'edge' | 'web_server' | 'framework' | 'application' | 'plugin' | 'service'
  base_path: string
  product: string
  product_key: string | null
  vendor: string | null
  category: string | null
  product_status: 'identified' | 'probable'
  version: string | null
  version_status: 'reported' | 'inferred_range' | 'unknown'
  package_version: string | null
  distribution: string | null
  cpes: string[]
  claims: { product: ComponentClaim; version: ComponentClaim | null }
  freshness: { product: string; version: string }
  first_seen_at: string | null
  last_seen_at: string | null
  history: Array<{ product_status: string; version: string | null; version_status: string; observed_at: string | null; evidence_ref: string | null }>
  changes: Array<{ kind: string; observed_at: string | null; from?: string; to?: string }>
  advisories_not_affected?: { count: number; ids: string[] }
}
export interface ComponentUnknown {
  role: string
  base_path: string
  field: 'product' | 'version' | 'backport'
  component_id: string | null
  reason: string
}
export interface AdvisoryFollowUp {
  component_id: string | null
  role: string
  product: string
  base_path: string
  need: string
  capability: string | null
  detail: string
  advisories: number
}
export interface ServiceVerification {
  status: 'no_check' | 'available' | 'unavailable' | 'pending' | 'check_matched' | 'check_not_matched' | 'inconclusive'
  template_ids: string[]
  request?: Record<string, unknown> | null
  unavailable_reason?: string | null
  scan_id?: string
  checked_at?: string | null
  finding_id?: string
  finding_status?: string | null
  proof_state?: string | null
  reason?: string
}
export interface ListenerGroup {
  key: string
  transport: 'tcp' | 'udp'
  port: number
  service: string
  product: string | null
  version: string | null
  service_ids: string[]
  primary_service_id: string
  max_severity: 'critical' | 'high' | 'medium' | 'low' | null
  known_exploited: number
  candidate_count: number
  /** Candidates for a distribution build's upstream version: probable, they do not rate the row. */
  distribution_build_candidates?: number
  finding_count: number
  checks_available: number
  check_matched: number
  identity_stale: boolean
  last_seen_at: string | null
  quiet: boolean
}
export interface ServiceActivity {
  id: string
  title: string
  reason: string
  status: string
  capability: string | null
  risk_tier: string | null
  required_approval: string | null
  execution_available: false
  prerequisites: string[]
}
export interface ServiceRecord {
  id: string
  target_id: string
  target_kind: 'web' | 'device'
  address: string | null
  transport: 'tcp' | 'udp'
  port: number
  application_origin: string | null
  service: string
  product: string | null
  version: string | null
  cpes: string[]
  identity_basis: string
  detection_method: string | null
  detection_confidence: number | null
  tunnel: string | null
  encrypted: boolean | null
  state: string
  presence: string
  freshness: string
  identity_stale: boolean
  binding_status: string
  first_seen_at: string | null
  last_seen_at: string | null
  identity_observed_at: string | null
  observation_status: string
  evidence: ServiceEvidence[]
  evidence_truncated: boolean
  history: Array<{ service: string; product: string | null; version: string | null; state: string; observed_at: string | null; evidence_ref: string; historical_locator?: boolean }>
  findings: Array<{ id: string; title: string; severity: string; status: string; proof_state: string | null; last_verification_verdict: string | null }>
  cve_candidates: ServiceCandidate[]
  candidates_truncated: boolean
  candidates_omitted?: boolean
  candidate_count?: number
  intelligence_status: string
  activities: ServiceActivity[]
  hunt_href: string | null
  // 2.12. Absent on an older engine.
  components?: ServiceComponent[]
  component_unknowns?: ComponentUnknown[]
  advisory_follow_up?: AdvisoryFollowUp[]
  advisory_changes?: Array<{ kind: string; advisory_id: string; component_id: string | null }>
}
export interface ServiceTarget {
  id: string
  kind: 'web' | 'device'
  label: string
  locator: string | null
  root_domain: string | null
  services: ServiceRecord[]
  source_count: number
  sources_truncated: boolean
  findings_truncated: boolean
  unlinked_findings_count: number
  warnings: string[]
  listener_groups?: ListenerGroup[]
  severity_counts?: Record<'critical' | 'high' | 'medium' | 'low' | 'none' | 'quiet', number>
}
export interface ServicePage {
  schema_version: string
  targets: ServiceTarget[]
  total_targets: number
  limit: number
  offset: number
  has_more: boolean
  /** Ranked requests (sort=risk, intel=, advisory_status=): ``warming`` while the server is still
   * ranking the scope; the first page is then in inventory order, or filtered over ranked targets
   * only, and a later page has no targets yet (``has_more`` stays true). */
  ranking?: { state: 'complete' | 'warming'; ranked: number; total: number }
  intelligence: {
    status: string
    generated_at: string | null
    snapshot_sha256: string | null
    record_count: number
    coverage: string
    source?: 'builtin' | 'external_bundle' | 'operator_pinned'
    bundle?: { status: string; bundle_version: number | null; generated_at: string | null; key_id: string | null }
    limitations: string[]
  }
  limitations: string[]
}

export async function getServiceIntelligence(options: {
  rootDomain?: string
  targetKind?: 'all' | 'web' | 'device'
  targetId?: string
  search?: string
  sort?: 'default' | 'risk'
  intel?: Array<'briefed' | 'kev'>
  candidateDetail?: 'full' | 'summary'
  limit?: number
  offset?: number
  signal?: AbortSignal
} = {}): Promise<ServicePage> {
  const params = new URLSearchParams()
  if (options.rootDomain) params.set('root_domain', options.rootDomain)
  if (options.targetKind && options.targetKind !== 'all') params.set('target_kind', options.targetKind)
  if (options.targetId) params.set('target_id', options.targetId)
  if (options.search) params.set('search', options.search)
  if (options.sort && options.sort !== 'default') params.set('sort', options.sort)
  if (options.candidateDetail && options.candidateDetail !== 'full') params.set('candidate_detail', options.candidateDetail)
  for (const tag of options.intel || []) {
    if (tag === 'briefed' || tag === 'kev') params.append('intel', tag)
  }
  params.set('limit', String(options.limit ?? 10))
  params.set('offset', String(options.offset ?? 0))
  const response = await fetchHeavyRead(`${API_URL}/exposure/services?${params}`, { signal: options.signal, cache: 'no-store' })
  if (!response.ok) throw new Error(await getApiErrorMessage(response, 'Failed to load service evidence'))
  return response.json()
}

// Verify a candidate: the server supplies the exact Scan request (the target's origin, the active
// template family and the named checks); this submits it as an ordinary Scan.
export async function submitVerifyScan(request: Record<string, unknown>): Promise<{ scan_id?: string; id?: string }> {
  const response = await fetch(`${API_URL}/scans`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(request),
  })
  if (!response.ok) throw new Error(await getApiErrorMessage(response, 'Failed to start the verify Scan'))
  return response.json()
}

export interface ExposureIntelBundleMeta {
  status: string
  bundle_version?: number | null
  generated_at?: string | null
  key_id?: string | null
  source?: string | null
  reason?: string | null
}

export interface ExposureIntelStatus {
  in_force: {
    status: string
    source?: 'builtin' | 'external_bundle' | 'operator_pinned' | string | null
    snapshot_sha256: string | null
    record_count: number
    generated_at: string | null
  }
  bundle: ExposureIntelBundleMeta
  trusted_key_ids: string[]
  high_water_version: number
  sources_status?: 'available' | 'unavailable'
  sources: {
    curated_briefings: boolean
    vendor_declared_ranges: boolean
    external_bundle_updates?: boolean
  }
}

export interface ExposureBriefingCve {
  id: string
  severity: string | null
  title: string | null
  published: string | null
  cvss_score: number | null
  known_exploited: { date_added: string | null; ransomware: boolean } | null
  epss: { score: number; percentile: number | null } | null
  products: string[]
  checks: Array<{ kind: string; id: string; safety?: 'exploit' | 'probe' | string }>
}

export interface ExposureBriefing {
  id: string
  source: string | null
  published: string | null
  action: string | null
  url: string | null
  cves: ExposureBriefingCve[]
}

export interface ExposureBriefingsResponse {
  snapshot: {
    status: string
    generated_at: string | null
    snapshot_sha256: string | null
    source?: string | null
    bundle?: ExposureIntelBundleMeta | null
    record_count: number
  }
  sources: {
    curated_briefings: boolean
    vendor_declared_ranges: boolean
    external_bundle_updates?: boolean
  }
  briefings_available: number
  withheld_reason: string | null
  briefings: ExposureBriefing[]
}

export interface ExposureIntelInstallResult {
  status: string
  bundle_version: number | null
  generated_at: string | null
  key_id: string | null
  record_count: number | null
  replaced_version: number | null
  snapshot_sha256: string | null
}

export async function getExposureIntelStatus(signal?: AbortSignal): Promise<ExposureIntelStatus> {
  const response = await fetch(`${API_URL}/exposure/intel/status`, { signal, cache: 'no-store' })
  if (!response.ok) throw new Error(await getApiErrorMessage(response, 'Failed to load threat intelligence status'))
  return response.json()
}

export async function getExposureBriefings(options: {
  includeCatalog?: boolean
  signal?: AbortSignal
} = {}): Promise<ExposureBriefingsResponse> {
  const params = new URLSearchParams()
  if (options.includeCatalog) params.set('include_catalog', 'true')
  const response = await fetch(`${API_URL}/exposure/briefings${queryString(params)}`, {
    signal: options.signal,
    cache: 'no-store',
  })
  if (!response.ok) throw new Error(await getApiErrorMessage(response, 'Failed to load curated intelligence briefings'))
  return response.json()
}

export async function installExposureIntelBundle(file: File | Blob): Promise<ExposureIntelInstallResult> {
  const response = await fetch(`${API_URL}/exposure/intel/install`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/gzip' },
    body: file,
  })
  if (!response.ok) throw new Error(await getApiErrorMessage(response, 'Failed to install signed intelligence bundle'))
  return response.json()
}

export async function syncExposureIntelBundle(): Promise<ExposureIntelInstallResult> {
  const response = await fetch(`${API_URL}/exposure/intel/sync`, {
    method: 'POST',
  })
  if (!response.ok) throw new Error(await getApiErrorMessage(response, 'Failed to sync latest signed intelligence bundle'))
  return response.json()
}
