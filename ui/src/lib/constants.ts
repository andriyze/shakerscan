// Shared constants for ShakerScan UI

export const SEVERITY_LEVELS = ['critical', 'high', 'medium', 'low', 'info'] as const
export type SeverityLevel = typeof SEVERITY_LEVELS[number]

export const SCAN_STATUSES = ['pending', 'queued', 'running', 'completed', 'failed', 'cancelled'] as const
export type ScanStatus = typeof SCAN_STATUSES[number]

export const FINDING_STATUSES = ['active', 'resolved', 'false_positive', 'accepted_risk'] as const
export type FindingStatus = typeof FINDING_STATUSES[number]

export const SORT_OPTIONS = [
  { value: 'priority', label: 'Priority' },
  { value: 'severity', label: 'Severity' },
  { value: 'first_seen', label: 'First Seen' },
  { value: 'last_seen', label: 'Last Seen' },
  { value: 'cvss', label: 'CVSS Score' },
] as const
export type SortOption = typeof SORT_OPTIONS[number]['value']

export type SortOrder = 'asc' | 'desc'

export const DISCOVERY_SOURCES = ['manual', 'subfinder', 'dns-enumeration', 'gungnir-monitor', 'import', 'model-intake'] as const
export type DiscoverySource = typeof DISCOVERY_SOURCES[number]

export const GRADES = ['A', 'B', 'C', 'D', 'F'] as const
export type Grade = typeof GRADES[number]

export const TARGET_SORT_OPTIONS = [
  { value: 'root_domain', label: 'Domain Name' },
  { value: 'last_scanned_at', label: 'Last Scanned' },
  { value: 'active_findings_count', label: 'Findings Count' },
  { value: 'last_score', label: 'Score' },
  { value: 'created_at', label: 'Date Added' },
] as const
export type TargetSortOption = typeof TARGET_SORT_OPTIONS[number]['value']

export const LAST_SEEN_OPTIONS = [
  { value: 7, label: 'Last 7 days' },
  { value: 30, label: 'Last 30 days' },
  { value: 60, label: 'Last 60 days' },
  { value: 90, label: 'Last 90 days' },
] as const

export const CLEANUP_AGE_OPTIONS = [
  { value: 30, label: '30+ days' },
  { value: 60, label: '60+ days' },
  { value: 90, label: '90+ days' },
  { value: 180, label: '180+ days' },
] as const

// ---------------------------------------------------------------------------
// Shared style maps — single source of truth for severity/status/grade colors.
// Class strings must stay literal so Tailwind's JIT can see them.
// ---------------------------------------------------------------------------

export const SEVERITY_BADGE_STYLES: Record<SeverityLevel, string> = {
  critical: 'bg-red-500/20 text-red-400',
  high: 'bg-orange-500/20 text-orange-400',
  medium: 'bg-yellow-500/20 text-yellow-400',
  low: 'bg-blue-500/20 text-blue-400',
  info: 'bg-gray-500/20 text-gray-400',
}

export const SEVERITY_TEXT_COLORS: Record<SeverityLevel, string> = {
  critical: 'text-red-500',
  high: 'text-orange-500',
  medium: 'text-yellow-500',
  low: 'text-blue-500',
  info: 'text-gray-500',
}

// Left-edge severity rail on list rows: scanning 50 rows, the rail reads as the shape of the backlog.
export const SEVERITY_RAIL_CLASSES: Record<SeverityLevel, string> = {
  critical: 'border-l-red-500',
  high: 'border-l-orange-500',
  medium: 'border-l-yellow-500',
  low: 'border-l-blue-500',
  info: 'border-l-gray-600',
}

export const FINDING_STATUS_LABELS: Record<FindingStatus, string> = {
  active: 'Active',
  resolved: 'Resolved',
  false_positive: 'False positive',
  accepted_risk: 'Accepted risk',
}

export const SCAN_STATUS_BADGE_STYLES: Record<ScanStatus, string> = {
  pending: 'bg-gray-500/20 text-gray-400',
  queued: 'bg-gray-500/20 text-gray-400',
  running: 'bg-blue-500/20 text-blue-400',
  completed: 'bg-green-500/20 text-green-400',
  failed: 'bg-red-500/20 text-red-400',
  cancelled: 'bg-orange-500/20 text-orange-400',
}

export const FINDING_STATUS_BADGE_STYLES: Record<FindingStatus, string> = {
  active: 'bg-yellow-500/20 text-yellow-400',
  resolved: 'bg-green-500/20 text-green-400',
  false_positive: 'bg-gray-500/20 text-gray-400',
  accepted_risk: 'bg-purple-500/20 text-purple-400',
}

// Retest / verification verdicts (see api/retest_contract.py SUPPORTED_RETEST_VERDICTS).
export const RETEST_VERDICT_BADGE_STYLES: Record<string, string> = {
  exploited: 'bg-red-500/20 text-red-400',
  likely_vulnerable: 'bg-orange-500/20 text-orange-400',
  blocked_by_security: 'bg-amber-500/20 text-amber-300',
  out_of_scope_internal: 'bg-gray-500/20 text-gray-400',
  inconclusive: 'bg-amber-500/20 text-amber-300',
  false_positive: 'bg-gray-500/20 text-gray-400',
  likely_fixed: 'bg-green-500/20 text-green-400',
  error: 'bg-gray-500/20 text-gray-400',
}

export const RETEST_VERDICT_LABELS: Record<string, string> = {
  exploited: 'Still vulnerable',
  likely_vulnerable: 'Likely vulnerable',
  blocked_by_security: 'Blocked by security',
  out_of_scope_internal: 'Out of scope (internal)',
  inconclusive: 'Inconclusive',
  false_positive: 'False positive',
  likely_fixed: 'Likely fixed',
  error: 'Retest error',
}

export type FindingSourceType = 'DAST' | 'Device' | 'AI Gate' | 'Interactive' | 'Hunt' | 'Model Intake' | 'ASM' | 'Manual'

export const SOURCE_TYPE_BADGE_STYLES: Record<FindingSourceType, string> = {
  DAST: 'bg-blue-500/20 text-blue-300',
  Device: 'bg-orange-500/20 text-orange-300',
  'AI Gate': 'bg-purple-500/20 text-purple-300',
  Interactive: 'bg-fuchsia-500/20 text-fuchsia-300',
  Hunt: 'bg-indigo-500/20 text-indigo-300',
  'Model Intake': 'bg-cyan-500/20 text-cyan-300',
  ASM: 'bg-emerald-500/20 text-emerald-300',
  Manual: 'bg-amber-500/20 text-amber-300',
}

export const GRADE_TEXT_COLORS: Record<string, string> = {
  'A+': 'text-green-500',
  A: 'text-green-500',
  B: 'text-lime-500',
  C: 'text-yellow-500',
  D: 'text-orange-500',
  F: 'text-red-500',
}

export function normalizeGradeKey(grade?: string | null): string {
  const raw = String(grade || '').trim().toUpperCase()
  if (!raw) return ''
  if (raw.startsWith('A+')) return 'A+'
  return raw.match(/^[A-F]/)?.[0] || ''
}

export function gradeTextColorClass(grade?: string | null): string {
  const key = normalizeGradeKey(grade)
  return GRADE_TEXT_COLORS[key] ?? 'text-gray-500'
}

// ---------------------------------------------------------------------------
// Command Arsenal / mission surfaces — risk tiers, mission-timeline statuses,
// campaign lifecycle, evidence retention classes, and hypothesis lifecycle.
// Class strings must stay literal so Tailwind's JIT can see them.
// ---------------------------------------------------------------------------

export const RISK_TIERS = ['read_only', 'passive', 'active', 'intrusive', 'credential', 'dangerous'] as const
export type RiskTier = typeof RISK_TIERS[number]

export const RISK_TIER_BADGE_STYLES: Record<RiskTier, string> = {
  read_only: 'bg-gray-500/20 text-gray-400',
  passive: 'bg-blue-500/20 text-blue-400',
  active: 'bg-yellow-500/20 text-yellow-400',
  intrusive: 'bg-orange-500/20 text-orange-400',
  credential: 'bg-red-500/20 text-red-400',
  dangerous: 'bg-red-700/30 text-red-300',
}

// Cross-product mission timeline (GET /timeline) statuses[].
export const TIMELINE_STATUSES = [
  'planned', 'accepted', 'blocked', 'approval_required', 'approved', 'queued', 'running',
  'completed', 'partial', 'degraded', 'failed', 'cancelled', 'evidence_bound',
  'retest_scheduled', 'refuter_requested',
] as const
export type TimelineStatus = typeof TIMELINE_STATUSES[number]

export const TIMELINE_STATUS_BADGE_STYLES: Record<TimelineStatus, string> = {
  planned: 'bg-gray-500/20 text-gray-400',
  accepted: 'bg-cyan-500/20 text-cyan-300',
  blocked: 'bg-amber-500/20 text-amber-300',
  approval_required: 'bg-amber-500/20 text-amber-300',
  approved: 'bg-blue-500/20 text-blue-400',
  queued: 'bg-gray-500/20 text-gray-400',
  running: 'bg-blue-500/20 text-blue-400',
  completed: 'bg-green-500/20 text-green-400',
  partial: 'bg-yellow-500/20 text-yellow-400',
  degraded: 'bg-yellow-500/20 text-yellow-400',
  failed: 'bg-red-500/20 text-red-400',
  cancelled: 'bg-orange-500/20 text-orange-400',
  evidence_bound: 'bg-emerald-500/20 text-emerald-300',
  retest_scheduled: 'bg-purple-500/20 text-purple-400',
  refuter_requested: 'bg-indigo-500/20 text-indigo-300',
}

// Mission campaign lifecycle (GET /arsenal/campaigns).
export const CAMPAIGN_STATUS_BADGE_STYLES: Record<string, string> = {
  planned: 'bg-gray-500/20 text-gray-400',
  active: 'bg-blue-500/20 text-blue-400',
  paused: 'bg-yellow-500/20 text-yellow-400',
  completed: 'bg-green-500/20 text-green-400',
  cancelled: 'bg-orange-500/20 text-orange-400',
}

export const CAMPAIGN_TYPE_LABELS: Record<string, string> = {
  continuous_asm: 'Continuous ASM',
  authenticated_dast: 'Authenticated DAST',
  api_authz: 'API Authorization',
  ai_red_team: 'AI Red Team',
  model_intake: 'Model Intake',
  benchmark: 'Benchmark',
  incident_retest: 'Incident Retest',
  source_informed_dast: 'Source-Informed DAST',
  finding_retest: 'Finding Retest',
  focused_family: 'Focused Family',
}

// Evidence retention classes (GET /evidence/*).
export const RETENTION_CLASS_BADGE_STYLES: Record<string, string> = {
  standard: 'bg-gray-500/20 text-gray-400',
  short: 'bg-blue-500/20 text-blue-400',
  sensitive: 'bg-amber-500/20 text-amber-300',
  audit: 'bg-purple-500/20 text-purple-400',
  legal_hold: 'bg-red-500/20 text-red-400',
}

// Hypothesis / lead lifecycle (GET /arsenal/hypotheses).
export const HYPOTHESIS_STATUS_BADGE_STYLES: Record<string, string> = {
  open: 'bg-gray-500/20 text-gray-400',
  claimed: 'bg-blue-500/20 text-blue-400',
  testing: 'bg-indigo-500/20 text-indigo-300',
  supported: 'bg-emerald-500/20 text-emerald-300',
  refuted: 'bg-red-500/20 text-red-400',
  blocked: 'bg-amber-500/20 text-amber-300',
  exhausted: 'bg-gray-700/40 text-gray-400',
  promoted: 'bg-green-500/20 text-green-400',
  dead: 'bg-gray-700/40 text-gray-500',
}
