export interface BestTlsNegotiation {
  protocol: string | null
  cipher: string | null
  cipherBits: number | null
  alpn: string | null
}

export interface ProtocolSupportRow {
  protocol: string
  supported: boolean
  legacy: boolean
  statusLabel: string
}

export interface PqcStatusSummary {
  status: 'negotiated' | 'supported_not_preferred' | 'draft_only' | 'not_supported' | 'tls13_required' | 'inconclusive' | 'not_measured' | string
  tone: 'good' | 'warn' | 'bad' | 'neutral'
  label: string
  headline: string
  groupTag: string | null
  shortLabel: string
  cardSubtext: string
  detail: string
  action: string | null
  preferredGroup: string | null
  supportedGroups: string[]
  draftGroups: string[]
  standard: string
}

export interface TlsAlgorithmCheck {
  id: string
  label: string
  standard: string
  status: 'pass' | 'warn' | 'fail' | 'unknown'
  summary: string
  detail?: string
  action: string | null
  loggedInFindings: boolean
  ciphers: string[]
}

export interface AlgorithmIssueCounts {
  fail: number
  warn: number
  pass: number
  unknown: number
  total: number
}

export function normalizeProtocolName(raw: unknown): string
export function isLegacyProtocol(version: unknown): boolean
export function formatKeyAlgorithmLabel(keyAlgo: unknown, keySize?: unknown): string
export function formatHashLabel(raw: unknown): string
export function formatAlpnLabel(alpn: unknown): string
export function formatDaysRemaining(daysRemaining: unknown): string
export function bestTlsNegotiation(tls: any): BestTlsNegotiation
export function protocolSupportRows(tls: any): ProtocolSupportRow[]
export function pqcStatusSummary(tls: any): PqcStatusSummary
export function algorithmChecks(tls: any): TlsAlgorithmCheck[]
export function algorithmIssueCounts(checks: TlsAlgorithmCheck[]): AlgorithmIssueCounts
