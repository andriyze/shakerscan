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
}

export interface PqcStatusSummary {
  status: string
  tone: 'good' | 'warn' | 'bad' | 'neutral'
  label: string
  shortLabel: string
  detail: string
  preferredGroup: string | null
  supportedGroups: string[]
  draftGroups: string[]
  standard: string
}

export interface TlsAlgorithmCheck {
  id: string
  label: string
  status: 'pass' | 'warn' | 'fail' | 'unknown'
  summary: string
  detail?: string
  ciphers: string[]
}

export function normalizeProtocolName(raw: unknown): string
export function isLegacyProtocol(version: unknown): boolean
export function bestTlsNegotiation(tls: any): BestTlsNegotiation
export function protocolSupportRows(tls: any): ProtocolSupportRow[]
export function pqcStatusSummary(tls: any): PqcStatusSummary
export function algorithmChecks(tls: any): TlsAlgorithmCheck[]
export function algorithmIssueCounts(checks: readonly TlsAlgorithmCheck[]): { fail: number; warn: number; total: number }
