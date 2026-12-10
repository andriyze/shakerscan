import type { ExposureBriefing } from './serviceIntelligence'

export interface BriefingsSummary {
  briefingsCount: number
  cvesCount: number
  kevCount: number
  withChecksCount: number
  productsCount: number
  bySeverity: {
    critical: number
    high: number
    medium: number
    low: number
    unknown: number
  }
}

export interface BriefingFilterOptions {
  query?: string
  severity?: 'all' | 'critical' | 'high' | 'medium' | 'low'
  kevOnly?: boolean
  withChecksOnly?: boolean
}

export function safeBriefingUrl(url: string | null | undefined): string | null
export function formatBriefingTitle(id: string | null | undefined): string
export function summarizeBriefings(briefings: ExposureBriefing[]): BriefingsSummary
export function filterBriefings(
  briefings: ExposureBriefing[],
  options?: BriefingFilterOptions,
): ExposureBriefing[]
