'use client'

import { useMemo, useState } from 'react'
import { ArrowDownWideNarrow, ArrowUpNarrowWide, SlidersHorizontal, X } from 'lucide-react'
import { getSeverityBg } from '@/lib/api'
import { cn } from '@/lib/cn'
import {
  SEVERITY_LEVELS,
  SORT_OPTIONS,
  LAST_SEEN_OPTIONS,
  type SortOption,
  type SortOrder,
} from '@/lib/constants'
import { STALE_AFTER_DAYS } from '@/lib/findingFreshness'
import type { StatusView } from '@/lib/findingGroups'
import { listFilterValues, toggleListFilterValue } from '@/lib/listFilterValues'
import { Button, Card, Field, Input, Select, Tabs, Toggle } from '@/components/ui'
import { countActiveSecondaryFilters } from './triage'

export const VERIFICATION_VERDICTS = [
  'exploited',
  'likely_vulnerable',
  'blocked_by_security',
  'out_of_scope_internal',
  'false_positive',
  'likely_fixed',
  'inconclusive',
  'error',
] as const

const VERIFICATION_VERDICT_LABELS: Record<(typeof VERIFICATION_VERDICTS)[number], string> = {
  exploited: 'Exploited',
  likely_vulnerable: 'Likely vulnerable',
  blocked_by_security: 'Blocked by security',
  out_of_scope_internal: 'Out of scope (internal)',
  false_positive: 'False positive',
  likely_fixed: 'Likely fixed',
  inconclusive: 'Inconclusive',
  error: 'Error',
}

const SOURCE_TYPE_OPTIONS = [
  { value: '', label: 'All' },
  { value: 'dast', label: 'DAST' },
  { value: 'device', label: 'Device' },
  { value: 'deep_hunt', label: 'Hunt' },
  { value: 'ai_gate', label: 'AI Gate' },
  { value: 'ai_session', label: 'Interactive' },
  { value: 'model_intake', label: 'Model Intake' },
  { value: 'asm', label: 'ASM' },
  { value: 'manual', label: 'Manual' },
] as const

// Open work first: the list used to default to every historical row, burying open findings
// among resolved and dismissed ones. "All" is the last choice, not the starting point.
const STATUS_TAB_ITEMS: { key: StatusView; label: string }[] = [
  { key: 'active', label: 'Open' },
  { key: 'resolved', label: 'Resolved' },
  { key: 'false_positive', label: 'False positive' },
  { key: 'accepted_risk', label: 'Accepted risk' },
  { key: 'all', label: 'All' },
]

export type FreshnessView = 'current' | 'stale' | 'all'

const SOURCE_TAB_ITEMS = SOURCE_TYPE_OPTIONS.map((option) => ({ key: option.value || 'all', label: option.label }))

// Severity is a property you narrow by, so it gets free uppercase pills (echoing the row badge);
// status is a partition of your work, so it gets the segmented Tabs control. Different shapes
// for different questions.
// The list's proof badges, as filters: the server's projection, the same field the badge shows.
const PROOF_FILTERS = [
  { key: 'verified', label: 'Proven', hint: 'Deterministic proof confirmed these', activeClass: 'bg-emerald-500/20 text-emerald-300 ring-1 ring-inset ring-emerald-400/30' },
  { key: 'suspected', label: 'Suspected', hint: 'Leads that are not proven yet', activeClass: 'bg-amber-500/20 text-amber-300 ring-1 ring-inset ring-amber-400/30' },
] as const
const PROOF_ORDER = ['verified', 'suspected', 'unverified'] as const

const SEVERITY_PILL_BASE =
  'rounded-full px-2.5 py-1 text-xs font-semibold uppercase tracking-wide transition-colors ' +
  'focus:outline-hidden focus-visible:ring-2 focus-visible:ring-blue-500'

export function getSortOrderLabel(sortBy: SortOption, sortOrder: SortOrder): string {
  if (sortBy === 'last_seen' || sortBy === 'first_seen') {
    return sortOrder === 'desc' ? 'Newest first' : 'Oldest first'
  }
  if (sortBy === 'cvss') {
    return sortOrder === 'desc' ? 'Highest first' : 'Lowest first'
  }
  if (sortBy === 'priority') {
    return sortOrder === 'desc' ? 'Highest priority first' : 'Lowest priority first'
  }
  return sortOrder === 'desc' ? 'Critical first' : 'Info first'
}

export interface FindingsToolbarValues {
  /** The status view in effect (the URL may leave the default out). */
  status: StatusView
  /** The freshness view in effect, and whether the URL chose it explicitly. */
  freshness: FreshnessView
  freshnessExplicit: boolean
  /** Comma list; several severities may be selected. */
  severity: string
  /** Comma list of server proof states (verified, suspected). */
  proofState: string
  sourceType: string
  domain: string
  lastSeen: number
  verificationVerdict: string
  verificationMode: string
  verifiedOnly: boolean
  includeArchivedTargets?: boolean
  sortBy: SortOption
  sortOrder: SortOrder
}

type FilterUpdates = Record<string, string | number | undefined>

function encodeRecencyValue(lastSeen: number, freshness: FreshnessView, freshnessExplicit: boolean): string {
  if (lastSeen > 0) return `days:${lastSeen}`
  if (freshness === 'stale') return 'freshness:stale'
  if (freshness === 'current' && freshnessExplicit) return 'freshness:current'
  return ''
}

function recencyLabel(lastSeen: number, freshness: FreshnessView, freshnessExplicit: boolean): string | null {
  if (lastSeen > 0) {
    const opt = LAST_SEEN_OPTIONS.find((item) => item.value === lastSeen)
    return opt ? `Last seen: ${opt.label}` : `Last seen: ${lastSeen}d`
  }
  if (freshness === 'stale') return `Not seen in ${STALE_AFTER_DAYS}+ days`
  if (freshness === 'current' && freshnessExplicit) return `Seen in ${STALE_AFTER_DAYS} days`
  return null
}

const MAX_DOMAIN_SUGGESTIONS = 50

function DomainFilterPicker({
  domains,
  value,
  onChange,
}: {
  domains: string[]
  value: string
  onChange: (domain: string | undefined) => void
}) {
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState('')
  const needle = query.trim().toLowerCase()
  const matches = useMemo(() => {
    const filtered = needle ? domains.filter((d) => d.toLowerCase().includes(needle)) : domains
    return filtered.slice(0, MAX_DOMAIN_SUGGESTIONS)
  }, [domains, needle])
  const totalMatches = useMemo(
    () => (needle ? domains.filter((d) => d.toLowerCase().includes(needle)).length : domains.length),
    [domains, needle],
  )

  return (
    <div className="relative">
      <div className="relative flex items-center">
        <Input
          type="text"
          value={open ? query : value}
          onFocus={() => { setQuery(value); setOpen(true) }}
          onBlur={() => setTimeout(() => setOpen(false), 150)}
          onChange={(e) => { setQuery(e.target.value); if (!open) setOpen(true) }}
          onKeyDown={(e) => {
            if (e.key === 'Escape') {
              setOpen(false)
            } else if (e.key === 'Enter') {
              e.preventDefault()
              const trimmed = query.trim()
              if (!trimmed) onChange(undefined)
              else if (matches.length === 1) onChange(matches[0])
              else if (domains.includes(trimmed)) onChange(trimmed)
              setOpen(false)
            }
          }}
          placeholder={`All domains (${domains.length.toLocaleString()})`}
          aria-label="Filter by domain"
          className={value ? 'pr-7' : undefined}
        />
        {value && (
          <button
            type="button"
            aria-label="Clear domain filter"
            onMouseDown={(e) => { e.preventDefault(); setQuery(''); onChange(undefined); setOpen(false) }}
            className="absolute right-2 rounded p-0.5 text-gray-400 hover:bg-gray-800 hover:text-white"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        )}
      </div>
      {open && (
        <div
          role="listbox"
          aria-label="Matching domains"
          className="absolute z-30 mt-1 max-h-60 w-full overflow-y-auto rounded-lg border border-gray-700 bg-gray-900 py-1 text-xs shadow-xl"
        >
          <button
            type="button"
            role="option"
            aria-selected={!value}
            onMouseDown={(e) => { e.preventDefault(); setQuery(''); onChange(undefined); setOpen(false) }}
            className={cn(
              'flex w-full items-center justify-between px-3 py-1.5 text-left hover:bg-gray-800',
              !value ? 'bg-blue-600/20 text-blue-200' : 'text-gray-300',
            )}
          >
            <span>All domains</span>
            <span className="tabular-nums text-gray-500">{domains.length.toLocaleString()}</span>
          </button>
          {matches.map((domain) => (
            <button
              key={domain}
              type="button"
              role="option"
              aria-selected={value === domain}
              onMouseDown={(e) => { e.preventDefault(); setQuery(domain); onChange(domain); setOpen(false) }}
              className={cn(
                'block w-full truncate px-3 py-1.5 text-left hover:bg-gray-800',
                value === domain ? 'bg-blue-600/20 text-blue-200' : 'text-gray-200',
              )}
            >
              {domain}
            </button>
          ))}
          {matches.length === 0 && (
            <p className="px-3 py-2 text-gray-500">No matching domains</p>
          )}
          {totalMatches > MAX_DOMAIN_SUGGESTIONS && (
            <p className="border-t border-gray-800 px-3 py-1.5 text-[11px] text-gray-500">
              Showing {MAX_DOMAIN_SUGGESTIONS} of {totalMatches.toLocaleString()} — type to narrow
            </p>
          )}
        </div>
      )}
    </div>
  )
}

/**
 * Search and sort lead on row 1; status tabs, proof pills and severity pills sit cleanly on
 * row 2 without breaking across lines; secondary filters fold cleanly below behind a counted
 * Filters toggle and surface active choices as removable chips even when collapsed.
 */
export function FindingsToolbar({
  searchInput,
  onSearchInputChange,
  values,
  setFilter,
  setFilters,
  onStatusChange,
  onFreshnessChange,
  domains,
}: {
  searchInput: string
  onSearchInputChange: (value: string) => void
  values: FindingsToolbarValues
  setFilter: (key: string, value: string | number | undefined) => void
  setFilters: (updates: FilterUpdates) => void
  onStatusChange: (view: StatusView) => void
  onFreshnessChange: (view: FreshnessView) => void
  domains: string[]
}) {
  const [filtersOpen, setFiltersOpen] = useState(false)
  const secondaryFilterCount = countActiveSecondaryFilters([
    values.freshnessExplicit && !values.lastSeen ? values.freshness : '',
    values.sourceType, values.domain, values.lastSeen, values.verificationVerdict, values.verificationMode, values.verifiedOnly, values.includeArchivedTargets,
  ])
  const SortDirectionIcon = values.sortOrder === 'desc' ? ArrowDownWideNarrow : ArrowUpNarrowWide
  const sortDirectionLabel = getSortOrderLabel(values.sortBy, values.sortOrder)
  const recencyValue = encodeRecencyValue(values.lastSeen, values.freshness, values.freshnessExplicit)

  function handleRecencyChange(next: string) {
    if (!next) {
      setFilters({ last_seen: undefined, freshness: undefined })
      return
    }
    if (next === 'freshness:current') {
      onFreshnessChange('current')
      return
    }
    if (next === 'freshness:stale') {
      onFreshnessChange('stale')
      return
    }
    if (next.startsWith('days:')) {
      const days = Number(next.slice(5))
      setFilters({ last_seen: Number.isFinite(days) && days > 0 ? days : undefined, freshness: undefined })
    }
  }

  function clearSecondaryFilters() {
    setFilters({
      freshness: undefined,
      source_type: undefined,
      domain: undefined,
      last_seen: undefined,
      verification_verdict: undefined,
      verification_mode: undefined,
      verified_only: undefined,
      include_archived_targets: undefined,
    })
  }

  const activeChips: Array<{ key: string; label: string; onClear: () => void }> = []
  const activeRecency = recencyLabel(values.lastSeen, values.freshness, values.freshnessExplicit)
  if (activeRecency) {
    activeChips.push({
      key: 'recency',
      label: activeRecency,
      onClear: () => setFilters({ last_seen: undefined, freshness: undefined }),
    })
  }
  if (values.sourceType) {
    const srcLabel = SOURCE_TYPE_OPTIONS.find((item) => item.value === values.sourceType)?.label || values.sourceType
    activeChips.push({
      key: 'source_type',
      label: `Source: ${srcLabel}`,
      onClear: () => setFilter('source_type', undefined),
    })
  }
  if (values.domain) {
    activeChips.push({
      key: 'domain',
      label: `Domain: ${values.domain}`,
      onClear: () => setFilter('domain', undefined),
    })
  }
  if (values.verificationVerdict) {
    const verdictLabel =
      VERIFICATION_VERDICT_LABELS[values.verificationVerdict as (typeof VERIFICATION_VERDICTS)[number]]
      || values.verificationVerdict.replaceAll('_', ' ')
    activeChips.push({
      key: 'verification_verdict',
      label: `Retest: ${verdictLabel}`,
      onClear: () => setFilter('verification_verdict', undefined),
    })
  }
  if (values.verificationMode) {
    activeChips.push({
      key: 'verification_mode',
      label: `Mode: ${values.verificationMode === 'ai_driven' ? 'AI driven' : 'Deterministic'}`,
      onClear: () => setFilter('verification_mode', undefined),
    })
  }
  if (values.verifiedOnly) {
    activeChips.push({
      key: 'verified_only',
      label: 'Verified only',
      onClear: () => setFilter('verified_only', undefined),
    })
  }
  if (values.includeArchivedTargets) {
    activeChips.push({
      key: 'include_archived_targets',
      label: 'Including archived targets',
      onClear: () => setFilter('include_archived_targets', undefined),
    })
  }

  return (
    <div className="space-y-3">
      {/* Row 1: Search, Filters toggle, Sort field + direction */}
      <div className="flex flex-col gap-2.5 lg:flex-row lg:items-center">
        <div className="min-w-0 flex-1">
          <Input
            type="search"
            placeholder="Search findings by title or URL…"
            value={searchInput}
            onChange={(e) => onSearchInputChange(e.target.value)}
            aria-label="Search findings by title or URL"
          />
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="secondary"
            aria-expanded={filtersOpen}
            aria-controls="findings-more-filters"
            onClick={() => setFiltersOpen((open) => !open)}
            className={cn((filtersOpen || secondaryFilterCount > 0) && 'border-blue-500/40 bg-blue-500/10 text-blue-200 hover:bg-blue-500/15')}
          >
            <SlidersHorizontal className="h-4 w-4" aria-hidden="true" />
            Filters
            {secondaryFilterCount > 0 && (
              <span className="rounded-full bg-blue-600 px-1.5 text-[10px] font-semibold tabular-nums text-white">
                {secondaryFilterCount}<span className="sr-only"> active</span>
              </span>
            )}
          </Button>
          <div className="flex items-center gap-1.5 rounded-lg border border-gray-800 bg-gray-900/70 p-1">
            <span className="pl-2 text-xs text-gray-500" aria-hidden="true">Sort</span>
            <Select
              fullWidth={false}
              value={values.sortBy}
              onChange={(e) => setFilter('sort_by', e.target.value)}
              aria-label="Sort by"
              className="border-0 bg-transparent py-1 pr-7 text-xs font-medium text-gray-200 focus:ring-1"
            >
              {SORT_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>{opt.label}</option>
              ))}
            </Select>
            <button
              type="button"
              onClick={() => setFilter('sort_order', values.sortOrder === 'desc' ? 'asc' : 'desc')}
              aria-label={`Toggle sort direction: ${sortDirectionLabel}`}
              title={`Switch to ${getSortOrderLabel(values.sortBy, values.sortOrder === 'desc' ? 'asc' : 'desc').toLowerCase()}`}
              className="inline-flex items-center gap-1.5 rounded-md border border-gray-700/80 bg-gray-800/80 px-2.5 py-1 text-xs font-medium text-gray-200 transition-colors hover:bg-gray-700 hover:text-white focus:outline-hidden focus-visible:ring-2 focus-visible:ring-blue-500"
            >
              <SortDirectionIcon className="h-3.5 w-3.5 text-blue-400" aria-hidden="true" />
              <span className="whitespace-nowrap">{sortDirectionLabel}</span>
            </button>
          </div>
        </div>
      </div>

      {/* Row 2: Status partitions the work; proof and severity narrow it. */}
      <div className="flex flex-col gap-2.5 2xl:flex-row 2xl:items-center 2xl:justify-between">
        <div className="overflow-x-auto">
          <Tabs
            ariaLabel="Filter by status"
            items={STATUS_TAB_ITEMS}
            active={values.status}
            onChange={(key) => onStatusChange(key as StatusView)}
            className="flex-nowrap"
          />
        </div>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          <div role="group" aria-label="Filter by proof" className="flex flex-wrap items-center gap-1.5">
            {PROOF_FILTERS.map((proof) => {
              const active = listFilterValues(values.proofState).includes(proof.key)
              return (
                <button
                  key={proof.key}
                  type="button"
                  aria-pressed={active}
                  title={proof.hint}
                  onClick={() => setFilter('proof_state', toggleListFilterValue(values.proofState, proof.key, PROOF_ORDER))}
                  className={cn(
                    SEVERITY_PILL_BASE,
                    active ? proof.activeClass : 'bg-gray-800/60 text-gray-400 hover:bg-gray-800 hover:text-gray-200'
                  )}
                >
                  {proof.label}
                </button>
              )
            })}
          </div>
          <span className="hidden h-4 w-px bg-gray-800 sm:block" aria-hidden="true" />
          {/* Several severities may be selected (critical and high together). */}
          <div role="group" aria-label="Filter by severity" className="flex flex-wrap items-center gap-1.5">
            {SEVERITY_LEVELS.map((sev) => {
              const active = listFilterValues(values.severity).includes(sev)
              return (
                <button
                  key={sev}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setFilter('severity', toggleListFilterValue(values.severity, sev, SEVERITY_LEVELS))}
                  className={cn(
                    SEVERITY_PILL_BASE,
                    active
                      ? `${getSeverityBg(sev)} ring-1 ring-inset ring-white/10`
                      : 'bg-gray-800/60 text-gray-400 hover:bg-gray-800 hover:text-gray-200'
                  )}
                >
                  {sev}
                </button>
              )
            })}
          </div>
        </div>
      </div>

      {/* Active secondary filter chips — visible even when the Filters drawer is collapsed */}
      {activeChips.length > 0 && (
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs text-gray-500">Active filters:</span>
          {activeChips.map((chip) => (
            <button
              key={chip.key}
              type="button"
              onClick={chip.onClear}
              aria-label={`Remove filter: ${chip.label}`}
              className="inline-flex items-center gap-1.5 rounded-full border border-blue-500/30 bg-blue-500/10 px-2.5 py-0.5 text-xs text-blue-200 transition-colors hover:bg-blue-500/20 focus:outline-hidden focus-visible:ring-2 focus-visible:ring-blue-500"
            >
              <span>{chip.label}</span>
              <X className="h-3 w-3" aria-hidden="true" />
            </button>
          ))}
          <button
            type="button"
            onClick={clearSecondaryFilters}
            className="text-xs text-gray-400 hover:text-gray-200 hover:underline"
          >
            Clear all
          </button>
        </div>
      )}

      {/* Row 3 (collapsible): Secondary filters */}
      {filtersOpen && (
        <Card id="findings-more-filters" className="space-y-4 border-gray-800 bg-gray-900/60 p-4">
          <div className="flex flex-wrap items-center gap-3">
            <span className="w-14 shrink-0 text-xs font-medium text-gray-400">Source</span>
            {/* User-facing finding source. Hunt includes direct AI claims and
                DAST work launched as part of a hunt. */}
            <div className="overflow-x-auto">
              <Tabs
                ariaLabel="Filter by source"
                items={SOURCE_TAB_ITEMS}
                active={values.sourceType || 'all'}
                onChange={(key) => setFilter('source_type', key === 'all' ? undefined : key)}
              />
            </div>
          </div>
          <div className="grid gap-3 border-t border-gray-800/80 pt-3 sm:grid-cols-2 lg:grid-cols-4">
            {domains.length > 0 && (
              <Field label="Domain">
                <DomainFilterPicker
                  domains={domains}
                  value={values.domain}
                  onChange={(domain) => setFilter('domain', domain)}
                />
              </Field>
            )}
            <Field label="Last seen">
              <Select aria-label="Last seen" value={recencyValue} onChange={(e) => handleRecencyChange(e.target.value)}>
                <option value="">Any time</option>
                <option value="days:7">Last 7 days</option>
                <option value="freshness:current">Last {STALE_AFTER_DAYS} days</option>
                {LAST_SEEN_OPTIONS.filter((opt) => opt.value !== 7).map((opt) => (
                  <option key={opt.value} value={`days:${opt.value}`}>{opt.label}</option>
                ))}
                <option value="freshness:stale">Not seen in {STALE_AFTER_DAYS}+ days</option>
              </Select>
            </Field>
            <Field label="Retest verdict">
              <Select aria-label="Retest verdict" value={values.verificationVerdict} onChange={(e) => setFilter('verification_verdict', e.target.value || undefined)}>
                <option value="">All verdicts</option>
                {VERIFICATION_VERDICTS.map((verdict) => (
                  <option key={verdict} value={verdict}>{VERIFICATION_VERDICT_LABELS[verdict]}</option>
                ))}
              </Select>
            </Field>
            <Field label="Retest mode">
              <Select aria-label="Retest mode" value={values.verificationMode} onChange={(e) => setFilter('verification_mode', e.target.value || undefined)}>
                <option value="">All modes</option>
                <option value="deterministic">Deterministic</option>
                <option value="ai_driven">AI driven</option>
              </Select>
            </Field>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-gray-800/80 pt-3">
            <div className="flex flex-wrap items-center gap-5">
              <div className="flex items-center gap-2">
                <Toggle
                  label="Verified only"
                  checked={values.verifiedOnly}
                  onChange={(checked) => setFilter('verified_only', checked ? 'true' : undefined)}
                />
                <span aria-hidden="true" className="text-xs text-gray-300">Verified only</span>
              </div>
              <div className="flex items-center gap-2">
                <Toggle
                  label="Include archived targets"
                  checked={Boolean(values.includeArchivedTargets)}
                  onChange={(checked) => setFilter('include_archived_targets', checked ? 'true' : undefined)}
                />
                <span aria-hidden="true" className="text-xs text-gray-300">Include archived targets</span>
              </div>
            </div>
            {secondaryFilterCount > 0 && (
              <Button variant="ghost" size="sm" onClick={clearSecondaryFilters}>
                Clear these filters
              </Button>
            )}
          </div>
        </Card>
      )}
    </div>
  )
}
