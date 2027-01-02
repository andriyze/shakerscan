/**
 * Client-side report generation and pre-export redaction workbench for frozen
 * assessment snapshots. Never mutates findings, snapshots, or proof states.
 */

export const REPORT_TEMPLATES = [
  'Investigation',
  'Executive brief',
  'Evidence register',
] as const

export type ReportTemplate = (typeof REPORT_TEMPLATES)[number]

export const MAX_CUSTOM_REDACTION_TERMS = 64

export interface ReportReviewer {
  id: string
  route: string
  origin: string
  model: string
}

export interface ReportOpinion {
  reviewer: ReportReviewer
  finding_id: string
  severity: string
  verdict: string
  explanation: string
  limitations: string
}

export interface ReportFinding {
  id: string
  fingerprint: string
  title: string
  severity: string
  proof: string
  status: string
  retest: string | null
  retest_verdict?: string | null
  checked: string | null
  sources: string[]
  evidence_digest: string
  observations: Record<string, unknown>
  references: { id: string; digest: string | null }[]
}

export interface ReportComparison {
  scan_id: string
  hunt_id: string
  scan_seconds: number | null
  hunt_seconds: number | null
  scan: number
  hunt: number
  comparable: boolean
  degraded: boolean
  shared?: number
  scan_only?: number
  hunt_only?: number
  combined?: number
  increase_percent?: number | null
}

export interface ReportSnapshot {
  id: string
  created_at: string
  digest: string
  finding_count: number
  target_id: string
  findings: ReportFinding[]
  reviews: ReportOpinion[]
  comparison: ReportComparison | null
}

export interface RedactionResult {
  markdown: string
  patternRedactions: number
  appliedTerms: number
  termMatches: number
}

/** Escape untrusted text fields so rendered Markdown cannot inject HTML or links. */
export function escapeMarkdownField(value: unknown): string {
  return String(value ?? '')
    .replace(/[\r\n]+/g, ' ')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replace(/[\\`*\[\]]/g, '\\$&')
}

function findingSummaryLine(finding: ReportFinding): string {
  return [
    finding.proof,
    finding.status,
    finding.retest && `retest: ${finding.retest.replaceAll('_', ' ')}`,
    finding.retest_verdict && `verdict: ${finding.retest_verdict.replaceAll('_', ' ')}`,
  ].filter(Boolean).join(' · ')
}

/** Use the same comparison in the evidence register and both narrative exports.
 * Observations are flat scalar facts. Classification and run credit are stored
 * separately from the evidence digest. Never signal a change in hidden credit.
 */
export function assessmentFindingChanged(before: ReportFinding, finding: ReportFinding, canCompare: boolean): boolean {
  return before.evidence_digest !== finding.evidence_digest
    || findingSummaryLine(before) !== findingSummaryLine(finding)
    || before.severity !== finding.severity
    || before.checked !== finding.checked
    || before.title !== finding.title
    || Object.keys(before.observations).length !== Object.keys(finding.observations).length
    || Object.entries(before.observations).some(([key, value]) => finding.observations[key] !== value)
    || (canCompare && (before.sources.length !== finding.sources.length
      || before.sources.some(source => !finding.sources.includes(source))))
    || JSON.stringify(before.references) !== JSON.stringify(finding.references)
}

export function assertCompleteAssessment(version: ReportSnapshot): void {
  if (!Array.isArray(version.findings) || version.finding_count !== version.findings.length) {
    throw new Error('This assessment is incomplete. Reload the saved version before exporting.')
  }
}

interface RedactionOptions {
  applyStandard?: boolean
  customTermsText?: string
}

interface ReportOptions extends RedactionOptions {
  baseline?: ReportSnapshot | null
  canCompare?: boolean
  targetLabel?: string
  managed?: boolean
}

export function renderAssessmentReport(snapshot: ReportSnapshot, template: ReportTemplate, options: ReportOptions = {}): string {
  return prepareAssessmentReport(snapshot, template, options).markdown
}

/** Redact the original values before Markdown escaping, leaving proof and comparison inputs intact. */
export function prepareAssessmentReport(
  snapshot: ReportSnapshot,
  template: ReportTemplate,
  options: ReportOptions = {},
): RedactionResult {
  const redactor = createRedactor(options)
  const field = (value: unknown) => escapeMarkdownField(redactor.mask(String(value ?? '').replace(/[\r\n]+/g, ' ')))
  const canCompare = Boolean(options.canCompare)
  const baseline = options.baseline ?? null
  assertCompleteAssessment(snapshot)
  if (baseline) assertCompleteAssessment(baseline)
  const baselineMap = baseline ? new Map(baseline.findings.map(f => [f.fingerprint, f])) : null
  const heading = options.targetLabel ? `${options.targetLabel} — ${template}` : template

  const lines: string[] = [
    `# ${field(heading)}`,
    ...(options.managed ? ['', '> Internal draft · Unapproved for client delivery'] : []),
    '',
    `- Snapshot: \`${field(snapshot.id)}\``,
    `- Captured: ${field(snapshot.created_at)}`,
    `- Digest: \`sha256:${field(snapshot.digest)}\``,
    `- Findings: ${snapshot.findings.length}`,
  ]
  if (baseline) {
    lines.push(`- Baseline: \`${field(baseline.id)}\` (\`sha256:${field(baseline.digest)}\`)`)
  }
  lines.push('')

  if (canCompare && snapshot.comparison) {
    const c = snapshot.comparison
    lines.push('## Paired Scan and Hunt comparison', '')
    lines.push(`- Scan verified fingerprints: ${c.scan}`)
    lines.push(`- Hunt verified fingerprints: ${c.hunt}`)
    if (c.comparable) {
      lines.push(`- Shared: ${c.shared ?? 0} · Scan only: ${c.scan_only ?? 0} · Hunt only: ${c.hunt_only ?? 0} · Combined: ${c.combined ?? 0}`)
      if (c.increase_percent != null) {
        lines.push(`- Incremental over Scan: +${c.increase_percent}%`)
      }
    } else {
      lines.push(`- Incremental contribution withheld (${c.degraded ? 'partial Scan coverage' : 'comparable conditions not confirmed'}).`)
    }
    lines.push('')
  }

  if (template === 'Executive brief') {
    const bySeverity = new Map<string, number>()
    const byProof = new Map<string, number>()
    for (const f of snapshot.findings) {
      bySeverity.set(f.severity, (bySeverity.get(f.severity) ?? 0) + 1)
      byProof.set(f.proof, (byProof.get(f.proof) ?? 0) + 1)
    }
    lines.push('## Summary', '')
    if (snapshot.findings.length === 0) {
      lines.push('No findings were recorded in this frozen assessment.', '')
    } else {
      lines.push(`- By severity: ${Array.from(bySeverity.entries()).map(([k, v]) => `${field(k)} (${v})`).join(', ')}`)
      lines.push(`- By proof state: ${Array.from(byProof.entries()).map(([k, v]) => `${field(k)} (${v})`).join(', ')}`, '')
    }
  }

  if (template !== 'Evidence register') {
    lines.push('## Findings', '')
    if (snapshot.findings.length === 0) {
      lines.push('No findings recorded in this version.', '')
    }
    for (const f of snapshot.findings) {
      const before = baselineMap?.get(f.fingerprint)
      const change = !baselineMap ? '' : !before ? 'New'
        : assessmentFindingChanged(before, f, canCompare) ? 'Changed' : 'Unchanged'
      const changeSuffix = change ? ` · ${change}` : ''
      const sourceSuffix = canCompare && f.sources.length ? ` · Proof: ${f.sources.map(field).join(', ')}` : ''
      lines.push(`### ${field(f.severity.toUpperCase())} · ${field(f.title)}`, '')
      lines.push(`- Status: ${field(findingSummaryLine(f))}${sourceSuffix}${changeSuffix}`)
      if (template === 'Investigation') {
        lines.push(`- Evidence SHA-256: \`${field(f.evidence_digest)}\``)
        if (f.checked) {
          lines.push(`- Last verification: ${field(f.checked)}`)
        }
        const obsEntries = Object.entries(f.observations)
        if (obsEntries.length > 0) {
          lines.push(`- Observations: ${obsEntries.map(([k, v]) => field(`${k.replaceAll('_', ' ')}=${v ?? ''}`)).join(', ')}`)
        }
        if (f.references.length > 0) {
          lines.push(`- Evidence objects (${f.references.length}): ${f.references.map(r => `\`${field(r.id)}\``).join(', ')}`)
        }
        const opinions = snapshot.reviews.filter(r => r.finding_id === f.id)
        for (const opinion of opinions) {
          lines.push(`- Advisory review (${field(opinion.reviewer.model)}): ${field(opinion.verdict)} / ${field(opinion.severity)} — ${field(opinion.explanation)} (Limitations: ${field(opinion.limitations)})`)
        }
      }
      lines.push('')
    }

    if (baselineMap) {
      const currentFingerprints = new Set(snapshot.findings.map(f => f.fingerprint))
      const missing = Array.from(baselineMap.values()).filter(b => !currentFingerprints.has(b.fingerprint))
      if (missing.length > 0) {
        lines.push('### Missing since baseline (review required)', '')
        for (const m of missing) {
          lines.push(`- ${field(m.severity.toUpperCase())} · ${field(m.title)} (\`${field(m.evidence_digest)}\`)`)
        }
        lines.push('')
      }
    }
  }

  if (template === 'Evidence register') {
    lines.push('## Frozen evidence register', '')
    if (snapshot.findings.length === 0) {
      lines.push('No evidence records in this snapshot.', '')
    }
    for (const f of snapshot.findings) {
      lines.push(`- **${field(f.title)}** (\`${field(f.id)}\`)`)
      lines.push(`  - State: ${field(findingSummaryLine(f))} · Digest: \`${field(f.evidence_digest)}\``)
      for (const ref of f.references) {
        lines.push(`  - Object \`${field(ref.id)}\` · ${ref.digest ? `\`sha256:${field(ref.digest)}\`` : 'No stored digest'}`)
      }
    }
    lines.push('')
  }

  // The engine bounds frozen snapshots. Never cut through a value or omit part of a register.
  return redactor.result(lines.join('\n').trimEnd() + '\n')
}

const STANDARD_REDACTION_PATTERNS: readonly RegExp[] = [
  /-----BEGIN [^\r\n-]*PRIVATE KEY-----[\s\S]*?(?:-----END [^\r\n-]*PRIVATE KEY-----|$)/gi,
  /\b(?:authorization|cookie|password|passwd|secret|api[ _-]?key|(?:access[ _-]?)?token)["']?\s*[:=][^\r\n]*/gi,
  /\b(?:Bearer\s+\S+|sk-[\w-]{8,}|gh[pousr]_[A-Za-z0-9_]{16,}|AKIA[0-9A-Z]{16}|https?:\/\/\S+)/gi,
  /\b[\w.%+-]{1,128}@[\w.-]+\.[a-z]{2,}\b/gi,
  /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
]

export function parseRedactionTerms(rawTerms: string): string[] {
  const unique = new Set<string>()
  for (const line of String(rawTerms || '').split(/\r?\n/)) {
    const trimmed = line.trim()
    if (trimmed) unique.add(trimmed)
  }
  if (unique.size > MAX_CUSTOM_REDACTION_TERMS) {
    throw new Error(`Use at most ${MAX_CUSTOM_REDACTION_TERMS} custom redaction terms at once.`)
  }
  // Longest terms first so compound hostnames or codenames redact before substrings.
  return Array.from(unique).sort((a, b) => b.length - a.length)
}

function createRedactor(options: RedactionOptions, alreadyEscaped = false) {
  const terms = parseRedactionTerms(options.customTermsText ?? '')
  const literals = new Set(terms)
  if (alreadyEscaped) {
    for (const term of terms) literals.add(escapeMarkdownField(term))
  }
  let patternRedactions = 0
  let termMatches = 0

  function mask(value: string): string {
    // Match every rule against the same input. Replacing a shorter match first can
    // otherwise leave part of a longer literal or an overlapping secret visible.
    const spans: { start: number; end: number; custom: boolean }[] = []
    if (options.applyStandard !== false) {
      for (const pattern of STANDARD_REDACTION_PATTERNS) {
        for (const match of value.matchAll(pattern)) {
          spans.push({ start: match.index, end: match.index + match[0].length, custom: false })
        }
      }
    }
    for (const term of literals) {
      for (let start = value.indexOf(term); start !== -1; start = value.indexOf(term, start + 1)) {
        spans.push({ start, end: start + term.length, custom: true })
      }
    }
    if (!spans.length) return value
    spans.sort((a, b) => a.start - b.start || b.end - a.end)
    let text = ''
    let cursor = 0
    for (const span of spans) {
      if (span.start >= cursor) {
        text += value.slice(cursor, span.start) + (span.custom ? '█' : '[redacted]')
        if (span.custom) termMatches++
        else patternRedactions++
      }
      cursor = Math.max(cursor, span.end)
    }
    return text + value.slice(cursor)
  }

  return {
    mask,
    result: (markdown: string): RedactionResult => ({ markdown, patternRedactions, appliedTerms: terms.length, termMatches }),
  }
}

export function redactReportMarkdown(markdown: string, options: RedactionOptions = {}): RedactionResult {
  const redactor = createRedactor(options, true)
  return redactor.result(redactor.mask(markdown))
}

export function reportFilename(template: ReportTemplate, snapshotId: string, redacted: boolean): string {
  const slug = template.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '')
  const shortId = String(snapshotId || 'snapshot').replace(/[^a-zA-Z0-9]/g, '').slice(0, 8) || 'snapshot'
  return `shakerscan-${slug}-${shortId}${redacted ? '-redacted' : ''}.md`
}
