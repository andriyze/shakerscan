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
export const MAX_REPORT_CHARS = 256 * 1024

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

function diffLabel(finding: ReportFinding, baselineByFingerprint: Map<string, ReportFinding> | null): string {
  if (!baselineByFingerprint) return ''
  const before = baselineByFingerprint.get(finding.fingerprint)
  if (!before) return 'New'
  const changed =
    before.evidence_digest !== finding.evidence_digest
    || findingSummaryLine(before) !== findingSummaryLine(finding)
    || before.severity !== finding.severity
    || before.checked !== finding.checked
    || before.title !== finding.title
    || JSON.stringify(before.references) !== JSON.stringify(finding.references)
  return changed ? 'Changed' : 'Unchanged'
}

export function renderAssessmentReport(
  snapshot: ReportSnapshot,
  template: ReportTemplate,
  options: {
    baseline?: ReportSnapshot | null
    canCompare?: boolean
    targetLabel?: string
  } = {},
): string {
  const canCompare = Boolean(options.canCompare)
  const baseline = options.baseline ?? null
  const baselineMap = baseline ? new Map(baseline.findings.map(f => [f.fingerprint, f])) : null
  const heading = options.targetLabel ? `${options.targetLabel} — ${template}` : template

  const lines: string[] = [
    `# ${escapeMarkdownField(heading)}`,
    '',
    `- Snapshot: \`${escapeMarkdownField(snapshot.id)}\``,
    `- Captured: ${escapeMarkdownField(snapshot.created_at)}`,
    `- Digest: \`sha256:${escapeMarkdownField(snapshot.digest)}\``,
    `- Findings: ${snapshot.findings.length}`,
  ]
  if (baseline) {
    lines.push(`- Baseline: \`${escapeMarkdownField(baseline.id)}\` (\`sha256:${escapeMarkdownField(baseline.digest.slice(0, 16))}…\`)`)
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
      lines.push(`- By severity: ${Array.from(bySeverity.entries()).map(([k, v]) => `${escapeMarkdownField(k)} (${v})`).join(', ')}`)
      lines.push(`- By proof state: ${Array.from(byProof.entries()).map(([k, v]) => `${escapeMarkdownField(k)} (${v})`).join(', ')}`, '')
    }
  }

  if (template !== 'Evidence register') {
    lines.push('## Findings', '')
    if (snapshot.findings.length === 0) {
      lines.push('No findings recorded in this version.', '')
    }
    for (const f of snapshot.findings) {
      const change = diffLabel(f, baselineMap)
      const changeSuffix = change ? ` · ${change}` : ''
      const sourceSuffix = canCompare && f.sources.length ? ` · Proof: ${f.sources.map(escapeMarkdownField).join(', ')}` : ''
      lines.push(`### ${escapeMarkdownField(f.severity.toUpperCase())} · ${escapeMarkdownField(f.title)}`, '')
      lines.push(`- Status: ${escapeMarkdownField(findingSummaryLine(f))}${sourceSuffix}${changeSuffix}`)
      if (template === 'Investigation') {
        lines.push(`- Evidence SHA-256: \`${escapeMarkdownField(f.evidence_digest)}\``)
        if (f.checked) {
          lines.push(`- Last verification: ${escapeMarkdownField(f.checked)}`)
        }
        const obsEntries = Object.entries(f.observations)
        if (obsEntries.length > 0) {
          lines.push(`- Observations: ${obsEntries.map(([k, v]) => `${escapeMarkdownField(k.replaceAll('_', ' '))}=${escapeMarkdownField(v)}`).join(', ')}`)
        }
        if (f.references.length > 0) {
          lines.push(`- Evidence objects (${f.references.length}): ${f.references.map(r => `\`${escapeMarkdownField(r.id)}\``).join(', ')}`)
        }
        const opinions = snapshot.reviews.filter(r => r.finding_id === f.id)
        for (const opinion of opinions) {
          lines.push(`- Advisory review (${escapeMarkdownField(opinion.reviewer.model)}): ${escapeMarkdownField(opinion.verdict)} / ${escapeMarkdownField(opinion.severity)} — ${escapeMarkdownField(opinion.explanation)} (Limitations: ${escapeMarkdownField(opinion.limitations)})`)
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
          lines.push(`- ${escapeMarkdownField(m.severity.toUpperCase())} · ${escapeMarkdownField(m.title)} (\`${escapeMarkdownField(m.evidence_digest.slice(0, 16))}…\`)`)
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
      lines.push(`- **${escapeMarkdownField(f.title)}** (\`${escapeMarkdownField(f.id)}\`)`)
      lines.push(`  - State: ${escapeMarkdownField(findingSummaryLine(f))} · Digest: \`${escapeMarkdownField(f.evidence_digest)}\``)
      for (const ref of f.references) {
        lines.push(`  - Object \`${escapeMarkdownField(ref.id)}\` · ${ref.digest ? `\`sha256:${escapeMarkdownField(ref.digest)}\`` : 'No stored digest'}`)
      }
    }
    lines.push('')
  }

  const output = lines.join('\n').trimEnd() + '\n'
  if (output.length > MAX_REPORT_CHARS) {
    return `${output.slice(0, MAX_REPORT_CHARS - 64)}\n\n[Truncated at ${MAX_REPORT_CHARS} characters]\n`
  }
  return output
}

const STANDARD_REDACTION_PATTERNS: readonly RegExp[] = [
  /-----BEGIN [^\r\n-]*PRIVATE KEY-----[\s\S]*?(?:-----END [^\r\n-]*PRIVATE KEY-----|$)/gi,
  /\b(?:authorization|cookie|password|passwd|secret|api[_-]?key|(?:access[_-]?)?token)["']?\s*[:=][^\r\n]*/gi,
  /\b(?:Bearer\s+\S+|sk-[\w-]{8,}|gh[pousr]_[A-Za-z0-9_]{16,}|AKIA[0-9A-Z]{16}|https?:\/\/[^\s)]+)/gi,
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

export function redactReportMarkdown(
  markdown: string,
  options: { applyStandard?: boolean; customTermsText?: string } = {},
): RedactionResult {
  let output = String(markdown || '')
  let patternRedactions = 0
  if (options.applyStandard !== false) {
    for (const pattern of STANDARD_REDACTION_PATTERNS) {
      output = output.replace(pattern, () => {
        patternRedactions += 1
        return '[redacted]'
      })
    }
  }
  const terms = parseRedactionTerms(options.customTermsText ?? '')
  let termMatches = 0
  for (const term of terms) {
    const parts = output.split(term)
    if (parts.length > 1) {
      termMatches += parts.length - 1
      output = parts.join('█')
    }
  }
  return {
    markdown: output,
    patternRedactions,
    appliedTerms: terms.length,
    termMatches,
  }
}

export function reportFilename(template: ReportTemplate, snapshotId: string, redacted: boolean): string {
  const slug = template.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '')
  const shortId = String(snapshotId || 'snapshot').replace(/[^a-zA-Z0-9]/g, '').slice(0, 8) || 'snapshot'
  return `shakerscan-${slug}-${shortId}${redacted ? '-redacted' : ''}.md`
}
