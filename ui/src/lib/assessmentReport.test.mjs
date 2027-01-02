import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  MAX_CUSTOM_REDACTION_TERMS,
  REPORT_TEMPLATES,
  assessmentFindingChanged,
  escapeMarkdownField,
  parseRedactionTerms,
  prepareAssessmentReport,
  redactReportMarkdown,
  renderAssessmentReport,
  reportFilename,
} from './assessmentReport.ts'

const baseSnapshot = {
  id: '10000000-0000-4000-8000-000000000001',
  created_at: '2027-01-01T10:00:00Z',
  digest: 'a'.repeat(64),
  finding_count: 2,
  target_id: '20000000-0000-4000-8000-000000000002',
  comparison: {
    scan_id: '30000000-0000-4000-8000-000000000003',
    hunt_id: '40000000-0000-4000-8000-000000000004',
    scan_seconds: 120,
    hunt_seconds: 300,
    scan: 1,
    hunt: 2,
    comparable: true,
    degraded: false,
    shared: 1,
    scan_only: 0,
    hunt_only: 1,
    combined: 2,
    increase_percent: 100,
  },
  findings: [
    {
      id: 'f1',
      fingerprint: 'fp-1',
      title: 'SQL injection on /orders <script>alert(1)</script>',
      severity: 'high',
      proof: 'verified',
      status: 'active',
      retest: 'completed',
      retest_verdict: 'still_vulnerable',
      checked: '2027-01-01T09:50:00Z',
      sources: ['scan', 'hunt'],
      evidence_digest: 'b'.repeat(64),
      observations: { status_code: 200, cwe: 'CWE-89' },
      references: [{ id: 'obj-1', digest: 'c'.repeat(64) }],
    },
    {
      id: 'f2',
      fingerprint: 'fp-2',
      title: 'BOLA on AcmeCorp internal API',
      severity: 'critical',
      proof: 'verified',
      status: 'active',
      retest: null,
      retest_verdict: null,
      checked: null,
      sources: ['hunt'],
      evidence_digest: 'd'.repeat(64),
      observations: { control_status: 403, status_code: 200 },
      references: [],
    },
  ],
  reviews: [
    {
      reviewer: { id: 'secondary', route: 'r1', origin: 'https://review.example', model: 'review-2' },
      finding_id: 'f1',
      severity: 'high',
      verdict: 'supported',
      explanation: 'Matches CWE-89 observations for admin@acme.example on 10.0.0.5',
      limitations: 'Structured facts only',
    },
  ],
}

test('renderAssessmentReport escapes untrusted HTML/Markdown and respects canCompare', () => {
  const hidden = renderAssessmentReport(baseSnapshot, 'Investigation', { canCompare: false })
  assert.doesNotMatch(hidden, /Paired Scan and Hunt comparison/)
  assert.doesNotMatch(hidden, /<script>/)
  assert.match(hidden, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/)
  assert.match(hidden, /Advisory review \(review-2\)/)

  const compared = renderAssessmentReport(baseSnapshot, 'Executive brief', { canCompare: true })
  assert.match(compared, /Paired Scan and Hunt comparison/)
  assert.match(compared, /\+100%/)
  assert.doesNotMatch(compared, /Evidence SHA-256/)

  const register = renderAssessmentReport(baseSnapshot, 'Evidence register', { canCompare: true })
  assert.match(register, /## Frozen evidence register/)
  assert.match(register, /Object `obj-1`/)
})

test('renderAssessmentReport highlights baseline changes and missing findings', () => {
  const baseline = {
    ...baseSnapshot,
    id: '90000000-0000-4000-8000-000000000009',
    findings: [
      { ...baseSnapshot.findings[0], evidence_digest: 'e'.repeat(64) },
      { ...baseSnapshot.findings[1], id: 'f3', fingerprint: 'fp-old', title: 'Old issue' },
    ],
  }
  const md = renderAssessmentReport(baseSnapshot, 'Investigation', { baseline, canCompare: false })
  assert.match(md, /· Changed/)
  assert.match(md, /· New/)
  assert.match(md, /Missing since baseline \(review required\)/)
  assert.match(md, /Old issue/)
})

test('review and export compare observations and visible run credit independently of evidence bytes', () => {
  const before = baseSnapshot.findings[0]
  const original = structuredClone(before)
  const credit = { ...before, sources: ['scan'] }
  const classification = { ...before, observations: { ...before.observations, cwe: 'CWE-20' } }
  const reordered = { ...before, observations: { cwe: 'CWE-89', status_code: 200 }, sources: ['hunt', 'scan'] }
  const current = { ...baseSnapshot, findings: [before], finding_count: 1 }
  for (const [row, canCompare, expected] of [
    [credit, true, true], [credit, false, false], [classification, false, true],
    [{ ...before, observations: { status_code: 200 } }, true, true], [reordered, true, false],
  ]) {
    assert.equal(assessmentFindingChanged(before, row, canCompare), expected)
    for (const template of ['Investigation', 'Executive brief']) {
      const report = renderAssessmentReport({ ...current, findings: [row] }, template, { baseline: current, canCompare })
      assert.match(report, expected ? /· Changed/ : /· Unchanged/)
    }
  }
  assert.deepEqual(before, original)
})

test('every template requires an independent count for both versions, including zero rows', () => {
  const empty = { ...baseSnapshot, comparison: null, findings: [], finding_count: 0 }
  for (const template of REPORT_TEMPLATES) {
    assert.match(renderAssessmentReport(empty, template), /Findings: 0/)
    for (const finding_count of [undefined, null, '0', 2]) {
      const partial = { ...empty, finding_count }
      assert.throws(() => prepareAssessmentReport(partial, template), /incomplete/)
      assert.throws(() => prepareAssessmentReport(baseSnapshot, template, { baseline: partial }), /incomplete/)
    }
  }
})

test('redactReportMarkdown strips standard secrets/PII and custom terms longest-first', () => {
  const raw = [
    'Target https://portal.acme-corp.internal/login (10.12.34.56)',
    'Contact: secops@acme.example',
    'Authorization: Bearer secret-token-12345',
    'Project AcmeCorp-Prod and AcmeCorp summary',
  ].join('\n')

  const result = redactReportMarkdown(raw, {
    applyStandard: true,
    customTermsText: 'AcmeCorp\nAcmeCorp-Prod\n\nAcmeCorp',
  })
  assert.doesNotMatch(result.markdown, /https:\/\/portal/)
  assert.doesNotMatch(result.markdown, /10\.12\.34\.56/)
  assert.doesNotMatch(result.markdown, /secops@acme\.example/)
  assert.doesNotMatch(result.markdown, /secret-token-12345/)
  assert.doesNotMatch(result.markdown, /AcmeCorp/)
  assert.equal(result.appliedTerms, 2)
  assert.equal(result.termMatches, 2)
  assert.ok(result.patternRedactions >= 4)
  assert.match(result.markdown, /Project █ and █ summary/)
})

test('parseRedactionTerms enforces the 64-term limit and reportFilename sanitizes output', () => {
  const tooMany = Array.from({ length: MAX_CUSTOM_REDACTION_TERMS + 1 }, (_, i) => `term-${i}`).join('\n')
  assert.throws(() => parseRedactionTerms(tooMany), /at most 64/)
  assert.equal(escapeMarkdownField('a\nb [x]*`y`'), 'a b \\[x\\]\\*\\`y\\`')
  assert.equal(reportFilename('Executive brief', '10000000-0000', true), 'shakerscan-executive-brief-10000000-redacted.md')
  assert.equal(reportFilename('Investigation', '10000000-0000', false), 'shakerscan-investigation-10000000.md')
})

test('redaction happens before escaping on every template, including prior rows and opinions', () => {
  const terms = 'R&D\nAcme [Blue]\n<corp>\nTeam *A*'
  const snapshot = {
    ...baseSnapshot,
    findings: baseSnapshot.findings.map(f => ({
      ...f,
      title: 'R&D with Acme [Blue] and <corp> <em>',
      observations: { api_key: 'confidential', details: 'Team\n*A*' },
    })),
    reviews: [{ ...baseSnapshot.reviews[0], limitations: 'Team *A* checked Acme [Blue]' }],
  }
  const baseline = {
    ...baseSnapshot,
    findings: baseSnapshot.findings.map(f => ({ ...f, fingerprint: 'old-' + f.id, title: 'R&D legacy' })),
  }
  for (const template of ['Investigation', 'Executive brief', 'Evidence register']) {
    const result = prepareAssessmentReport(snapshot, template, { baseline, customTermsText: terms, managed: true })
    assert.match(result.markdown, /Internal draft · Unapproved for client delivery/)
    assert.match(result.markdown, /█ with █ and █ &lt;em&gt;/)
    assert.doesNotMatch(result.markdown, /R&amp;D|Acme|corp|Team|admin@|10\.0\.0\.5/)
    assert.equal(result.appliedTerms, 4)
    assert.ok(result.termMatches >= 6)
    if (template === 'Investigation') {
      assert.doesNotMatch(result.markdown, /confidential/)
      assert.match(result.markdown, /█ checked █/)
      assert.match(result.markdown, /█ legacy/)
    }
  }
  assert.equal(snapshot.findings[0].title, 'R&D with Acme [Blue] and <corp> <em>')
  assert.doesNotMatch(renderAssessmentReport(snapshot, 'Investigation'), /Unapproved for client delivery/)
})

test('overlapping masks cannot expose fragments, including when patterns and literals overlap', () => {
  const input = 'R&D ops@corporate.example\nredgreenblue'
  const customTermsText = 'R&D ops\nredgreen\ngreenblue'
  const result = redactReportMarkdown(input, { customTermsText })
  assert.equal(result.markdown, '█\n█')
  assert.equal(redactReportMarkdown(escapeMarkdownField('R&D'), {
    customTermsText: 'R&D', applyStandard: false,
  }).markdown, '█')
})

test('large allowed snapshots export every finding and redact addresses throughout the file', () => {
  const findings = Array.from({ length: 2000 }, (_, i) => ({
    ...baseSnapshot.findings[0],
    id: 'row-' + i,
    fingerprint: 'fp-' + i,
    title: 'Record ' + i + ' private@confidential.example',
  }))
  const snapshot = { ...baseSnapshot, findings, finding_count: findings.length, reviews: [] }
  for (const template of ['Investigation', 'Evidence register']) {
    const result = prepareAssessmentReport(snapshot, template)
    assert.ok(result.markdown.length > 256 * 1024)
    assert.equal(result.markdown.match(/Record \d+ /g)?.length, 2000)
    assert.equal(result.patternRedactions, 2000)
    assert.match(result.markdown, /Record 1999 /)
    assert.doesNotMatch(result.markdown, /private|confidential|Truncated/)
  }
  const partial = { ...snapshot, findings: findings.slice(0, 1) }
  assert.throws(() => prepareAssessmentReport(partial, 'Evidence register'), /incomplete/)
  assert.throws(() => prepareAssessmentReport(baseSnapshot, 'Investigation', { baseline: partial }), /incomplete/)
})
