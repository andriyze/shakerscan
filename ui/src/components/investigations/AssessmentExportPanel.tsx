'use client'

import { useMemo, useState } from 'react'
import { Download, ShieldAlert } from 'lucide-react'
import { Button, Card, Select } from '@/components/ui'
import { CopyButton } from '@/components/findings/detail/CopyButton'
import {
  MAX_CUSTOM_REDACTION_TERMS,
  REPORT_TEMPLATES,
  redactReportMarkdown,
  renderAssessmentReport,
  reportFilename,
  type ReportSnapshot,
  type ReportTemplate,
} from '@/lib/assessmentReport'

export function AssessmentExportPanel({
  snapshot,
  baseline,
  canCompare,
}: {
  snapshot: ReportSnapshot
  baseline: ReportSnapshot | null
  canCompare: boolean
}) {
  const [template, setTemplate] = useState<ReportTemplate>('Investigation')
  const [applyStandard, setApplyStandard] = useState(true)
  const [customTerms, setCustomTerms] = useState('')

  const rawMarkdown = useMemo(
    () => renderAssessmentReport(snapshot, template, { baseline, canCompare }),
    [snapshot, template, baseline, canCompare],
  )

  const redaction = useMemo(() => {
    try {
      return {
        result: redactReportMarkdown(rawMarkdown, { applyStandard, customTermsText: customTerms }),
        error: '',
      }
    } catch (cause) {
      return {
        result: null,
        error: cause instanceof Error ? cause.message : 'Invalid redaction settings.',
      }
    }
  }, [rawMarkdown, applyStandard, customTerms])

  const finalMarkdown = redaction.result?.markdown ?? rawMarkdown
  const isRedacted = Boolean(applyStandard || (redaction.result && redaction.result.appliedTerms > 0))

  function downloadMarkdown() {
    const blob = new Blob([finalMarkdown], { type: 'text/markdown;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = reportFilename(template, snapshot.id, isRedacted)
    document.body.appendChild(link)
    link.click()
    link.remove()
    URL.revokeObjectURL(url)
  }

  return (
    <Card className="no-print space-y-4 p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="flex items-center gap-2 font-semibold text-white">
            <ShieldAlert className="h-4 w-4 text-blue-300" aria-hidden="true" />
            Export &amp; redaction workbench
          </h3>
          <p className="mt-1 text-xs text-gray-400">
            Generate a Markdown report from this frozen snapshot and mask sensitive patterns or client-specific terms before sharing.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <CopyButton text={finalMarkdown} label="Copy Markdown" />
          <Button
            size="sm"
            variant="secondary"
            disabled={Boolean(redaction.error)}
            onClick={downloadMarkdown}
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            Download .md
          </Button>
        </div>
      </div>

      <div className="grid gap-3 md:grid-cols-2">
        <label className="space-y-1 text-xs text-gray-300">
          Report template
          <Select
            aria-label="Report template"
            value={template}
            onChange={event => setTemplate(event.target.value as ReportTemplate)}
          >
            {REPORT_TEMPLATES.map(name => (
              <option key={name} value={name}>{name}</option>
            ))}
          </Select>
        </label>

        <div className="flex items-end pb-1">
          <label className="flex items-start gap-2 text-xs text-gray-300">
            <input
              type="checkbox"
              checked={applyStandard}
              onChange={event => setApplyStandard(event.target.checked)}
            />
            Mask standard secrets, tokens, URLs, emails, and IPv4 addresses
          </label>
        </div>
      </div>

      <label className="block space-y-1 text-xs text-gray-300">
        Custom literal terms to mask with █ (one per line, up to {MAX_CUSTOM_REDACTION_TERMS})
        <textarea
          rows={3}
          value={customTerms}
          onChange={event => setCustomTerms(event.target.value)}
          placeholder={'internal-codename\nstaging.example.internal'}
          className="w-full rounded-lg border border-gray-700 bg-gray-950 p-2 font-mono text-xs text-gray-100"
        />
      </label>

      {redaction.error ? (
        <p role="alert" className="text-xs text-amber-300">{redaction.error}</p>
      ) : (
        <p className="text-xs text-gray-400">
          {redaction.result
            ? `Redactions applied: ${redaction.result.patternRedactions} pattern match${redaction.result.patternRedactions === 1 ? '' : 'es'}, ${redaction.result.termMatches} custom term match${redaction.result.termMatches === 1 ? '' : 'es'} across ${redaction.result.appliedTerms} term${redaction.result.appliedTerms === 1 ? '' : 's'}.`
            : null}
        </p>
      )}

      <details className="rounded-lg border border-gray-800 bg-gray-950/70 p-3">
        <summary className="cursor-pointer text-xs font-medium text-gray-200">
          Preview exported Markdown ({finalMarkdown.length.toLocaleString()} chars)
        </summary>
        <pre
          tabIndex={0}
          className="mt-2 max-h-[40dvh] overflow-y-auto whitespace-pre-wrap break-words font-mono text-xs text-gray-300"
        >
          {finalMarkdown}
        </pre>
      </details>
    </Card>
  )
}
