'use client'

import { useMemo, useReducer, useState } from 'react'
import { Download, ShieldAlert } from 'lucide-react'
import { workspaceIsManaged } from '@/lib/workspaceCapabilities'
import { Button, Card, Select } from '@/components/ui'
import { CopyButton } from '@/components/findings/detail/CopyButton'
import {
  MAX_CUSTOM_REDACTION_TERMS,
  REPORT_TEMPLATES,
  prepareAssessmentReport,
  reportFilename,
  type ReportSnapshot,
  type ReportTemplate,
} from '@/lib/assessmentReport'

export function AssessmentExportPanel({
  snapshot,
  baseline,
  canCompare,
}: {
  snapshot: ReportSnapshot | null
  baseline: ReportSnapshot | null
  canCompare: boolean
}) {
  const [template, setTemplate] = useState<ReportTemplate>('Investigation')
  const [applyStandard, setApplyStandard] = useState(true)
  const [customTerms, setCustomTerms] = useState('')

  const managed = workspaceIsManaged()
  // Also discard any manual-copy fallback holding the previous report after an edit.
  const [copyRevision, resetCopy] = useReducer((revision: number) => revision + 1, 0)

  const redaction = useMemo(() => {
    if (!snapshot) return null
    try {
      return {
        result: prepareAssessmentReport(snapshot, template, {
          baseline, canCompare, managed, applyStandard, customTermsText: customTerms,
        }),
        error: '',
      }
    } catch (cause) {
      return {
        result: null,
        error: cause instanceof Error ? cause.message : 'Invalid redaction settings.',
      }
    }
  }, [snapshot, template, baseline, canCompare, managed, applyStandard, customTerms])

  // The parent keys this editor by version. Keep its in-memory masks through
  // reloads, but remove all preview and copy surfaces until the pair is valid.
  if (!snapshot || !redaction) return null

  const isRedacted = Boolean(applyStandard || (redaction.result && redaction.result.appliedTerms > 0))

  const downloadMarkdown = () => {
    if (!redaction.result) return
    const blob = new Blob([redaction.result.markdown], { type: 'text/markdown;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = (managed ? 'internal-draft-' : '') + reportFilename(template, snapshot.id, isRedacted)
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
            Mask sensitive values and review the Markdown before copying or downloading.
          </p>
          {managed && <p className="mt-1 text-xs text-amber-200">
            Internal draft · Unapproved for client delivery. Use an approved campaign report for client handoff.
          </p>}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <CopyButton
            key={`${snapshot.id}-${baseline?.id}-${copyRevision}-${Boolean(redaction.result)}`}
            disabled={!redaction.result}
            text={redaction.result?.markdown ?? ''}
            label="Copy Markdown"
          />
          <Button
            size="sm"
            variant="secondary"
            disabled={!redaction.result}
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
            onChange={event => { setTemplate(event.target.value as ReportTemplate); resetCopy() }}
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
              onChange={event => { setApplyStandard(event.target.checked); resetCopy() }}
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
          onChange={event => { setCustomTerms(event.target.value); resetCopy() }}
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

      {redaction.result && <MarkdownPreview markdown={redaction.result.markdown} />}
    </Card>
  )
}

function MarkdownPreview({ markdown }: { markdown: string }) {
  const [open, setOpen] = useState(false)
  return (
    <details
      className="rounded-lg border border-gray-800 bg-gray-950/70 p-3"
      onToggle={event => setOpen(event.currentTarget.open)}
    >
      <summary className="cursor-pointer text-xs font-medium text-gray-200">
        Preview exported Markdown ({markdown.length.toLocaleString()} chars)
      </summary>
      {open && <pre
        tabIndex={0}
        className="mt-2 max-h-[40dvh] overflow-y-auto whitespace-pre-wrap break-words font-mono text-xs text-gray-300"
      >
        {markdown}
      </pre>}
    </details>
  )
}
