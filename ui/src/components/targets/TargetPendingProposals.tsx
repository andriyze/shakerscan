'use client'

import { useState } from 'react'
import { Check, X } from 'lucide-react'
import Link from '@/components/WorkspaceLink'
import { Button, ConfirmDialog } from '@/components/ui'
import { formatDate } from '@/lib/api'
import { acceptProposal, rebaseProposal, rejectProposal, StepUpRequired } from '@/lib/instructionProposalsApi'
import {
  evidenceRefs, pendingBadgeText, pendingOfKind, proposedRecipe, proposerLabel, REVIEW_ANCHOR, REVIEW_COMMAND,
  sourceHuntId, stepSummary, type InstructionProposal, type ProposalKind,
} from '@/lib/instructionProposalsModel.mjs'
import { useCan } from '@/lib/useSessionCapabilities'

/** "1 pending · 5 steps" beside a card's title; nothing when none is pending. */
export function PendingProposalBadge({ proposals, kind }: { proposals: InstructionProposal[] | null; kind: ProposalKind }) {
  const text = pendingBadgeText(proposals, kind)
  if (!text) return null
  return <a href={`#${REVIEW_ANCHOR}-${kind}`} data-testid={`pending-badge-${kind}`}
    className="press inline-flex items-center rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-xs font-medium text-amber-200 hover:bg-amber-500/20">
    {text}
  </a>
}

/** One diff line, coloured by its first character; always rendered as text. */
function DiffText({ text }: { text: string }) {
  return <pre className="max-h-80 overflow-auto rounded-lg bg-gray-950 p-3 font-mono text-xs leading-5">{text.split('\n').map((line, index) =>
    <span key={index} className={`block whitespace-pre-wrap break-all ${line.startsWith('+') && !line.startsWith('+++') ? 'text-emerald-300' : line.startsWith('-') && !line.startsWith('---') ? 'text-red-300' : 'text-gray-400'}`}>{line || ' '}</span>)}</pre>
}

function ProposalBody({ proposal }: { proposal: InstructionProposal }) {
  const recipe = proposedRecipe(proposal)
  const hunt = sourceHuntId(proposal)
  const refs = evidenceRefs(proposal)
  return <div className="mt-3 space-y-3 text-sm">
    {proposal.reason && <p className="whitespace-pre-wrap wrap-break-word text-gray-300">{proposal.reason}</p>}
    {recipe ? <div>
      <p className="text-xs font-medium uppercase tracking-wide text-gray-500">Proposed steps ({recipe.steps.length})</p>
      <ol className="mt-2 space-y-1.5" data-testid="proposed-steps">
        {recipe.steps.map((step, index) => <li key={index} className="flex flex-wrap items-baseline gap-2 rounded-md border border-gray-800 bg-gray-950/40 px-3 py-2">
          <span className="text-xs tabular-nums text-gray-500">{index + 1}.</span>
          <code className="rounded bg-violet-500/10 px-1.5 py-0.5 text-xs text-violet-200">{step.capability}</code>
          <span className="min-w-0 break-all font-mono text-xs text-gray-300">{stepSummary(step)}</span>
        </li>)}
      </ol>
    </div> : proposal.kind === 'instructions' && proposal.methodology ? <div>
      <p className="text-xs font-medium uppercase tracking-wide text-gray-500">Proposed instructions</p>
      <pre className="mt-2 max-h-80 overflow-auto whitespace-pre-wrap wrap-break-word rounded-lg bg-gray-950 p-3 font-mono text-xs leading-5 text-gray-200">{proposal.methodology}</pre>
    </div> : null}
    {proposal.diff?.text && <details className="group">
      <summary className="cursor-pointer text-xs text-gray-400 hover:text-gray-200">
        {proposal.kind === 'instructions' ? `Difference from the current instructions (revision ${proposal.current_revision ?? proposal.base_revision})` : 'The exact text you accept, as a difference'}
        {' '}· +{proposal.diff.added_lines} −{proposal.diff.removed_lines}{proposal.diff.truncated ? ' · shortened' : ''}
      </summary>
      <div className="mt-2"><DiffText text={proposal.diff.text} /></div>
    </details>}
    <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-gray-500">
      {hunt && <Link href={`/hunt?target=${encodeURIComponent(proposal.target_id)}&run=${encodeURIComponent(hunt)}`} className="text-blue-300">Source Hunt</Link>}
      {refs.length > 0 && <span>Evidence: {refs.map((ref, index) => <code key={ref} className="font-mono text-gray-400" title={ref}>{index ? ', ' : ''}{ref.slice(0, 8)}</code>)}</span>}
    </div>
  </div>
}

/**
 * Pending proposals of one kind for this target: what a Hunt (or another operator) suggests, held
 * back until a person accepts it. Nothing here changes instructions or saved actions except the
 * accept route, which applies exactly the text shown (its digest is part of the request).
 */
export function TargetPendingProposals({ proposals, kind, anchor = false, open = false, onDecided }: {
  proposals: InstructionProposal[] | null
  kind: ProposalKind
  /** This block carries the page's review anchor. */
  anchor?: boolean
  /** Arrived at the review anchor: show the proposals expanded. */
  open?: boolean
  onDecided: () => void
}) {
  const canDecide = useCan('knowledge.decide')
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [stepUp, setStepUp] = useState(false)
  const [notice, setNotice] = useState('')
  const [confirming, setConfirming] = useState<InstructionProposal | null>(null)
  const pending = pendingOfKind(proposals, kind)
  if (!pending.length) return <span id={`${REVIEW_ANCHOR}-${kind}`} className={anchor ? 'block scroll-mt-24' : 'hidden'}>{anchor && <span id={REVIEW_ANCHOR} />}</span>

  async function decide(proposal: InstructionProposal, action: 'accept' | 'reject' | 'rebase') {
    setBusy(proposal.id + action); setError(''); setStepUp(false); setNotice('')
    try {
      await (action === 'accept' ? acceptProposal(proposal) : action === 'reject' ? rejectProposal(proposal) : rebaseProposal(proposal))
      setNotice(action === 'accept' ? (kind === 'instructions' ? 'Accepted: these are now the target instructions.' : 'Accepted: saved as an operator-approved action.')
        : action === 'reject' ? 'Rejected. Nothing was applied.' : 'Rebased onto the current version for a fresh review.')
      setConfirming(null)
      onDecided()
    } catch (cause) {
      if (cause instanceof StepUpRequired) setStepUp(true)
      else setError(cause instanceof Error ? cause.message : 'The decision was not made')
      setConfirming(null)
    } finally { setBusy('') }
  }

  const label = kind === 'instructions' ? 'instruction change' : 'saved-action change'
  return <section id={`${REVIEW_ANCHOR}-${kind}`} aria-label={`Pending ${label}s`} data-testid={`pending-proposals-${kind}`}
    className="mt-4 scroll-mt-24 rounded-xl border border-amber-500/25 bg-amber-500/5 p-4">
    {anchor && <span id={REVIEW_ANCHOR} className="block scroll-mt-24" />}
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h3 className="text-sm font-semibold text-amber-100">Waiting for your review · {pendingBadgeText(pending, kind)}</h3>
      <span className="text-xs text-amber-200/80">Not applied: Hunts do not use proposed text until you accept it.</span>
    </div>
    <ul className="mt-3 space-y-3">
      {pending.map(proposal => <li key={proposal.id}>
        <details open={open || pending.length === 1} className="rounded-lg border border-gray-800 bg-gray-950/60 p-3">
          <summary className="cursor-pointer list-none">
            <span className="flex flex-wrap items-center gap-2">
              <span className="min-w-0 break-words font-medium text-gray-100">{proposal.title}</span>
              {proposal.stale && <span className="rounded-full bg-gray-800 px-2 py-0.5 text-xs text-gray-300">Out of date</span>}
            </span>
            <span className="mt-1 block text-xs text-gray-500">{proposerLabel(proposal)}{proposal.created_at ? ` · ${formatDate(proposal.created_at)}` : ''}</span>
          </summary>
          <ProposalBody proposal={proposal} />
          {canDecide && <div className="mt-4 flex flex-wrap items-center gap-2">
            {proposal.stale
              ? <><Button size="sm" variant="secondary" loading={busy === proposal.id + 'rebase'} disabled={Boolean(busy)} onClick={() => void decide(proposal, 'rebase')}>Rebase onto the current version</Button>
                <span className="text-xs text-gray-400">The {kind === 'instructions' ? 'instructions' : 'saved actions'} changed after this was proposed; rebase it to review the new difference.</span></>
              : <Button size="sm" loading={busy === proposal.id + 'accept'} disabled={Boolean(busy)} onClick={() => setConfirming(proposal)}><Check className="h-3.5 w-3.5" aria-hidden="true" />Accept</Button>}
            <Button size="sm" variant="secondary" loading={busy === proposal.id + 'reject'} disabled={Boolean(busy)} onClick={() => void decide(proposal, 'reject')}><X className="h-3.5 w-3.5" aria-hidden="true" />Reject</Button>
          </div>}
        </details>
      </li>)}
    </ul>
    <div aria-live="polite">
      {stepUp && <p role="status" className="mt-3 rounded border border-amber-700 bg-amber-950/40 p-3 text-sm text-amber-100">This decision needs your step-up and was not made. Choose it again to confirm it in this browser, or make it in your own terminal: <code className="font-mono text-xs">{REVIEW_COMMAND}</code></p>}
      {error && <p role="alert" className="mt-3 text-sm text-red-300">{error}</p>}
      {notice && <p role="status" className="mt-3 text-sm text-emerald-300">{notice}</p>}
    </div>
    <p className="mt-3 text-xs text-gray-500">The same review in a terminal: <code className="font-mono">{REVIEW_COMMAND}</code>.</p>
    <ConfirmDialog open={confirming !== null} title={kind === 'instructions' ? 'Accept these instructions?' : 'Accept this saved action?'}
      message={kind === 'instructions'
        ? 'The proposed text replaces the target instructions, and every future Hunt on this target follows it as operator intent.'
        : confirming?.action_operation === 'delete' ? 'The saved action is removed: future Hunts on this target no longer see it.'
        : `Future Hunts on this target see ${proposedRecipe(confirming)?.steps.length ?? 0} step(s) as an operator-approved saved action. Each step still runs under that Hunt's own scope, approvals, credentials and budget.`}
      confirmLabel="Accept" busy={Boolean(busy)} onCancel={() => setConfirming(null)} onConfirm={() => { if (confirming) void decide(confirming, 'accept') }} />
  </section>
}
