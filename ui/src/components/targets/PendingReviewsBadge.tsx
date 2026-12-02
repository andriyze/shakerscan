'use client'

import { useEffect, useState } from 'react'
import { ClipboardCheck } from 'lucide-react'
import Link from '@/components/WorkspaceLink'
import { Button, Modal } from '@/components/ui'
import { getPendingProposals, type ProposalList } from '@/lib/instructionProposalsApi'
import { pendingByTarget, REVIEW_COMMAND, reviewHref } from '@/lib/instructionProposalsModel.mjs'

const LIST_LIMIT = 100

/**
 * "Reviews (N)": instruction and saved-action proposals waiting for an operator on any target.
 * The count is one request (the listing's own pending count); the list opens on demand and links
 * each target's review on its page. Hidden when nothing waits or the listing is not readable here.
 */
export function PendingReviewsBadge() {
  const [count, setCount] = useState(0)
  const [open, setOpen] = useState(false)
  const [list, setList] = useState<ProposalList | null>(null)
  const [error, setError] = useState('')
  useEffect(() => {
    const controller = new AbortController()
    getPendingProposals(1, controller.signal)
      .then(result => { if (!controller.signal.aborted) setCount(Number(result.pending_count ?? result.count) || 0) })
      .catch(() => { if (!controller.signal.aborted) setCount(0) })
    return () => controller.abort()
  }, [])
  useEffect(() => {
    if (!open) return
    const controller = new AbortController()
    setList(null); setError('')
    getPendingProposals(LIST_LIMIT, controller.signal)
      .then(result => { if (!controller.signal.aborted) { setList(result); setCount(Number(result.pending_count ?? result.count) || 0) } })
      .catch(cause => { if (!controller.signal.aborted) setError(cause instanceof Error ? cause.message : 'Could not load the reviews') })
    return () => controller.abort()
  }, [open])
  if (count <= 0) return null
  const groups = pendingByTarget(list?.proposals)
  return <>
    <Button variant="secondary" onClick={() => setOpen(true)} data-testid="pending-reviews-badge" aria-label={`Reviews: ${count} proposal${count === 1 ? '' : 's'} waiting`}>
      <ClipboardCheck className="h-4 w-4" aria-hidden="true" />Reviews
      <span className="rounded-full bg-amber-500/20 px-1.5 text-xs font-semibold tabular-nums text-amber-200">{count}</span>
    </Button>
    <Modal open={open} title="Waiting for your review" onClose={() => setOpen(false)}>
      <p className="text-sm text-gray-400">Changes to target instructions and saved Hunt actions that Hunts or other operators proposed. Nothing is applied until you accept it on the target&apos;s page.</p>
      {error ? <p role="alert" className="mt-4 text-sm text-red-300">{error}</p>
        : !list ? <p role="status" className="mt-4 text-sm text-gray-400">Loading…</p>
        : groups.length === 0 ? <p className="mt-4 text-sm text-gray-400">Nothing is waiting for review.</p>
        : <ul className="mt-4 divide-y divide-gray-800 rounded-lg border border-gray-800" data-testid="pending-reviews-list">
          {groups.map(group => <li key={group.targetId}>
            <Link href={reviewHref(group.targetId)} onClick={() => setOpen(false)} className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-sm hover:bg-gray-800/60">
              <span className="min-w-0 break-all text-gray-100">{group.name}</span>
              <span className="text-xs text-amber-200">{group.count} pending{group.steps ? ` · ${group.steps} step${group.steps === 1 ? '' : 's'}` : ''}{group.instructions ? ` · ${group.instructions} instruction change${group.instructions === 1 ? '' : 's'}` : ''}</span>
            </Link>
          </li>)}
        </ul>}
      {list?.has_more && <p className="mt-2 text-xs text-gray-500">Showing the oldest {LIST_LIMIT} of {count}.</p>}
      <p className="mt-4 text-xs text-gray-500">The same review in a terminal: <code className="font-mono">{REVIEW_COMMAND}</code>.</p>
    </Modal>
  </>
}
