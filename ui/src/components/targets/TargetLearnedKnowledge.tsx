'use client'

import { useEffect, useState } from 'react'
import { Lightbulb } from 'lucide-react'
import { Card } from '@/components/ui'
import { getTargetSkill, type TargetSkillState } from '@/lib/targetSkillApi'
import { TargetKnowledgeEditor } from './TargetKnowledgeEditor'

const PREVIEW_CHARACTERS = 600

/** Observations kept for the next Hunt: advisory context, shown as text, never authority. */
export function TargetLearnedKnowledge({ targetId, refreshKey = 0 }: { targetId: string; refreshKey?: number }) {
  const [state, setState] = useState<TargetSkillState | null>(null)
  const [error, setError] = useState('')
  const [changed, setChanged] = useState(0)
  useEffect(() => {
    const controller = new AbortController()
    getTargetSkill(targetId, controller.signal)
      .then(result => { if (!controller.signal.aborted) { setState(result); setError('') } })
      .catch(cause => { if (!controller.signal.aborted) setError(cause instanceof Error ? cause.message : 'Could not load learned knowledge') })
    return () => controller.abort()
  }, [targetId, refreshKey, changed])
  const knowledge = state?.knowledge
  const text = knowledge?.methodology || ''
  return <Card className="mb-6 border-sky-500/20 bg-linear-to-br from-sky-500/5 via-gray-900 to-gray-900 p-5" data-testid="target-learned-knowledge-card">
    <div className="flex flex-wrap items-start justify-between gap-4">
      <div className="flex gap-3">
        <div className="rounded-xl bg-sky-500/10 p-2.5 text-sky-300"><Lightbulb className="h-5 w-5" aria-hidden="true" /></div>
        <div>
          <div className="flex flex-wrap items-center gap-2"><h2 className="font-semibold text-white">Learned knowledge</h2><span className="rounded-full bg-sky-500/10 px-2 py-0.5 text-xs text-sky-200">Advisory · never grants authority</span></div>
          <p className="mt-1 max-w-xl text-sm text-gray-400">Observations and unfinished leads kept for the next Hunt. Hunts read them as hints; they never change scope, permissions or credentials.</p>
        </div>
      </div>
      <TargetKnowledgeEditor targetId={targetId} onChanged={() => setChanged(value => value + 1)} />
    </div>
    {error ? <p role="alert" className="mt-4 text-sm text-red-300">{error}</p>
      : !state ? <p role="status" className="mt-4 text-sm text-gray-400">Loading learned knowledge…</p>
      : text ? <div className="mt-4 rounded-lg border border-gray-800 bg-gray-950/40 p-4">
        <p className="mb-2 text-xs text-gray-500">Recorded by {knowledge?.written_by || 'an unknown source'} · version {knowledge?.version}{knowledge?.updated_at ? ` · ${new Date(knowledge.updated_at).toLocaleString()}` : ''}</p>
        {state.knowledge_withheld && <p className="mb-2 text-xs text-amber-200">An operator retracted this text: Hunts do not receive it until it is saved again.</p>}
        <p className="whitespace-pre-wrap wrap-break-word text-sm leading-6 text-gray-300">{text.slice(0, PREVIEW_CHARACTERS)}{text.length > PREVIEW_CHARACTERS ? '…' : ''}</p>
      </div>
      : <p className="mt-4 rounded-lg border border-dashed border-gray-700 p-4 text-sm text-gray-500">Nothing learned yet. Observations a Hunt or an operator records for later Hunts appear here.</p>}
  </Card>
}
