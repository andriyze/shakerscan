'use client'

import { useEffect, useState } from 'react'
import { API_URL, getApiErrorMessage } from '@/lib/apiConfig'
import { pathSegment } from '@/lib/apiPath.mjs'
import { useCan } from '@/lib/useSessionCapabilities'
import { Button, Card, ErrorState, Field, Textarea } from '@/components/ui'

interface Note { notes: string; revision: number }
interface Draft extends Note { text: string }

function noteFrom(value: Note) {
  if (typeof value?.notes !== 'string' || !Number.isSafeInteger(value.revision)) throw new Error('Invalid note revision')
  return { notes: value.notes, revision: value.revision }
}

export function InvestigationNotes({ targetId, drafts }: { targetId: string; drafts: Map<string, Draft> }) {
  const canEdit = useCan('targets.edit')
  const [note, setNote] = useState<Draft | undefined>(() => drafts.get(targetId))
  const [revision, setRevision] = useState(0)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [conflict, setConflict] = useState<Note>()
  const endpoint = `${API_URL}/targets/${pathSegment(targetId)}/assessments`
  const dirty = note && note.notes !== note.text

  useEffect(() => {
    const controller = new AbortController()
    setError('')
    fetch(endpoint, { signal: controller.signal, cache: 'no-store' })
      .then(async response => {
        if (!response.ok) throw new Error('Unable to load investigation notes.')
        const saved = noteFrom(await response.json())
        if (controller.signal.aborted) return
        const local = drafts.get(targetId)
        if (local && saved.revision !== local.revision) setConflict(saved)
        else setNote(local || { ...saved, text: saved.notes })
      })
      .catch(() => { if (!controller.signal.aborted) setError('Unable to load investigation notes.') })
    return () => controller.abort()
  }, [drafts, endpoint, revision, targetId])

  function edit(next: Draft) {
    setNote(next)
    if (next.text === next.notes) drafts.delete(targetId)
    else drafts.set(targetId, next)
  }

  async function save() {
    if (!note || !canEdit || !dirty || conflict || saving) return
    setSaving(true)
    setError('')
    try {
      const response = await fetch(`${endpoint}/notes`, {
        method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ notes: note.text, revision: note.revision }),
      })
      if (response.status === 409) {
        setRevision(n => n + 1)
        return
      }
      if (!response.ok) throw new Error(await getApiErrorMessage(response, 'Unable to save notes.'))
      const saved = noteFrom(await response.json())
      // The user may have reopened this target and continued editing during a slow save.
      if (drafts.get(targetId) === note) edit({ ...saved, text: saved.notes })
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Unable to save notes.')
    } finally {
      setSaving(false)
    }
  }

  return <Card className="space-y-3 p-4">
    {error && <ErrorState message={error} onRetry={() => setRevision(n => n + 1)} />}
    {conflict && <div role="alert" className="space-y-2 rounded-lg border border-amber-400/30 bg-amber-500/5 p-3 text-sm text-amber-100">
      <p>Someone saved a newer revision. Your draft is below. Review the saved text before continuing.</p>
      <p className="whitespace-pre-wrap wrap-anywhere">{conflict.notes || 'The saved note is empty.'}</p>
      <div className="flex flex-wrap gap-2">
        <Button size="sm" variant="secondary" onClick={() => { edit({ ...conflict, text: conflict.notes }); setConflict(undefined) }}>Use saved text</Button>
        {note && canEdit && <Button size="sm" variant="secondary" onClick={() => { edit({ ...conflict, text: note.text }); setConflict(undefined) }}>Keep editing my draft</Button>}
      </div>
    </div>}
    {note ? <>
      <Field label="Investigation notes" hint="Shared with people who can read this target. Leave out credentials and raw traffic.">
        <Textarea rows={10} maxLength={4000} readOnly={!canEdit || saving} value={note.text}
          onChange={event => edit({ ...note, text: event.target.value })} />
      </Field>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <span role="status" className="text-xs text-gray-400">{dirty ? 'Unsaved draft' : `Saved revision ${note.revision}`} · {note.text.length}/4,000</span>
        {canEdit && <Button size="sm" loading={saving} disabled={!dirty || Boolean(conflict)} onClick={() => void save()}>Save notes</Button>}
      </div>
    </> : !error && <p role="status">Loading notes…</p>}
  </Card>
}

export function useInvestigationDrafts() {
  // Unsaved text survives switching tabs and targets, never persisted in browser storage.
  const [drafts] = useState(() => new Map<string, Draft>())
  useEffect(() => {
    const warn = (event: BeforeUnloadEvent) => {
      if (!drafts.size) return
      event.preventDefault()
      event.returnValue = true
    }
    window.addEventListener('beforeunload', warn)
    return () => window.removeEventListener('beforeunload', warn)
  }, [drafts])
  return drafts
}
