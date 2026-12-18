'use client'

import { useEffect, useRef, useState } from 'react'
import { Button, ConfirmDialog, useToast, type ButtonVariant } from '@/components/ui'
import { featureEnabled } from '@/lib/workspaceCapabilities'
import { useCan } from '@/lib/useSessionCapabilities'
import { deletionRecordRows } from '@/lib/deletionRecordLabels.mjs'
import {
  approveRecordDeletion, executeRecordDeletion, previewRecordDeletion, archiveRecordTarget,
  type DeletionPreview, type DeletionResult, type DeletionSelection,
} from '@/lib/dataLifecycle'

interface Props {
  selection: DeletionSelection
  label?: string
  subject: string
  onDeleted: (result: DeletionResult) => void
  onArchived?: () => void
  /** Already archived: the dialog offers delete only. */
  archived?: boolean
  disabled?: boolean
  /** Visual weight only; the preview/approval flow is identical. Defaults to the danger button. */
  variant?: ButtonVariant
  className?: string
}

/** What the approval removes: the record kinds people know by name, then the scans' working
 * records under one total. Every counted kind stays readable; none is left out. */
function RecordCounts({ records }: { records: unknown }) {
  const { named, other, otherTotal } = deletionRecordRows(records)
  const row = (item: { key: string; label: string; count: number }) => <div key={item.key} className="contents">
    <dt className="wrap-break-word">{item.label}</dt><dd>{item.count.toLocaleString('en-US')}</dd>
  </div>
  return <div data-testid="deletion-record-counts" className="space-y-2">
    {named.length > 0 && <dl className="grid grid-cols-[minmax(0,1fr)_auto] gap-x-4 gap-y-1">{named.map(row)}</dl>}
    {other.length > 0 && <details>
      <summary className="cursor-pointer text-gray-300">
        Working records of these scans: {otherTotal.toLocaleString('en-US')} in {other.length} kind{other.length === 1 ? '' : 's'}
      </summary>
      <dl className="mt-2 grid grid-cols-[minmax(0,1fr)_auto] gap-x-4 gap-y-1 text-gray-400">{other.map(row)}</dl>
    </details>}
  </div>
}

export function RecordDeletionDialog({ preview, subject, onClose, onDeleted, onArchived, archived = false, archiveTargetId }: {
  preview: DeletionPreview | null
  subject: string
  onClose: () => void
  onDeleted: (result: DeletionResult) => void
  onArchived?: () => void
  /** The target is already archived, so "archive instead" is not an alternative to offer. */
  archived?: boolean
  /** The selected target. A host's preview also lists its linked services as roots; archiving
   * the host covers them, so the choice is offered for it rather than only for a lone target. */
  archiveTargetId?: string
}) {
  const toast = useToast()
  const [busy, setBusy] = useState(false)
  const [archiveMode, setArchiveMode] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const inFlight = useRef(false)
  const approval = useRef<string | null>(null)
  useEffect(() => { approval.current = null; setError(null); setArchiveMode(false) }, [preview?.preview_id])

  const archiveId = preview?.kind === 'target'
    ? (archiveTargetId && preview.root_ids.includes(archiveTargetId) ? archiveTargetId
      : preview.root_ids.length === 1 ? preview.root_ids[0] : undefined)
    : undefined

  async function archive() {
    if (!preview || !archiveId || inFlight.current) return
    inFlight.current = true
    setBusy(true)
    setError(null)
    try {
      await archiveRecordTarget(archiveId)
      onArchived?.()
      onClose()
      toast.success('Target archived. Future schedules paused; history and admitted work retained.')
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Archive failed')
    } finally {
      inFlight.current = false
      setBusy(false)
    }
  }

  async function remove() {
    if (!preview || inFlight.current || preview.blockers.length || !preview.root_ids.length) return
    inFlight.current = true
    setBusy(true)
    setError(null)
    try {
      // Keep the same receipt on a network retry: a committed operation is replayed,
      // never reapproved with a different identity after an uncertain response.
      approval.current ??= await approveRecordDeletion(preview)
      const result = await executeRecordDeletion(preview, approval.current)
      onDeleted(result)
      onClose()
      if (result.files?.pending) {
        toast.info('Records deleted. File cleanup is pending. Check the deletion receipt for updates.')
      } else if (!result.files?.complete) {
        toast.error('Records deleted, but some files could not be erased. The deletion receipt lists them.')
      } else {
        toast.success('Deleted. Records and their files were erased.')
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Deletion failed')
    } finally {
      inFlight.current = false
      setBusy(false)
    }
  }

  return <ConfirmDialog
    open={Boolean(preview)} title={`${archiveMode ? 'Archive' : 'Delete'} ${subject}`} danger={!archiveMode} busy={busy}
    confirmDisabled={!preview || (!archiveMode && Boolean(preview.blockers.length)) || !preview.root_ids.length}
    confirmLabel={archiveMode ? 'Archive target' : 'Approve and delete records'} onConfirm={archiveMode ? archive : remove} onCancel={onClose}
    message={preview && (archiveMode ? <div className="space-y-3">
      <p>Hide this target and pause its future automatic schedules. All records, evidence, holds, and original ownership remain intact.</p>
      <p>For a host asset, its currently linked application services are archived and their schedules are paused together.</p>
      <p>Already-admitted or running work is not cancelled. Use its cancellation controls separately.</p>
      {error && <p role="alert" className="text-red-300">{error}</p>}
    </div> : <div className="max-h-[60vh] space-y-3 overflow-y-auto">
      <p>This permanently removes the following records and erases their files. This cannot be undone.</p>
      {(preview.kind === 'domain' || (preview.kind === 'target' && preview.root_ids.length > 1)) && <p className="font-medium text-gray-200">
        {preview.root_ids.length} target{preview.root_ids.length === 1 ? '' : 's'}
        {preview.kind === 'domain' ? ' in this domain, its subdomains and their linked services' : ', including its linked services'}
      </p>}
      <RecordCounts records={preview.records.delete} />
      <p className="font-medium text-gray-200">What is kept</p>
      {preview.retained.map(text => <p key={text}>{text}</p>)}
      {preview.blockers.map(text => <p role="alert" key={text} className="text-amber-300">{text}</p>)}
      {archiveId && onArchived && !archived && (
        <Button disabled={busy} onClick={() => { setArchiveMode(true); setError(null) }}>Archive target instead</Button>
      )}
      {error && <p role="alert" className="text-red-300">{error} Close and preview again for changed or expired records.</p>}
    </div>)}
  />
}

export function DeleteRecordsButton({ selection, label = 'Delete', subject, onDeleted, onArchived, archived = false, disabled, variant = 'danger', className }: Props) {
  const toast = useToast()
  const canDeleteRecords = useCan('records.delete')
  const [preview, setPreview] = useState<DeletionPreview | null>(null)
  const [loading, setLoading] = useState(false)
  const loadingRef = useRef(false)
  const alive = useRef(true)
  // A preview is only valid for the exact selection it was requested with. Bind each request
  // and stored preview to a stable value-identity so a delayed response for an older selection
  // can never be shown — or confirmed — against the current one.
  const selectionKey = JSON.stringify(selection)
  const latestKey = useRef(selectionKey)
  latestKey.current = selectionKey
  const previewKey = useRef<string | null>(null)
  useEffect(() => { alive.current = true; return () => { alive.current = false } }, [])
  // Drop a stored preview the moment the selection changes, is cleared, or the control is disabled,
  // so the confirm dialog can never act on a set the operator no longer has selected.
  useEffect(() => {
    if (previewKey.current !== null && (disabled || previewKey.current !== selectionKey)) {
      previewKey.current = null
      setPreview(null)
    }
  }, [selectionKey, disabled])
  if (!featureEnabled('record_deletion') || !canDeleteRecords) return null
  async function open() {
    if (loadingRef.current) return
    loadingRef.current = true
    const requestedKey = selectionKey
    setLoading(true)
    try {
      const result = await previewRecordDeletion(selection)
      // Ignore a late response if the operator changed the selection while it was pending.
      if (alive.current && latestKey.current === requestedKey) {
        previewKey.current = requestedKey
        setPreview(result)
      }
    } catch (cause) {
      if (alive.current && latestKey.current === requestedKey) {
        toast.error(cause instanceof Error ? cause.message : 'Could not preview deletion')
      }
    } finally {
      loadingRef.current = false
      if (alive.current) setLoading(false)
    }
  }
  return <span onClick={event => event.stopPropagation()}>
    <Button variant={variant} className={className} disabled={disabled || loading} onClick={open} aria-label={`Delete ${subject}`}>
      {loading ? 'Previewing…' : label}
    </Button>
    <RecordDeletionDialog preview={preview} subject={subject} onClose={() => { previewKey.current = null; setPreview(null) }} onDeleted={onDeleted} onArchived={onArchived} archived={archived}
      archiveTargetId={selection.kind === 'target' ? selection.target_id : undefined} />
  </span>
}
