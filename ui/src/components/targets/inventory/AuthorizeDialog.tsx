'use client'

import { useState } from 'react'
import { ShieldCheck } from 'lucide-react'
import { Button, Field, Input, Modal } from '@/components/ui'
import { authorizeTargetAsset, bulkAuthorizeTargets, type TargetAsset } from '@/lib/targetAssetApi'

/** Record standing authorization for one or more assets (or an entire domain group). */
export function AuthorizeDialog({ assets, rootDomain, afterTargetId, onClose, onDone }: {
  assets: TargetAsset[]
  rootDomain?: string | null
  afterTargetId?: string
  onClose: () => void
  onDone: (authorized: number, failures: string[], remainingUnauthorized?: number, nextId?: string | null) => void
}) {
  const [approvedBy, setApprovedBy] = useState('operator')
  const [busy, setBusy] = useState(false)
  const pending = assets.filter(asset => !asset.authorized && asset.is_active)
  const domainMode = Boolean(rootDomain)
  const canConfirm = domainMode ? Boolean(approvedBy.trim()) : pending.length > 0 && Boolean(approvedBy.trim())

  async function confirm() {
    setBusy(true)
    const approver = approvedBy.trim()
    try {
      if (domainMode && rootDomain) {
        const res = await bulkAuthorizeTargets({ root_domain: rootDomain, after_target_id: afterTargetId, approved_by: approver, risk_tier: 'active' })
        const failures = (res.failed || []).map(item => `${item.target_id}: ${item.error}`)
        setBusy(false)
        onDone(res.authorized_count, failures, res.remaining_unauthorized, res.next_after_target_id ?? null)
        return
      }
      if (pending.length === 1) {
        try {
          await authorizeTargetAsset(pending[0].id, approver, pending[0].environment)
          setBusy(false)
          onDone(1, [])
        } catch (cause) {
          setBusy(false)
          onDone(0, [`${pending[0].locator}: ${cause instanceof Error ? cause.message : 'not authorized'}`])
        }
        return
      }
      const byId = new Map(pending.map(asset => [asset.id, asset]))
      const res = await bulkAuthorizeTargets({
        target_ids: pending.map(asset => asset.id),
        approved_by: approver,
        risk_tier: 'active',
      })
      const failures = (res.failed || []).map(item => `${byId.get(item.target_id)?.locator || item.target_id}: ${item.error}`)
      setBusy(false)
      onDone(res.authorized_count, failures, res.remaining_unauthorized)
    } catch (cause) {
      setBusy(false)
      onDone(0, [cause instanceof Error ? cause.message : 'Authorization failed'])
    }
  }

  const label = domainMode && rootDomain
    ? `${afterTargetId ? "the next batch" : "all targets"} in ${rootDomain}`
    : pending.length === 1 ? pending[0].name || pending[0].locator : `${pending.length} targets`

  return <Modal open={domainMode || assets.length > 0} title="Authorize testing" onClose={() => { if (!busy) onClose() }}
    footer={<div className="flex w-full justify-end gap-2">
      <Button variant="secondary" disabled={busy} onClick={onClose}>Cancel</Button>
      <Button loading={busy} disabled={busy || !canConfirm} onClick={() => void confirm()}><ShieldCheck className="h-4 w-4" aria-hidden="true" />Authorize {label}</Button>
    </div>}>
    <div className="space-y-4">
      {domainMode || pending.length
        ? <p className="text-sm leading-6 text-gray-300">Confirm that you own or are authorized to test <strong className="font-medium text-white break-all">{label}</strong>. This allows active testing by ASM, Scans, and Hunts for each host and its linked web apps until you revoke it in Targets. {domainMode ? 'Includes targets outside this view. Review again for each batch of up to 500.' : 'Large lists are sent in batches of 500.'}</p>
        : <p className="text-sm text-gray-400">Everything selected is already authorized.</p>}
      {!domainMode && pending.length > 1 && <ul className="max-h-40 overflow-y-auto rounded-lg border border-gray-800 bg-gray-950/40 p-2 font-mono text-xs text-gray-300">
        {pending.map(asset => <li key={asset.id} className="truncate px-1 py-0.5">{asset.locator}</li>)}
      </ul>}
      {(domainMode || pending.length > 0) && <Field label="Approved by" hint="Recorded on the authorization receipt."><Input value={approvedBy} maxLength={120} onChange={event => setApprovedBy(event.target.value)} /></Field>}
    </div>
  </Modal>
}
