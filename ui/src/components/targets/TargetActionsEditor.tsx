'use client'

import {useEffect,useState,type ReactNode} from 'react'
import Link from '@/components/WorkspaceLink'
import {TerminalHuntStart, useWorkspaceIsManaged} from '@/components/hunt/TerminalHuntStart'
import {ListChecks, Plus, Pencil, Trash2, Terminal, Play} from 'lucide-react'
import {Button, Card, Field, Input, Modal, Select, Textarea} from '@/components/ui'
import {getTargetActions, saveTargetAction, deleteTargetAction, type TargetAction, type TargetActions} from '@/lib/targetActionsApi'
import {API_URL} from '@/lib/apiConfig'
import { useCan } from '@/lib/useSessionCapabilities'

export function TargetActionsEditor({targetId,refreshKey=0,pendingBadge,pendingReview}:{targetId:string
  /** Changes when the saved actions may have changed elsewhere on the page (an accepted proposal). */
  refreshKey?:number
  /** The card's pending-proposal badge and review block. */
  pendingBadge?:ReactNode; pendingReview?:ReactNode}) {
  const [saved,setSaved] = useState<TargetActions|null>(null)
  const managed = useWorkspaceIsManaged()
  const [error,setError] = useState('')
  const [open,setOpen] = useState(false)
  const canEdit = useCan('targets.edit')
  const [busy,setBusy] = useState(false)
  const [editing,setEditing] = useState<TargetAction|null>(null)
  const [name,setName] = useState('')
  const [instructions,setInstructions] = useState('')
  const [command,setCommand] = useState('')
  // Empty means the credential profile's saved port, or 22: only an explicit choice is saved.
  const [port,setPort] = useState('')
  const [mode,setMode] = useState<'ssh'|'capabilities'>('ssh')
  const [draft,setDraft] = useState('')
  // An SSH step's other settings (cwd, timeout_seconds, max_output_bytes, ...) are kept as saved;
  // the SSH form edits only the command and port.
  const [sshInput,setSshInput] = useState<Record<string,unknown>>({})
  const [parameters,setParameters] = useState('{}')
  const [capabilities,setCapabilities] = useState<string[]>([])
  useEffect(() => {
    const controller = new AbortController()
    getTargetActions(targetId,controller.signal).then(setSaved).catch(cause => {if (!controller.signal.aborted) setError(cause.message)})
    return () => controller.abort()
  },[targetId,refreshKey])
  async function edit(action?:TargetAction) {
    setError('');setBusy(true)
    try {
      const current = await getTargetActions(targetId);setSaved(current)
      // Edit what is saved now, not the copy shown before reloading: another writer (a Hunt) may
      // have changed it, and saving stale content under the fresh revision would overwrite that.
      const shownId = action?.id
      const latest = shownId ? current.actions.find(item => item.id === shownId) : undefined
      if (shownId && !latest) throw new Error('This action was deleted since the list was loaded.')
      action = latest
      setEditing(action || null);setName(action?.name || '');setInstructions(action?.instructions || '')
      setParameters(JSON.stringify(action?.parameters || {},null,2))
      const ssh = !action || (action.steps.length===1 && action.steps[0].capability==='ssh.exec' && !Object.keys(action.parameters).length)
      setMode(ssh ? 'ssh':'capabilities')
      setCommand(ssh && action ? String(action.steps[0].input.command || ''):'')
      setPort(ssh && action && action.steps[0].input.port !== undefined ? String(action.steps[0].input.port) : '')
      setSshInput(ssh && action ? {...action.steps[0].input} : {})
      setDraft(JSON.stringify(action?.steps || [{capability:'ports.discover',input:{profile:'top_100'}}],null,2))
      setOpen(true)
      const response = await fetch(`${API_URL}/hunts/contract`)
      if (response.ok) {
        const contract = await response.json()
        const manifest = contract.tool_calls || []
        if (Array.isArray(manifest)) setCapabilities(manifest.map((item:{name:string}|string)=>typeof item==='string'?item:item.name))
      }
    } catch(cause) {setError(cause instanceof Error ? cause.message:'Could not load saved actions')}
    finally {setBusy(false)}
  }
  async function save() {
    if (!saved) return
    setBusy(true);setError('')
    try {
      const {port:_previousPort, ...kept} = sshInput
      const next = mode==='ssh' ? [{capability:'ssh.exec',input:{...kept,command,...(port.trim()?{port:Number(port)}:{})}}] : JSON.parse(draft)
      const current = await saveTargetAction(targetId,saved.revision,{name,instructions,steps:next,parameters:mode==='ssh'?{}:JSON.parse(parameters)},editing?.id)
      setSaved(current);setOpen(false)
    } catch(cause) {setError(cause instanceof Error ? cause.message:'Could not save action')}
    finally {setBusy(false)}
  }
  async function remove(action:TargetAction) {
    if (!saved) return
    setBusy(true);setError('')
    try {setSaved(await deleteTargetAction(targetId,saved.revision,action.id))}
    catch(cause) {setError(cause instanceof Error ? cause.message:'Could not delete action')}
    finally {setBusy(false)}
  }
  function addCapability(capability:string) {
    try {setDraft(JSON.stringify([...JSON.parse(draft),{capability,input:{}}],null,2));setError('')}
    catch {setError('Correct the steps JSON before adding another capability.')}
  }
  return <Card className="mb-6 border-violet-500/20 bg-linear-to-br from-violet-500/5 via-gray-900 to-gray-900 p-5">
    <div className="flex flex-wrap items-start justify-between gap-4"><div className="flex gap-3"><div className="rounded-xl bg-violet-500/10 p-2.5 text-violet-300"><ListChecks className="h-5 w-5" aria-hidden="true" /></div><div><div className="flex flex-wrap items-center gap-2"><h2 className="font-semibold text-white">Saved Hunt actions</h2><span className="rounded-full bg-violet-500/10 px-2 py-0.5 text-xs text-violet-200">Operator-approved replayable checks</span>{pendingBadge}</div><p className="mt-1 text-sm text-gray-400">Reusable checks and commands. Hunt sees these when it starts; steps a Hunt proposes wait below until you accept them.</p></div></div>{canEdit && <Button variant="secondary" onClick={()=>void edit()} disabled={busy}><Plus className="h-4 w-4" />Add action</Button>}</div>
    {error && <p role="alert" className="mt-4 text-sm text-red-300">{error}</p>}
    {pendingReview}
    {saved?.actions.length ? <div className="mt-4 grid gap-3 md:grid-cols-2">{saved.actions.map(action=>{
      const counts = new Map<string, number>()
      for (const step of action.steps) counts.set(step.capability, (counts.get(step.capability) || 0) + 1)
      const groupedCaps = Array.from(counts.entries())
      return <div key={action.id} className="rounded-xl border border-gray-800 bg-gray-950/40 p-4">
        <div className="flex items-start justify-between gap-2"><h3 className="font-medium text-gray-100">{action.name}</h3><span className="text-xs text-gray-500">v{action.revision}</span></div>
        {action.trust === 'agent_unconfirmed' && <p data-testid="saved-action-unconfirmed" className="mt-2 rounded-md bg-amber-500/5 px-2 py-1 text-xs text-amber-200">Agent-written, unconfirmed: a Hunt saved this action and no operator confirmed it. Hunts treat it as advisory. Saving it here confirms its steps as yours.</p>}
        <p className="mt-2 line-clamp-2 text-sm text-gray-400">{action.instructions || 'Run these saved steps against this target.'}</p>
        <div className="mt-3 flex flex-wrap gap-1.5">{groupedCaps.map(([cap, count])=><code key={cap} className="rounded bg-violet-500/10 px-2 py-1 text-xs text-violet-200">{cap}{count > 1 ? ` ×${count}` : ''}</code>)}</div>
        {action.steps.length > 0 && (
          <details className="mt-2.5 text-xs text-gray-400">
            <summary className="cursor-pointer select-none text-gray-400 hover:text-gray-200">
              View {action.steps.length} step{action.steps.length === 1 ? '' : 's'}
            </summary>
            <ul className="mt-2 max-h-48 space-y-1 overflow-y-auto rounded-md border border-gray-800/80 bg-gray-950/70 p-2 font-mono text-[11px]">
              {action.steps.map((step, index) => {
                const inp = (step.input || {}) as Record<string, unknown>
                const detail = [
                  typeof inp.method === 'string' ? inp.method : '',
                  typeof inp.path === 'string' ? inp.path : (typeof inp.command === 'string' ? inp.command : (typeof inp.origin === 'string' ? inp.origin : '')),
                ].filter(Boolean).join(' ')
                return (
                  <li key={index} className="flex items-baseline gap-2 break-all text-gray-300">
                    <span className="shrink-0 text-violet-300">{step.capability}</span>
                    {detail && <span className="text-gray-400">{detail}</span>}
                  </li>
                )
              })}
            </ul>
          </details>
        )}
        <div className="mt-4 flex flex-wrap items-center gap-2">{managed ? <TerminalHuntStart targetId={targetId} actionId={action.id} /> : <Link href={`/hunt?target=${encodeURIComponent(targetId)}&objective=${encodeURIComponent('Run saved target action "'+action.name+'" ('+action.id+'). Read it using targets.actions.read and execute its steps through the Hunt capability runtime.')}`} className="inline-flex items-center gap-1.5 text-sm text-blue-300"><Play className="h-3.5 w-3.5" />Start Hunt</Link>}{canEdit && <><Button size="sm" variant="ghost" disabled={busy} onClick={()=>void edit(action)} aria-label={'Edit '+action.name}><Pencil className="h-3.5 w-3.5" /></Button><Button size="sm" variant="ghost" disabled={busy} onClick={()=>void remove(action)} aria-label={'Delete '+action.name}><Trash2 className="h-3.5 w-3.5" /></Button></>}</div>
      </div>
    })}</div> : <p className="mt-4 rounded-lg border border-dashed border-gray-700 p-4 text-sm text-gray-500">Save “Check router uptime”, “Discover TV ports”, or a repeatable API investigation.</p>}
    <Modal open={open} title={editing ? 'Edit saved action':'Create saved action'} size="xl" onClose={()=>{if (!busy) setOpen(false)}} footer={<div className="flex justify-end gap-2"><Button variant="secondary" disabled={busy} onClick={()=>setOpen(false)}>Cancel</Button><Button loading={busy} disabled={!saved || !name.trim() || (mode==='ssh' && !command.trim())} onClick={()=>void save()}>Save action</Button></div>}>
      <div className="space-y-4"><Field label="Action name"><Input value={name} maxLength={120} onChange={event=>setName(event.target.value)} placeholder="Check router uptime" /></Field><Field label="When and how to use it"><Textarea rows={3} value={instructions} maxLength={4000} onChange={event=>setInstructions(event.target.value)} placeholder="Explain the goal, success signal, and any follow-up checks." /></Field><div className="flex gap-2"><Button variant={mode==='ssh'?'secondary':'ghost'} onClick={()=>setMode('ssh')}><Terminal className="h-4 w-4" />SSH command</Button><Button variant={mode==='capabilities'?'secondary':'ghost'} onClick={()=>setMode('capabilities')}>Capability steps</Button></div>
        {mode==='ssh' ? <><Field label="Remote command"><Textarea mono rows={5} value={command} onChange={event=>setCommand(event.target.value)} placeholder="uptime && uname -a" /></Field><Field label="SSH port"><Input type="number" min={1} max={65535} value={port} placeholder="Profile / 22" onChange={event=>setPort(event.target.value)} /></Field><p className="text-xs text-gray-400">Uses the SSH identity selected for the Hunt. Store passwords and keys in Credentials.</p></> : <><Field label="Steps" hint="Each step names a canonical capability and its typed input. Hunt executes and records each call separately."><Textarea mono rows={12} value={draft} onChange={event=>setDraft(event.target.value)} /></Field>{capabilities.length>0 && <Field label="Available capability names"><Select value="" onChange={event=>addCapability(event.target.value)}><option value="">Add a capability…</option>{capabilities.map(item=><option key={item}>{item}</option>)}</Select></Field>}<Field label="Parameters (JSON)" hint={'Optional typed values, e.g. {"port":{"type":"integer","default":22}}. Reference a whole input value with {"$parameter":"port"}.'}><Textarea mono rows={4} value={parameters} onChange={event=>setParameters(event.target.value)} /></Field></>}
        {error && <p role="alert" className="text-sm text-red-300">{error}</p>}
      </div>
    </Modal>
  </Card>
}
