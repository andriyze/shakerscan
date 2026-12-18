'use client'

import { Suspense, useEffect, useMemo, useRef, useState } from 'react'
import { useRouter, useSearchParams } from 'next/navigation'
import Link from '@/components/WorkspaceLink'
import { Compass, Plus } from 'lucide-react'
import {
  authorizeTarget,
  getTarget,
  getTargetAuthorization,
} from '@/lib/api'
import {
  listCredentialProfiles,
  type CredentialPrincipalSlot,
  type CredentialProfile,
} from '@/lib/credentialApi'
import { defaultHuntCredentialIds } from '@/lib/credentialDefaults'
import {
  getHuntV2,
  startHuntV2Native,
  type HuntBudgetProfile,
  type HuntTargetKind,
  type HuntV2,
} from '@/lib/huntV2'
import {
  HUNT_BUDGET_DIMENSIONS,
  HUNT_BUDGET_PROFILES,
  type HuntZeroableBudgetDimension,
} from '@/lib/huntContract.generated'
import { Button, Card, Combobox, EmptyState, Field, Select, Textarea, useToast } from '@/components/ui'
import { credentialOptions, targetOptions, targetSearchNote } from '@/lib/pickerOptions'
import { targetSearchProvesEmpty } from '@/lib/targetSearchModel.mjs'
import { RequestCollectionPicker } from '@/components/RequestCollectionPicker'
import { ExecutionLocationField } from '@/components/ExecutionLocationField'
import { managedTargetAuthorizationIsAutomatic } from '@/lib/workspaceCapabilities'
import { HuntHistoryList } from '@/components/hunt/HuntHistoryList'
import { HuntRunView } from '@/components/hunt/HuntRunView'
import { TerminalHuntStart, useWorkspaceIsManaged } from '@/components/hunt/TerminalHuntStart'
import { CopyButton } from '@/components/CopyButton'
import { MAX_SEED_ADVISORIES, huntDeepLink, huntKindForTargetDetail, parseSeedAdvisoryInput, seededHuntLaunchCommand, seededHuntStartCommand } from '@/lib/huntRunModel.mjs'
import { cleanTargetLocator, huntTargetTitle } from '@/lib/huntListModel.mjs'
import { getTargetAsset, type TargetAsset } from '@/lib/targetAssetApi'
import { useTargetSearch } from '@/lib/useTargetSearch'
import { TargetSkillEditor } from '@/components/targets/TargetSkillEditor'

type TargetChoice = {
  id: string
  sourceKind: 'web' | 'network' | 'device'
  label: string
  detail: string
  authorized?: boolean
}

const CREDENTIAL_SLOT_LABELS: Record<CredentialPrincipalSlot, string> = {
  primary: 'Primary identity',
  secondary: 'Secondary identity',
  service: 'Service identity',
  ssh: 'SSH identity',
}

function splitIds(value: string): string[] {
  return Array.from(new Set(value.split(/[\s,]+/).map((item) => item.trim()).filter(Boolean)))
}

function positiveInteger(value: string): number | undefined {
  if (!value.trim()) return undefined
  if (!/^\d+$/.test(value.trim())) return undefined
  const parsed = Number(value)
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : undefined
}

/** A Hunt launches against an active web origin or host; other inventory rows are not choices. */
function isHuntLaunchTarget(target: TargetAsset): boolean {
  return target.is_active && /^(https?|host):\/\//i.test(target.url)
}

const ZEROABLE_BUDGETS = HUNT_BUDGET_DIMENSIONS.filter((item) => item.zeroable)
const DEFAULT_HUNT_OBJECTIVE = 'Find exploitable vulnerabilities and record evidence-backed candidates.'

function HuntContent() {
  const searchParams = useSearchParams()
  const router = useRouter()
  const toast = useToast()
  const [authorizedTargetId, setAuthorizedTargetId] = useState<string | null>(null)
  const [authorizationLoading, setAuthorizationLoading] = useState(false)
  const [authorizationError, setAuthorizationError] = useState<string | null>(null)
  const [authorizationRetry, setAuthorizationRetry] = useState(0)
  const [targetId, setTargetId] = useState('')
  const [webTargetKind, setWebTargetKind] = useState<Exclude<HuntTargetKind, 'device'>>('web')
  const [objective, setObjective] = useState(DEFAULT_HUNT_OBJECTIVE)
  const [budget, setBudget] = useState<HuntBudgetProfile>('balanced')
  const [maxDurationSeconds, setMaxDurationSeconds] = useState('')
  const [maxHttpRequests, setMaxHttpRequests] = useState('')
  const [zeroableBudgets, setZeroableBudgets] = useState<
    Partial<Record<HuntZeroableBudgetDimension, string>>
  >({})
  const [activeTesting, setActiveTesting] = useState(false)
  const [networkDiscovery, setNetworkDiscovery] = useState(false)
  const [allowStateChanging, setAllowStateChanging] = useState(false)
  const [allowOobInteractions, setAllowOobInteractions] = useState(false)
  const [trafficAttributionMode, setTrafficAttributionMode] = useState<'default' | 'on' | 'off'>('default')
  const [executionLocation, setExecutionLocation] = useState('')
  const [authorizationConfirmed, setAuthorizationConfirmed] = useState(false)
  const [scopeReceipt, setScopeReceipt] = useState('')
  const [approvalReceipt, setApprovalReceipt] = useState('')
  const [capabilityIds, setCapabilityIds] = useState('')
  const [seedAdvisoriesInput, setSeedAdvisoriesInput] = useState('')
  const [seedFindingIds, setSeedFindingIds] = useState<string[]>([])
  const [requestCollectionIds, setRequestCollectionIds] = useState<string[]>([])
  const [credentialProfiles, setCredentialProfiles] = useState<CredentialProfile[]>([])
  const [credentialIds, setCredentialIds] = useState<Record<CredentialPrincipalSlot, string>>({
    primary: '',
    secondary: '',
    service: '',
    ssh: '',
  })
  const [credentialsLoading, setCredentialsLoading] = useState(false)
  const [credentialError, setCredentialError] = useState<string | null>(null)
  const runId = searchParams.get('run')
  const [loadedHunt, setHunt] = useState<HuntV2 | null>(null)
  const createdRun = useRef<string | null>(null)
  const hunt = runId && loadedHunt?.hunt_id.toLowerCase() === runId.toLowerCase() ? loadedHunt : null
  const [runError, setRunError] = useState<{ id: string; message: string } | null>(null)
  // The launcher opens from New Hunt, or straight away when a target was preselected by a link.
  const [launcherOpen, setLauncherOpen] = useState(() => Boolean(searchParams.get('target') && !searchParams.get('run')))
  // A managed (Enterprise) workspace starts Hunts from the terminal: no browser launcher.
  const managed = useWorkspaceIsManaged()
  const [starting, setStarting] = useState(false)
  const pendingStart = useRef<{ request: string, id: string } | null>(null)
  const [error, setError] = useState<string | null>(null)

  // Link parameters preselect the launcher's target, objective, and seeded CVEs/findings. Only a
  // change of those parameters is a new link: the history list writes its sort, status, page and
  // search into the URL, which must neither wipe what the operator typed nor reopen a closed
  // launcher. A new link clears the previous link's seeds so another target's seeds never leak.
  const deepLink = useMemo(() => huntDeepLink(searchParams), [searchParams])
  useEffect(() => {
    if (deepLink.targetId) setTargetId(deepLink.targetId)
    if (deepLink.openLauncher) setLauncherOpen(true)
    setSeedAdvisoriesInput(deepLink.advisories.join(', '))
    setSeedFindingIds(deepLink.findings)
    if (deepLink.objective) {
      setObjective(deepLink.objective)
    } else if (deepLink.advisories.length > 0) {
      const list = deepLink.advisories.join(', ')
      setObjective(`Verify whether seeded advisory ${list} applies to this target with evidence, running bundled checks where available and recording confirmed findings or refutations.`)
    } else {
      setObjective(DEFAULT_HUNT_OBJECTIVE)
    }
    // deepLink.key stands for the deep-link parameters; nothing else in the URL re-runs this.
  }, [deepLink.key])

  // A managed workspace starts a seeded link's Hunt from the terminal. `hunt start` needs the
  // target's kind, so the target is read first; without a known kind no command is offered.
  const [managedTargetKind, setManagedTargetKind] = useState<{ id: string; kind: string | null } | null>(null)
  const seededLinkTargetId = managed && !searchParams.get('run') && (deepLink.advisories.length > 0 || deepLink.findings.length > 0)
    ? deepLink.targetId
    : ''
  useEffect(() => {
    if (!seededLinkTargetId || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seededLinkTargetId)) return
    const controller = new AbortController()
    getTargetAsset(seededLinkTargetId, controller.signal)
      .then((detail) => setManagedTargetKind({ id: seededLinkTargetId, kind: huntKindForTargetDetail(detail, seededLinkTargetId) }))
      .catch(() => { if (!controller.signal.aborted) setManagedTargetKind({ id: seededLinkTargetId, kind: null }) })
    return () => controller.abort()
  }, [seededLinkTargetId])
  const managedSeededCommand = seededLinkTargetId && managedTargetKind?.id === seededLinkTargetId
    ? seededHuntLaunchCommand({
      targetId: seededLinkTargetId,
      targetKind: managedTargetKind.kind,
      seedAdvisoryIds: parseSeedAdvisoryInput(seedAdvisoriesInput).valid,
      seedFindingIds,
    })
    : null

  useEffect(() => {
    setRunError(null)
    if (!runId) { setHunt(null); return }
    if (createdRun.current === runId) {
      createdRun.current = null
      return
    }
    createdRun.current = null
    let cancelled = false
    getHuntV2(runId)
      .then((run) => {
        if (cancelled) return
        if (run.hunt_id?.toLowerCase() !== runId.toLowerCase()) {
          throw new Error('The response did not match the requested run.')
        }
        setHunt(run)
        setTargetId(run.target_id)
      })
      .catch((cause) => {
        if (!cancelled) {
          setHunt(null)
          setRunError({ id: runId, message: cause instanceof Error ? cause.message : 'Failed to load Hunt' })
        }
      })
    return () => { cancelled = true }
  }, [runId])

  // The launcher searches the inventory on the server (one bounded page per query) instead of
  // loading every target; a preselected target is read on its own.
  const launcherSearchOpen = launcherOpen && !managed && !searchParams.get('run')
  const targetSearch = useTargetSearch({
    selectedIds: [targetId],
    includeServices: true,
    enabled: launcherSearchOpen,
    accept: isHuntLaunchTarget,
  })
  const assets = useMemo(
    () => targetSearch.assets.filter(isHuntLaunchTarget),
    [targetSearch.assets],
  )
  const loading = launcherSearchOpen && !targetSearch.ready
  const choices = useMemo<TargetChoice[]>(() => assets.map((target) => ({
      id: target.id,
      sourceKind: target.connected_device ? 'device' : target.url.startsWith('host://') ? 'network' : 'web',
      label: target.name || target.url,
      detail: target.url,
    })), [assets])
  const selectedChoice = choices.find((choice) => choice.id === targetId)
  // Opening a run also selects its target, but the launcher is not on screen then. Its target
  // authorization and credential reads are launcher state: issuing them on a run page cost two
  // calls the run view never used, and a viewer role is refused both.
  const launcherVisible = launcherOpen && !managed && !hunt && !searchParams.get('run')
  const launcherChoice = launcherVisible ? selectedChoice : undefined
  // The run detail carries no target name. Inactive targets are not launch choices, so read those directly.
  const [runTargetRecord, setRunTargetRecord] = useState<{ id: string; name?: string; url?: string } | null>(null)
  const runTargetId = hunt?.target_id
  const runTargetKnown = Boolean(runTargetId && targetSearch.byId(runTargetId))
  useEffect(() => {
    if (!runTargetId || runTargetKnown) return
    let cancelled = false
    getTarget(runTargetId).then((target) => { if (!cancelled) setRunTargetRecord({ id: target.id, name: target.name, url: target.url }) }).catch(() => undefined)
    return () => { cancelled = true }
  }, [runTargetId, runTargetKnown])
  const runTarget = hunt ? (() => {
    const known = targetSearch.byId(hunt.target_id) || (runTargetRecord?.id === hunt.target_id ? runTargetRecord : undefined)
    const named = { target_name: hunt.target_name || known?.name, target_url: hunt.target_url || known?.url, target_id: hunt.target_id }
    return { title: huntTargetTitle(named), locator: cleanTargetLocator(named.target_url) }
  })() : null
  const targetOptionList = useMemo(() => targetOptions(assets), [assets])
  const targetKind: HuntTargetKind = selectedChoice?.sourceKind === 'device'
    ? 'device'
    : selectedChoice?.sourceKind === 'network' ? 'network' : webTargetKind

  useEffect(() => {
    let cancelled = false
    setAuthorizedTargetId(null)
    setAuthorizationConfirmed(false)
    setApprovalReceipt('')
    setScopeReceipt('')
    setAuthorizationError(null)
    setAuthorizationLoading(Boolean(launcherChoice))
    if (launcherChoice) getTargetAuthorization(launcherChoice.id)
      .then(authorization => { if (!cancelled && authorization?.standing) setAuthorizedTargetId(launcherChoice.id) })
      .catch(cause => { if (!cancelled) setAuthorizationError(cause instanceof Error ? cause.message : 'Failed to read target authorization') })
      .finally(() => { if (!cancelled) setAuthorizationLoading(false) })
    return () => {cancelled = true}
  }, [launcherChoice?.id, authorizationRetry])

  useEffect(() => {
    let cancelled = false
    setCredentialIds({ primary: '', secondary: '', service: '', ssh: '' })
    setCredentialProfiles([])
    setCredentialError(null)
    if (!launcherChoice) return () => { cancelled = true }
    setCredentialsLoading(true)
    listCredentialProfiles({
      target_kind: targetKind,
      target_id: launcherChoice.id,
    })
      .then(({ profiles }) => {
        if (!cancelled) {
          const usable = profiles.filter((profile) => profile.execution_compatible)
          setCredentialProfiles(usable)
          // A new Hunt starts with the target's credentials (its own before shared ones) in each
          // slot; the operator can clear any of them before starting.
          setCredentialIds(defaultHuntCredentialIds(usable))
        }
      })
      .catch((cause) => {
        if (!cancelled) {
          setCredentialProfiles([])
          setCredentialError(cause instanceof Error ? cause.message : 'Failed to load credential profiles')
        }
      })
      .finally(() => { if (!cancelled) setCredentialsLoading(false) })
    return () => { cancelled = true }
  }, [launcherChoice?.id, targetKind])

  const selectedCredentialCount = Object.values(credentialIds).filter(Boolean).length
  const privileged = activeTesting || networkDiscovery || allowStateChanging || allowOobInteractions || selectedCredentialCount > 0
  // Revalidated server-side at submission and before worker decryption.
  const automaticAuthorization = targetKind !== 'device' && managedTargetAuthorizationIsAutomatic()
  const standingAuthorized = Boolean(selectedChoice && authorizedTargetId === selectedChoice.id)
    || automaticAuthorization
  const effectiveAuthorization = authorizationConfirmed || standingAuthorized
  const startBlockedReason = !targetId
    ? 'Choose a target to continue.'
    : !objective.trim()
      ? 'Describe what the Hunt should investigate.'
      : credentialsLoading
        ? 'Loading this target’s saved identities…'
        : privileged && !automaticAuthorization && authorizationLoading
          ? 'Checking this target’s saved authorization…'
          : privileged && !automaticAuthorization && authorizationError
            ? 'Target authorization could not be read. Retry before starting.'
            : privileged && !effectiveAuthorization
              ? 'Confirm that you are authorized to use the selected capabilities.'
              : null
  const visibleCredentialSlots: CredentialPrincipalSlot[] = ['primary', 'secondary', 'service', 'ssh']

  async function start() {
    if (!targetId || !selectedChoice) return
    setStarting(true)
    setError(null)
    try {
      if (privileged && !effectiveAuthorization) {
        throw new Error('Confirm that you own or are authorized to test this target.')
      }

      const duration = positiveInteger(maxDurationSeconds)
      const requests = positiveInteger(maxHttpRequests)
      if (maxDurationSeconds.trim() && duration === undefined) {
        throw new Error('Maximum duration must be a positive whole number.')
      }
      if (maxHttpRequests.trim() && requests === undefined) {
        throw new Error('Maximum HTTP requests must be a positive whole number.')
      }
      const budgets: Record<string, number> = {
        ...(duration ? { max_duration_seconds: duration } : {}),
        ...(requests ? { max_http_requests: requests } : {}),
      }
      for (const definition of ZEROABLE_BUDGETS) {
        const raw = zeroableBudgets[definition.name]
        if (!raw?.trim()) continue
        if (!/^\d+$/.test(raw.trim())) {
          throw new Error(`${definition.label} must be zero or a positive whole number.`)
        }
        const parsed = Number(raw)
        if (!Number.isSafeInteger(parsed) || parsed > HUNT_BUDGET_PROFILES[budget][definition.name]) {
          throw new Error(`${definition.label} exceeds the ${budget} profile ceiling.`)
        }
        budgets[definition.name] = parsed
      }
      const credentialRefs: Record<string, string> = {
        ...(credentialIds.primary
          ? { primary_credential_profile_id: credentialIds.primary }
          : {}),
        ...(credentialIds.secondary
          ? { secondary_credential_profile_id: credentialIds.secondary }
          : {}),
        ...(credentialIds.service
          ? { service_credential_profile_id: credentialIds.service }
          : {}),
        ...(credentialIds.ssh
          ? { ssh_credential_profile_id: credentialIds.ssh }
          : {}),
      }
      // Reuse the current standing authorization. The ownership confirmation records it once;
      // the server resolves and revalidates it for every Hunt, including selected identities.
      if (privileged && !automaticAuthorization && !approvalReceipt.trim()) {
        let authorization = await getTargetAuthorization(selectedChoice.id)
        if (!authorization?.standing) {
          if (!authorizationConfirmed) {
            setAuthorizedTargetId(null)
            throw new Error('This target’s authorization changed. Confirm authorization again before starting.')
          }
          authorization = await authorizeTarget(selectedChoice.id, 'interactive-ui')
        }
        if (!authorization?.standing || !authorization.approval_receipt_id) {
          throw new Error('Target authorization could not be saved. Try again before starting.')
        }
        setAuthorizedTargetId(selectedChoice.id)
      }
      const parsedSeeds = parseSeedAdvisoryInput(seedAdvisoriesInput)
      if (parsedSeeds.invalid.length > 0) {
        throw new Error(`Invalid CVE identifier: ${parsedSeeds.invalid.join(', ')}`)
      }
      if (parsedSeeds.valid.length > MAX_SEED_ADVISORIES) {
        throw new Error(`At most ${MAX_SEED_ADVISORIES} seeded advisories may be provided per Hunt.`)
      }
      const request = {
        targetId,
        targetKind,
        goal: objective.trim(),
        budgetProfile: budget,
        budgets,
        policy: {
          activeTesting,
          allowStateChangingHttp: allowStateChanging,
          networkDiscovery,
          allowOobInteractions,
          trafficAttribution: trafficAttributionMode === 'default' ? undefined : trafficAttributionMode === 'on',
          authorizationConfirmed: effectiveAuthorization,
          approvalReceiptId: approvalReceipt.trim() || undefined,
          scopeReceiptId: scopeReceipt.trim() || undefined,
        },
        credentialRefs,
        capabilities: splitIds(capabilityIds),
        requestCollectionIds,
        seedAdvisoryIds: parsedSeeds.valid,
        seedFindingIds,
        executionLocation: executionLocation || undefined,
      }
      const key = JSON.stringify(request)
      if (pendingStart.current?.request !== key && typeof globalThis.crypto?.randomUUID === 'function') {
        pendingStart.current = { request: key, id: crypto.randomUUID() }
      }
      const created = await startHuntV2Native({
        ...request, handoffId: pendingStart.current?.request === key ? pendingStart.current.id : undefined,
      })
      pendingStart.current = null
      createdRun.current = created.hunt_id
      setHunt(created)
      router.push(`/hunt?target=${encodeURIComponent(created.target_id)}&run=${encodeURIComponent(created.hunt_id)}`)
      toast.success('Hunt session opened')
    } catch (cause) {
      const message = cause instanceof Error ? cause.message : 'Failed to start Hunt'
      setError(message)
      toast.error(message)
    } finally {
      setStarting(false)
    }
  }

  return (
    <div className="mx-auto min-w-0 w-full max-w-6xl space-y-6 overflow-x-hidden">
      {!hunt && !searchParams.get('run') && (
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="rounded-lg bg-violet-500/10 p-2 text-violet-300"><Compass className="h-6 w-6" /></div>
            <div>
              <h1 className="text-2xl font-semibold text-white">Hunts</h1>
              <p className="mt-1 max-w-2xl text-sm text-gray-400">
                Evidence-driven sessions your coding agent drives for web, API, network and device targets. The agent proposes each permitted capability call; the runtime executes and proves it.
              </p>
            </div>
          </div>
          {managed ? <TerminalHuntStart className="self-center" targetId={searchParams.get('target') || searchParams.get('target_id')} /> : !launcherOpen && <Button onClick={() => setLauncherOpen(true)}><Plus className="h-4 w-4" aria-hidden="true" />New Hunt</Button>}
        </div>
      )}

      {!hunt && runId ? (
        runError?.id === runId ? (
          <Card className="space-y-2 p-4">
            <p role="alert" className="text-sm text-red-300">Could not open this Hunt. {runError.message}</p>
            <Link href="/hunt" className="text-sm text-blue-300 underline">Back to Hunts</Link>
          </Card>
        ) : <p role="status" className="text-sm text-gray-400">Loading Hunt…</p>
      ) : !hunt ? (
        <>
          {managedSeededCommand && (
            <Card className="p-4" data-testid="managed-seeded-hunt-command">
              <p className="text-xs font-medium text-gray-300">Launch this seeded Hunt from your terminal:</p>
              <div className="mt-2 flex items-center gap-2">
                <code className="min-w-0 flex-1 overflow-x-auto whitespace-nowrap rounded-sm bg-black/50 px-2.5 py-1.5 font-mono text-xs text-gray-200">{managedSeededCommand}</code>
                <CopyButton text={managedSeededCommand} label="Copy seeded Hunt CLI command" />
              </div>
            </Card>
          )}
          {launcherOpen && !managed && <Card className="space-y-5 p-5">
          <div className="flex items-center justify-between gap-3">
            <h2 className="font-medium text-white">New Hunt</h2>
            <Button size="sm" variant="ghost" onClick={() => setLauncherOpen(false)}>Close</Button>
          </div>
          {loading ? <p className="text-sm text-gray-400">Loading targets…</p> : targetSearchProvesEmpty({ ...targetSearch, assets: choices }) ? (
            <EmptyState message="No targets available" hint="Add a hostname, IP address, or application target first." />
          ) : (
            <>
              <Field label="Target">
                <Combobox value={targetId} onChange={setTargetId} options={targetOptionList}
                  onQueryChange={targetSearch.setQuery} loading={targetSearch.loading} optionsQuery={targetSearch.answeredQuery}
                  footerNote={targetSearchNote(targetSearch)}
                  placeholder="Choose a target" searchPlaceholder="Search targets by name, host or environment…" />
              </Field>

              {selectedChoice?.sourceKind === 'web' && (
                <Field label="Hunt target kind">
                  <Select
                    value={webTargetKind}
                    onChange={(event) => setWebTargetKind(event.target.value as typeof webTargetKind)}
                  >
                    <option value="web">Web application</option>
                    <option value="api">API</option>
                    <option value="network">Network scope</option>
                  </Select>
                </Field>
              )}

              <Field label="Objective">
                <Textarea rows={4} value={objective} onChange={(event) => setObjective(event.target.value)} />
              </Field>

              <Field
                label="Seeded advisories (CVEs, optional)"
                hint="Comma- or space-separated CVE IDs (e.g. CVE-2025-55182). Opens the Hunt briefing and lead board with bundled checks and threat-intel context."
              >
                <input
                  aria-label="Seeded advisories"
                  value={seedAdvisoriesInput}
                  onChange={(event) => setSeedAdvisoriesInput(event.target.value)}
                  placeholder="CVE-2025-55182"
                  className="w-full rounded-lg border border-gray-700 bg-gray-950 px-3 py-2 text-sm text-white"
                />
              </Field>

              {seedFindingIds.length > 0 && (
                <div className="flex flex-wrap items-center gap-2 text-xs text-gray-300" data-testid="seeded-findings-strip">
                  <span className="text-gray-400">Seeded findings:</span>
                  {seedFindingIds.map((fid) => (
                    <span key={fid} className="inline-flex items-center gap-1 rounded-sm bg-gray-800 px-2 py-0.5 font-mono text-gray-200">
                      {fid}
                      <button
                        type="button"
                        aria-label={`Remove seeded finding ${fid}`}
                        onClick={() => setSeedFindingIds((current) => current.filter((item) => item !== fid))}
                        className="ml-1 text-gray-400 hover:text-white"
                      >×</button>
                    </span>
                  ))}
                </div>
              )}

              {selectedChoice && <TargetSkillEditor key={selectedChoice.id} targetId={selectedChoice.id} targetName={selectedChoice.label} />}
              {selectedChoice && <p className="text-xs leading-5 text-gray-400">
                Starting here saves the target instructions in the Hunt. Review scope and permissions separately.
                Suggested methodologies are optional. A suggestion or selection alone does not establish use.
              </p>}

              <Field label="Budget profile">
                <Select value={budget} onChange={(event) => setBudget(event.target.value as HuntBudgetProfile)}>
                  <option value="fast">Fast</option>
                  <option value="balanced">Balanced</option>
                  <option value="thorough">Thorough</option>
                </Select>
              </Field>

              <div className="space-y-3 rounded-lg border border-gray-800 bg-gray-950 p-4">
                <div>
                  <h2 className="text-sm font-medium text-white">Runtime authority</h2>
                  <p className="mt-1 text-xs text-gray-500">
                    These controls are persisted and enforced independently of the AI planner.
                  </p>
                </div>
                <label className="flex items-start gap-3 text-sm text-gray-300">
                  <input
                    className="mt-1"
                    type="checkbox"
                    checked={activeTesting}
                    onChange={(event) => {
                      setActiveTesting(event.target.checked)
                      if (!event.target.checked) {
                        setNetworkDiscovery(false)
                        setAllowStateChanging(false)
                        setAllowOobInteractions(false)
                        setRequestCollectionIds([])
                      }
                    }}
                  />
                  <span>Allow bounded active testing</span>
                </label>
                <label className="flex items-start gap-3 text-sm text-gray-300">
                  <input
                    className="mt-1"
                    type="checkbox"
                    checked={networkDiscovery}
                    onChange={(event) => { setNetworkDiscovery(event.target.checked); if (event.target.checked) setActiveTesting(true) }}
                  />
                  <span>Allow TCP service discovery and fingerprinting</span>
                </label>
                <label className="flex items-start gap-3 text-sm text-gray-300">
                  <input
                    className="mt-1"
                    type="checkbox"
                    checked={allowStateChanging}
                    onChange={(event) => {
                      setAllowStateChanging(event.target.checked)
                      if (event.target.checked) setActiveTesting(true)
                      if (!event.target.checked) setRequestCollectionIds([])
                    }}
                  />
                  <span>Allow explicitly selected state-changing HTTP requests</span>
                </label>
                <label className="flex items-start gap-3 text-sm text-gray-300">
                  <input
                    className="mt-1"
                    type="checkbox"
                    checked={allowOobInteractions}
                    onChange={(event) => { setAllowOobInteractions(event.target.checked); if (event.target.checked) setActiveTesting(true) }}
                  />
                  <span>Allow bounded out-of-band callbacks when a registered verifier requires them</span>
                </label>
                <label className="block text-sm text-gray-300">
                  Traffic headers &amp; stealth mode
                  <select
                    aria-label="Hunt traffic headers and stealth mode"
                    value={trafficAttributionMode}
                    onChange={(event) => setTrafficAttributionMode(event.target.value as 'default' | 'on' | 'off')}
                    className="mt-1 w-full rounded-lg border border-gray-700 bg-gray-950 px-3 py-2 text-sm text-white"
                  >
                    <option value="default">Instance default (from Settings)</option>
                    <option value="on">Identified — send X-ShakerScan-Run header</option>
                    <option value="off">Stealth — omit X-ShakerScan-* headers and use browser headers</option>
                  </select>
                  <span className="mt-1 block text-xs text-gray-500">
                    Stealth mode omits X-ShakerScan-* headers, uses standard browser User-Agent/Accept headers, and neutralizes scanner probe names.
                  </span>
                </label>
                <ExecutionLocationField
                  value={executionLocation}
                  onChange={setExecutionLocation}
                  ariaLabel="Hunt execution location (Network Agent)"
                />
                {privileged && !standingAuthorized && !authorizationLoading && !authorizationError && (
                  <label className="flex items-start gap-3 rounded-lg border border-amber-800/70 bg-amber-950/20 p-3 text-sm text-amber-100">
                    <input
                      className="mt-1"
                      type="checkbox"
                      checked={authorizationConfirmed}
                      onChange={(event) => setAuthorizationConfirmed(event.target.checked)}
                    />
                    <span>I own or have explicit authorization to test this target with the selected capabilities.
                      <span className="mt-1 block text-xs text-gray-400">Saved once when you start. Future Hunts and scans reuse this authorization until you revoke it.</span>
                    </span>
                  </label>
                )}
                {standingAuthorized && <p role="status" className="text-xs text-emerald-300">Testing is authorized for this target. Hunts and scans reuse its saved authorization.</p>}
                {!automaticAuthorization && authorizationError && <div role="alert" className="space-y-2 text-sm text-red-300">
                  <p>{authorizationError}</p>
                  <Button variant="secondary" size="sm" onClick={() => setAuthorizationRetry(value => value + 1)}>Retry authorization check</Button>
                </div>}
              </div>

              <div className="space-y-4 rounded-lg border border-gray-800 bg-gray-950 p-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <h2 className="text-sm font-medium text-white">Bound credential profiles</h2>
                    <p className="mt-1 text-xs text-gray-500">
                      Select encrypted identities this target owns or that are shared with it. The planner receives only profile metadata.
                    </p>
                  </div>
                  <Link href="/credentials" className="text-xs text-blue-300 hover:text-blue-200">
                    Manage credentials
                  </Link>
                </div>
                {credentialsLoading ? (
                  <p className="text-xs text-gray-500">Loading credential profiles…</p>
                ) : (
                  <div className="grid gap-4 md:grid-cols-2">
                    {visibleCredentialSlots.map((slot) => {
                      const candidates = credentialProfiles.filter((profile) => profile.principal_slot === slot)
                      return (
                        <Field key={slot} label={`${CREDENTIAL_SLOT_LABELS[slot]} (optional)`}>
                          <Combobox
                            value={credentialIds[slot]}
                            onChange={(value) => setCredentialIds((current) => ({ ...current, [slot]: value }))}
                            options={credentialOptions(candidates)}
                            noneLabel={slot === 'ssh' ? 'No SSH identity' : `No ${slot} identity`}
                            searchPlaceholder="Search credentials…"
                            emptyMessage={candidates.length ? 'No matching credentials' : 'No credentials in this slot for this target'}
                          />
                        </Field>
                      )
                    })}
                  </div>
                )}
                {credentialError && <p className="text-xs text-amber-300">{credentialError}</p>}
                <p className="text-xs text-gray-500">
                  This target&apos;s credentials start selected; clear any you do not want. Saved target authorization covers the identities you select. HTTP, untrusted HTTPS, and SSH are supported. Remote SSH commands use the target&apos;s saved SSH permission.
                </p>
              </div>

              {(
                <RequestCollectionPicker
                  targetId={selectedChoice?.id}
                  targetKind={targetKind === 'network' ? 'web' : targetKind}
                  selectedIds={requestCollectionIds}
                  onChange={setRequestCollectionIds}
                  allowConfirmedActive={activeTesting && allowStateChanging}
                />
              )}

              <details className="rounded-lg border border-gray-800 bg-gray-950 p-4">
                <summary className="cursor-pointer text-sm font-medium text-white">Advanced: limits, scope receipt and capability allowlist</summary>
                <div className="mt-4 space-y-4">
                <div className="grid gap-4 md:grid-cols-2">
                  <label className="text-sm text-gray-300">
                    Optional maximum duration (seconds)
                    <input
                      type="number"
                      min="1"
                      value={maxDurationSeconds}
                      onChange={(event) => setMaxDurationSeconds(event.target.value)}
                      className="mt-1 w-full rounded-lg border border-gray-700 bg-gray-950 px-3 py-2 text-white"
                    />
                  </label>
                  <label className="text-sm text-gray-300">
                    Optional maximum HTTP requests
                    <input
                      type="number"
                      min="1"
                      value={maxHttpRequests}
                      onChange={(event) => setMaxHttpRequests(event.target.value)}
                      className="mt-1 w-full rounded-lg border border-gray-700 bg-gray-950 px-3 py-2 text-white"
                    />
                  </label>
                </div>
                <details className="rounded-lg border border-gray-800 bg-gray-950 p-4">
                  <summary className="cursor-pointer text-sm font-medium text-white">
                    Optional hard ceilings (zero disables a dimension)
                  </summary>
                  <div className="mt-4 grid gap-4 md:grid-cols-2">
                    {ZEROABLE_BUDGETS.map((definition) => (
                      <label key={definition.name} className="text-sm text-gray-300">
                        {definition.label}
                        <input
                          type="number"
                          min="0"
                          max={HUNT_BUDGET_PROFILES[budget][definition.name]}
                          value={zeroableBudgets[definition.name] ?? ''}
                          onChange={(event) => setZeroableBudgets((current) => ({
                            ...current,
                            [definition.name]: event.target.value,
                          }))}
                          placeholder={`Profile ceiling: ${HUNT_BUDGET_PROFILES[budget][definition.name]}`}
                          className="mt-1 w-full rounded-lg border border-gray-700 bg-gray-950 px-3 py-2 text-white"
                        />
                      </label>
                    ))}
                  </div>
                </details>
                <div className="grid gap-4 md:grid-cols-2">
                  <label className="text-sm text-gray-300">
                    Approval receipt ID (optional override)
                    <input
                      value={approvalReceipt}
                      onChange={(event) => setApprovalReceipt(event.target.value)}
                      className="mt-1 w-full rounded-lg border border-gray-700 bg-gray-950 px-3 py-2 text-white"
                    />
                  </label>
                  <label className="text-sm text-gray-300">
                    Scope receipt ID (optional)
                    <input
                      value={scopeReceipt}
                      onChange={(event) => setScopeReceipt(event.target.value)}
                      className="mt-1 w-full rounded-lg border border-gray-700 bg-gray-950 px-3 py-2 text-white"
                    />
                  </label>
                </div>
                <Field
                  label="Capability allowlist (optional)"
                  hint="Leave empty for the server-defined capabilities allowed by this target and policy."
                >
                  <input
                    value={capabilityIds}
                    onChange={(event) => setCapabilityIds(event.target.value)}
                    placeholder="web.probe, web.crawl, templates.scan"
                    className="w-full rounded-lg border border-gray-700 bg-gray-950 px-3 py-2 text-sm text-white"
                  />
                </Field>
                </div>
              </details>

              {selectedChoice && (() => {
                const cliCommand = seededHuntStartCommand({
                  targetId: selectedChoice.id,
                  targetKind,
                  budgetProfile: budget,
                  seedAdvisoryIds: parseSeedAdvisoryInput(seedAdvisoriesInput).valid,
                  seedFindingIds,
                  activeTesting,
                  networkDiscovery,
                  allowStateChangingHttp: allowStateChanging,
                  allowOobInteractions,
                })
                return (
                  <div className="rounded-lg border border-gray-800 bg-gray-950 p-3" data-testid="hunt-cli-builder">
                    <p className="text-xs text-gray-400">Or launch this seeded Hunt from your terminal:</p>
                    <div className="mt-1.5 flex items-center gap-2">
                      <code className="min-w-0 flex-1 overflow-x-auto whitespace-nowrap rounded-sm bg-black/50 px-2.5 py-1.5 font-mono text-xs text-gray-200">{cliCommand}</code>
                      <CopyButton text={cliCommand} label="Copy Hunt CLI command" />
                    </div>
                  </div>
                )
              })()}

              {error && (
                <p role="alert" className="rounded-lg border border-red-800 bg-red-950/30 p-3 text-sm text-red-300">
                  {error}
                </p>
              )}
              <div className="flex flex-wrap items-center justify-between gap-3">
                <p id="hunt-start-guidance" className={`text-xs ${startBlockedReason ? 'text-amber-300' : 'text-gray-500'}`}>
                  {startBlockedReason || 'Ready to start. The runtime will enforce the target, policy, and budget shown above.'}
                </p>
                <Button onClick={start} loading={starting} disabled={Boolean(startBlockedReason)} aria-describedby="hunt-start-guidance">
                  Open agent session
                </Button>
              </div>
            </>
          )}
          </Card>}
          <HuntHistoryList />
        </>
      ) : (
        <HuntRunView hunt={hunt} key={hunt.hunt_id} onChange={setHunt} target={runTarget} />
      )}
    </div>
  )
}

export default function HuntPage() {
  return (
    <Suspense fallback={<p className="text-sm text-gray-400">Loading Hunt…</p>}>
      <HuntContent />
    </Suspense>
  )
}
