'use client'

import { useCallback, useEffect, useMemo, useState } from 'react'
import { Edit3, Plus, RefreshCw, Save, Trash2, X } from 'lucide-react'
import {
  createPolicyProfile,
  deletePolicyProfile,
  getPolicyProfiles,
  updatePolicyProfile,
  type PolicyProfile,
  type PolicyProfilePayload,
  getStoredModelIntakeOperatorToken,
  MODEL_INTAKE_OPERATOR_TOKEN_KEY,
} from '@/lib/api'
import { Button, Card, ConfirmDialog, SectionCard, Select, fieldClasses, useToast } from '@/components/ui'

const inputClass = `w-full ${fieldClasses()}`

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']
const PRODUCT_AREAS = ['ai_gate', 'dast']

interface ProfileFormState {
  id?: string
  name: string
  product_area: string
  environment: string
  minimum_block_severity: string
  expires_days: string
  allow_active_exceptions: boolean
  owner: string
  version: string
  is_active: boolean
}

const EMPTY_FORM: ProfileFormState = {
  name: '',
  product_area: 'dast',
  environment: 'production',
  minimum_block_severity: 'high',
  expires_days: '30',
  allow_active_exceptions: true,
  owner: '',
  version: '',
  is_active: true,
}

function profileToForm(profile: PolicyProfile): ProfileFormState {
  return {
    id: profile.id,
    name: profile.name || '',
    product_area: profile.product_area || 'dast',
    environment: profile.environment || 'production',
    minimum_block_severity: profile.minimum_block_severity || 'high',
    expires_days: String(profile.expires_days ?? 30),
    allow_active_exceptions: Boolean(profile.allow_active_exceptions),
    owner: profile.owner || '',
    version: profile.version || '',
    is_active: Boolean(profile.is_active),
  }
}

function formToPayload(form: ProfileFormState): PolicyProfilePayload {
  const expiresDays = Number(form.expires_days || 30)
  if (!form.name.trim()) throw new Error('Name is required')
  if (!form.environment.trim()) throw new Error('Environment is required')
  if (!Number.isFinite(expiresDays) || expiresDays < 1) throw new Error('Exception expiry must be at least 1 day')
  return {
    name: form.name.trim(),
    product_area: form.product_area,
    environment: form.environment.trim().toLowerCase(),
    minimum_block_severity: form.minimum_block_severity,
    expires_days: Math.round(expiresDays),
    strict_model_intake: false,
    allow_active_exceptions: form.allow_active_exceptions,
    required_trust_anchor_ids: [],
    owner: form.owner.trim() || null,
    version: form.version.trim() || null,
    is_active: form.is_active,
  }
}

function fmt(value?: string | null) {
  return value && value.trim() ? value : 'unassigned'
}

export default function PolicyProfilesPanel() {
  const toast = useToast()
  const [profiles, setProfiles] = useState<PolicyProfile[]>([])
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [form, setForm] = useState<ProfileFormState>(EMPTY_FORM)
  const [deleteTarget, setDeleteTarget] = useState<PolicyProfile | null>(null)
  const [operatorToken, setOperatorToken] = useState('')

  useEffect(() => {
    const stored = getStoredModelIntakeOperatorToken()
    if (stored) setOperatorToken(stored)
  }, [])

  function updateOperatorToken(value: string) {
    setOperatorToken(value)
    if (value) sessionStorage.setItem(MODEL_INTAKE_OPERATOR_TOKEN_KEY, value)
    else sessionStorage.removeItem(MODEL_INTAKE_OPERATOR_TOKEN_KEY)
  }

  const loadProfiles = useCallback(async () => {
    setLoading(true)
    try {
      const result = await getPolicyProfiles()
      setProfiles(result.policy_profiles || [])
      setError(null)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load policy profiles')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadProfiles()
  }, [loadProfiles])

  const activeCount = useMemo(() => profiles.filter((profile) => profile.is_active).length, [profiles])
  const dastCount = useMemo(
    () => profiles.filter((profile) => profile.product_area === 'dast').length,
    [profiles]
  )

  function updateForm<K extends keyof ProfileFormState>(key: K, value: ProfileFormState[K]) {
    setForm((prev) => ({ ...prev, [key]: value }))
  }

  async function policyOperatorToken() {
    if (operatorToken.trim()) return operatorToken.trim()
    const response = await fetch('/api/policy-profiles/operator-credential', { cache: 'no-store' })
    const session = response.ok ? await response.json() : null
    if (session?.available && typeof session.token === 'string') return session.token
    throw new Error('Enter a policy operator credential to make changes on this deployment.')
  }

  async function saveProfile(event: React.FormEvent) {
    event.preventDefault()
    setSaving(true)
    try {
      const payload = formToPayload(form)
      if (form.id) {
        const updated = await updatePolicyProfile(form.id, payload, await policyOperatorToken())
        setProfiles((prev) => prev.map((profile) => (profile.id === updated.id ? updated : profile)))
        toast.success('Policy profile updated')
      } else {
        const created = await createPolicyProfile(payload, await policyOperatorToken())
        setProfiles((prev) => [created, ...prev])
        toast.success('Policy profile created')
      }
      setForm(EMPTY_FORM)
      setError(null)
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Failed to save policy profile'
      setError(message)
      toast.error(message)
    } finally {
      setSaving(false)
    }
  }

  async function confirmDelete() {
    if (!deleteTarget) return
    try {
      await deletePolicyProfile(deleteTarget.id, await policyOperatorToken())
      setProfiles((prev) => prev.filter((profile) => profile.id !== deleteTarget.id))
      toast.success('Policy profile deleted')
      if (form.id === deleteTarget.id) setForm(EMPTY_FORM)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to delete policy profile')
    } finally {
      setDeleteTarget(null)
    }
  }

  return (
    <div className="space-y-5">
      {error && <div role="alert" className="rounded-lg border border-red-500/20 bg-red-500/10 p-3 text-sm text-red-300">{error}</div>}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="grid flex-1 gap-3 sm:grid-cols-3">
          <Card className="p-4">
            <div className="text-xs text-gray-500">Profiles</div>
            <div className="mt-1 text-2xl font-semibold text-white">{profiles.length}</div>
          </Card>
          <Card className="p-4">
            <div className="text-xs text-gray-500">Active</div>
            <div className="mt-1 text-2xl font-semibold text-green-300">{activeCount}</div>
          </Card>
          <Card className="p-4">
            <div className="text-xs text-gray-500">DAST</div>
            <div className="mt-1 text-2xl font-semibold text-cyan-300">{dastCount}</div>
          </Card>
        </div>
        <Button variant="secondary" onClick={loadProfiles} disabled={loading}>
          <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </Button>
      </div>

      <form onSubmit={saveProfile} className="rounded-lg border border-gray-800 bg-gray-900 p-4">
        <div className="mb-4 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-sm font-medium text-white">
            {form.id ? <Edit3 className="h-4 w-4 text-blue-300" /> : <Plus className="h-4 w-4 text-blue-300" />}
            {form.id ? 'Edit release policy' : 'Create release policy'}
          </div>
          {form.id && (
            <button
              type="button"
              onClick={() => setForm(EMPTY_FORM)}
              className="inline-flex items-center gap-1 rounded-sm border border-gray-700 px-2 py-1 text-xs text-gray-300 hover:bg-gray-800"
            >
              <X className="h-3.5 w-3.5" />
              Cancel edit
            </button>
          )}
        </div>

        <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-4">
          <label className="grid gap-1 text-sm text-gray-300">
            Name
            <input value={form.name} onChange={(e) => updateForm('name', e.target.value)} className={inputClass} required placeholder="Production strict" />
          </label>
          <label className="grid gap-1 text-sm text-gray-300">
            Product
            <Select value={form.product_area} onChange={(e) => updateForm('product_area', e.target.value)}>
              {!PRODUCT_AREAS.includes(form.product_area) && <option value={form.product_area}>{form.product_area.replace(/_/g, ' ')}</option>}
              {PRODUCT_AREAS.map((area) => <option key={area} value={area}>{area.replace(/_/g, ' ')}</option>)}
            </Select>
          </label>
          <label className="grid gap-1 text-sm text-gray-300">
            Environment
            <input value={form.environment} onChange={(e) => updateForm('environment', e.target.value)} className={inputClass} required placeholder="production" />
          </label>
          <label className="grid gap-1 text-sm text-gray-300">
            Block severity
            <Select value={form.minimum_block_severity} onChange={(e) => updateForm('minimum_block_severity', e.target.value)}>
              {SEVERITIES.map((severity) => <option key={severity} value={severity}>{severity}</option>)}
            </Select>
          </label>
        </div>

        <div className="mt-3 grid gap-3 md:grid-cols-3">
          <label className="grid gap-1 text-sm text-gray-300">
            Exception expiry days
            <input value={form.expires_days} onChange={(e) => updateForm('expires_days', e.target.value)} className={inputClass} inputMode="numeric" />
          </label>
          <label className="grid gap-1 text-sm text-gray-300">
            Owner
            <input value={form.owner} onChange={(e) => updateForm('owner', e.target.value)} className={inputClass} placeholder="security" />
          </label>
          <label className="grid gap-1 text-sm text-gray-300">
            Version
            <input value={form.version} onChange={(e) => updateForm('version', e.target.value)} className={inputClass} placeholder="v1" />
          </label>
        </div>

        <div className="mt-4 flex flex-wrap items-center justify-between gap-4 border-t border-gray-800 pt-4">
          <div className="flex flex-wrap items-center gap-6">
            <label className="inline-flex items-center gap-2 text-sm text-gray-300">
              <input type="checkbox" checked={form.is_active} onChange={(e) => updateForm('is_active', e.target.checked)} className="h-4 w-4 rounded-sm border-gray-700 bg-gray-800" />
              Active
            </label>
            <label className="inline-flex items-center gap-2 text-sm text-gray-300">
              <input type="checkbox" checked={form.allow_active_exceptions} onChange={(e) => updateForm('allow_active_exceptions', e.target.checked)} className="h-4 w-4 rounded-sm border-gray-700 bg-gray-800" />
              Allow active exceptions
            </label>
          </div>
          <Button type="submit" disabled={saving}>
            <Save className="h-4 w-4" />
            {saving ? 'Saving...' : form.id ? 'Save Profile' : 'Create Profile'}
          </Button>
        </div>
      </form>

      <details className="rounded-lg border border-gray-800 bg-gray-900/50">
        <summary className="cursor-pointer px-4 py-3 text-xs font-medium text-gray-400 hover:text-gray-200 select-none">
          Remote operator token (optional — only needed when editing a remote protected API)
        </summary>
        <div className="border-t border-gray-800 p-4">
          <label className="block text-sm text-gray-300">
            Operator token
            <input
              type="password"
              autoComplete="off"
              value={operatorToken}
              onChange={(event) => updateOperatorToken(event.target.value)}
              className={`${inputClass} mt-2`}
              placeholder="Not needed on localhost; required only when API enforces an operator token"
            />
          </label>
          <div className="mt-2 text-xs text-gray-500">
            Kept only in this browser session (`sessionStorage`).
          </div>
        </div>
      </details>

      <SectionCard title="Configured release policies">
        {loading ? (
          <div className="py-8 text-center text-sm text-gray-500">Loading profiles...</div>
        ) : profiles.length === 0 ? (
          <div className="rounded-lg border border-gray-800 bg-gray-950 p-4 text-sm text-gray-500">
            No custom release policies yet — the default release gate applies (blocks high and critical findings).
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-gray-800 text-sm">
              <thead className="text-left text-xs uppercase text-gray-500">
                <tr>
                  <th className="px-3 py-2">Name</th>
                  <th className="px-3 py-2">Product</th>
                  <th className="px-3 py-2">Environment</th>
                  <th className="px-3 py-2">Gate</th>
                  <th className="px-3 py-2">Owner</th>
                  <th className="px-3 py-2">Status</th>
                  <th className="px-3 py-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-800">
                {profiles.map((profile) => (
                  <tr key={profile.id} className="text-gray-300">
                    <td className="px-3 py-3">
                      <div className="font-medium text-white">{profile.name}</div>
                      <div className="text-xs text-gray-500">{fmt(profile.version)}</div>
                    </td>
                    <td className="px-3 py-3">{profile.product_area.replace(/_/g, ' ')}</td>
                    <td className="px-3 py-3 font-mono text-xs">{profile.environment}</td>
                    <td className="px-3 py-3">
                      <div className="text-xs">block {profile.minimum_block_severity}+</div>
                      <div className="text-xs text-gray-500">{profile.expires_days}d exception expiry</div>
                    </td>
                    <td className="px-3 py-3">{fmt(profile.owner)}</td>
                    <td className="px-3 py-3">
                      <span className={`rounded-sm px-2 py-1 text-xs ${profile.is_active ? 'bg-green-900/50 text-green-200' : 'bg-gray-800 text-gray-400'}`}>
                        {profile.is_active ? 'active' : 'inactive'}
                      </span>
                    </td>
                    <td className="px-3 py-3">
                      <div className="flex justify-end gap-2">
                        <button
                          type="button"
                          onClick={() => setForm(profileToForm(profile))}
                          className="rounded-sm border border-gray-700 p-2 text-gray-300 hover:bg-gray-800"
                          aria-label={`Edit ${profile.name}`}
                        >
                          <Edit3 className="h-4 w-4" />
                        </button>
                        <button
                          type="button"
                          onClick={() => setDeleteTarget(profile)}
                          className="rounded-sm border border-red-900/70 p-2 text-red-300 hover:bg-red-950/40"
                          aria-label={`Delete ${profile.name}`}
                        >
                          <Trash2 className="h-4 w-4" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </SectionCard>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="Delete policy profile"
        message={deleteTarget ? `Delete ${deleteTarget.name}? Existing scan history is not changed, but future deployment decisions will no longer use this profile.` : ''}
        confirmLabel="Delete"
        danger
        onConfirm={confirmDelete}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  )
}
