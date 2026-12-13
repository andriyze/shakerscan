// Searchable-picker options for targets and credentials, labelled the same way on every page.
import type { ComboboxOption } from '@/components/ui'
import type { CredentialProfile } from './credentialApi'
import type { TargetAsset } from './targetAssetApi'
import { targetSearchNoteText } from './targetSearchModel.mjs'

function locatorOf(url: string): string {
  return String(url || '').replace(/^host:\/\//, '')
}

export function targetKindLabel(asset: Pick<TargetAsset, 'connected_device' | 'url' | 'device_class'>): string {
  if (asset.connected_device) return asset.device_class && asset.device_class !== 'generic' ? `device · ${asset.device_class}` : 'device'
  return asset.url.startsWith('host://') ? 'host' : 'web app'
}

function hasNonDefaultPort(url: string): boolean {
  const match = /^https?:\/\/(\[[^\]]+\]|[^/:?#]+):(\d+)(?:[/?#]|$)/i.exec(String(url || '').trim())
  if (!match) return false
  const isHttps = /^https:\/\//i.test(String(url || '').trim())
  const port = Number(match[2])
  return !(isHttps ? port === 443 : port === 80)
}

function isDiscoveredAltPort(asset: Pick<TargetAsset, 'id' | 'asset_id' | 'url'>): boolean {
  return Boolean(asset.asset_id && asset.asset_id !== asset.id && hasNonDefaultPort(asset.url))
}

function targetSortBucket(asset: Pick<TargetAsset, 'id' | 'asset_id' | 'url' | 'connected_device'>): number {
  const url = String(asset.url || '').trim()
  if (asset.connected_device || /^host:\/\//i.test(url)) return 2
  const altPort = hasNonDefaultPort(url)
  if (!altPort) return /^https:\/\//i.test(url) ? 0 : 1
  return isDiscoveredAltPort(asset) ? 4 : 3
}

export function targetOptions(assets: TargetAsset[]): ComboboxOption[] {
  const ordered = [...assets].sort((a, b) => targetSortBucket(a) - targetSortBucket(b))
  return ordered.map(asset => {
    const label = asset.name || asset.locator || locatorOf(asset.url)
    const originUrl = /^https?:\/\//i.test(String(asset.url || '').trim()) ? String(asset.url).trim() : ''
    const rawMeta = originUrl || asset.locator || locatorOf(asset.url)
    const discoveredAlt = isDiscoveredAltPort(asset)
    return {
      value: asset.id,
      label,
      description: [targetKindLabel(asset), asset.environment].filter(Boolean).join(' · '),
      meta: rawMeta && rawMeta !== label ? rawMeta : undefined,
      keywords: `${asset.url} ${asset.root_domain || ''}`,
      group: asset.connected_device
        ? 'Connected devices'
        : asset.url.startsWith('host://')
          ? 'Hosts & domains'
          : discoveredAlt
            ? 'Discovered alternate ports'
            : 'Web apps & APIs',
    }
  })
}

export function credentialDescription(profile: CredentialProfile): string {
  const parts = [profile.auth_kind.replaceAll('_', ' '), `v${profile.current_version}`]
  if (profile.principal_label) parts.push(profile.principal_label)
  if (profile.status === 'expired') parts.push('expired')
  else if (profile.expires_at) parts.push(`expires ${new Date(profile.expires_at).toLocaleDateString()}`)
  return parts.join(' · ')
}

export function credentialOptions(profiles: CredentialProfile[]): ComboboxOption[] {
  return profiles.map(profile => ({
    value: profile.id,
    label: profile.name,
    description: credentialDescription(profile),
    meta: profile.shared ? `from ${profile.home_target_name || 'another target'}` : profile.principal_slot,
    keywords: `${profile.principal_slot} ${profile.auth_kind} ${profile.home_target_locator || ''}`,
    group: profile.shared ? 'Shared with this target' : 'This target',
    disabled: profile.status === 'expired' || !profile.is_active,
  }))
}

/** The line under a server-searched target picker: honest about a bounded, possibly filtered page. */
export function targetSearchNote(search: {
  assets: unknown[]; hasMore: boolean; error: string | null; query: string; scanned?: number; filtered?: boolean
}): string {
  return targetSearchNoteText(search)
}
