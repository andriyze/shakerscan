'use client'

import { useEffect, useId, useMemo, useRef, useState } from 'react'
import { usePathname, useRouter } from 'next/navigation'
import { Command, CornerDownLeft, Globe, Search, X } from 'lucide-react'
import {
  PALETTE_ROUTES,
  allowPaletteNavigation,
  filterPaletteRoutes,
  hasOpenOverlay,
  isCommandOnlyQuery,
  normalizePaletteQuery,
  shouldTriggerGlobalInboxShortcut,
} from '@/lib/commandPalette'
import { getTargetAssets, type InventoryPage } from '@/lib/targetAssetApi'
import { targetChoiceLabel } from '@/lib/targetChoices'
import { isTargetId } from '@/lib/targetSearchModel.mjs'
import { useCan, usePageAllowed } from '@/lib/useSessionCapabilities'
import { navigationAllowed } from '@/lib/workspaceCapabilities'

const TARGET_RESULT_LIMIT = 6
type TargetAssetRow = InventoryPage['targets'][number]

type PaletteItem = {
  id: string
  section: string
  title: string
  detail?: string
  shortcut?: string
  kind: 'route' | 'target'
  href: string
}

export function CommandPalette({ fleetEnabled }: { fleetEnabled: boolean }) {
  const router = useRouter()
  const pathname = usePathname()
  const pageAllowed = usePageAllowed()
  const canStartScan = useCan('scans.start')
  const dialogRef = useRef<HTMLDialogElement>(null)
  const inputRef = useRef<HTMLInputElement>(null)
  const listId = useId()

  const [open, setOpen] = useState(false)
  const [input, setInput] = useState('')
  const [cursor, setCursor] = useState(0)
  const [targetSearch, setTargetSearch] = useState<{
    query: string
    targets: TargetAssetRow[]
    total: number
    loading: boolean
    error: boolean
  }>({ query: '', targets: [], total: 0, loading: false, error: false })

  const isRouteAllowed = (href: string) => navigationAllowed(href) && pageAllowed(href)
    && (href !== '/scan/new' || canStartScan) && (href !== '/fleet' || fleetEnabled)

  const shortcutRef = useRef({ pathname, isRouteAllowed, router })
  shortcutRef.current = { pathname, isRouteAllowed, router }

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.isComposing || event.repeat || event.altKey) return
      const mod = event.ctrlKey || event.metaKey
      if (!mod) return
      const key = event.key.toLowerCase()
      const inEditable = Boolean((event.target as HTMLElement)?.closest?.('input, select, textarea, [contenteditable]'))

      if (key === 'k' && !event.shiftKey && dialogRef.current?.open) {
        event.preventDefault()
        closePalette()
        return
      }
      if (inEditable || hasOpenOverlay()) return
      if (key === 'k' && !event.shiftKey) {
        event.preventDefault()
        setOpen(true)
      } else if (key === 'u' && event.shiftKey) {
        const current = shortcutRef.current
        if (!shouldTriggerGlobalInboxShortcut(current.pathname, Boolean(document.querySelector('[data-decision-queue]')))) return
        if (!current.isRouteAllowed('/inbox')) return
        event.preventDefault()
        if (allowPaletteNavigation('/inbox')) current.router.push('/inbox')
      }
    }
    const onOpenEvent = () => {
      if (!hasOpenOverlay()) setOpen(true)
    }
    window.addEventListener('keydown', onKeyDown)
    window.addEventListener('shakerscan:palette', onOpenEvent)
    return () => {
      window.removeEventListener('keydown', onKeyDown)
      window.removeEventListener('shakerscan:palette', onOpenEvent)
    }
  }, [])

  useEffect(() => {
    const el = dialogRef.current
    if (!el) return
    if (open) {
      if (!el.open) el.showModal()
      setCursor(0)
      inputRef.current?.focus()
    } else if (el.open) {
      el.close()
    }
  }, [open])

  const onlyCommands = isCommandOnlyQuery(input)
  const query = normalizePaletteQuery(input)
  const canSearchTargets = open && !onlyCommands && query.length >= 2 && isRouteAllowed('/investigations')

  useEffect(() => {
    if (!canSearchTargets) {
      setTargetSearch({ query: '', targets: [], total: 0, loading: false, error: false })
      return
    }
    const controller = new AbortController()
    setTargetSearch({ query, targets: [], total: 0, loading: true, error: false })
    const timer = window.setTimeout(() => {
      getTargetAssets(
        { search: query, sort: 'recent', offset: 0, limit: TARGET_RESULT_LIMIT, include_services: true },
        controller.signal,
      )
        .then(response => {
          if (controller.signal.aborted) return
          const valid = Array.isArray(response.targets)
            ? response.targets.filter(target => isTargetId(target.id))
            : []
          setTargetSearch({
            query,
            targets: valid,
            total: typeof response.total === 'number' ? response.total : valid.length,
            loading: false,
            error: false,
          })
        })
        .catch(() => {
          if (!controller.signal.aborted) {
            setTargetSearch({ query, targets: [], total: 0, loading: false, error: true })
          }
        })
    }, 180)
    return () => {
      controller.abort()
      window.clearTimeout(timer)
    }
  }, [canSearchTargets, query])

  const items = useMemo<PaletteItem[]>(() => {
    const matchedRoutes = filterPaletteRoutes(PALETTE_ROUTES, input, isRouteAllowed)
      .slice(0, onlyCommands || query ? 12 : 8)
      .map<PaletteItem>(route => ({
        id: route.id,
        section: route.section,
        title: route.title,
        detail: route.href,
        shortcut: route.shortcut,
        kind: 'route',
        href: route.href,
      }))

    const targetItems: PaletteItem[] =
      canSearchTargets && !targetSearch.loading && targetSearch.query === query
        ? targetSearch.targets.map(target => {
            const { label, description } = targetChoiceLabel(target)
            return {
              id: `target:${target.id}`,
              section: 'Targets (Open Investigation)',
              title: label,
              detail: description || (!target.is_active ? 'Archived target' : 'Active target'),
              kind: 'target',
              href: `/investigations?target=${target.id}`,
            }
          })
        : []

    return [...matchedRoutes, ...targetItems]
  }, [input, onlyCommands, query, canSearchTargets, targetSearch, pageAllowed, canStartScan, fleetEnabled])

  const activeIndex = items.length > 0 ? Math.min(cursor, items.length - 1) : -1

  useEffect(() => {
    if (!open || activeIndex < 0) return
    document.getElementById(`${listId}-${activeIndex}`)?.scrollIntoView({ block: 'nearest' })
  }, [open, listId, activeIndex])

  function closePalette() {
    setOpen(false)
    setInput('')
    setCursor(0)
  }

  function selectItem(item: PaletteItem) {
    if (!isRouteAllowed(item.href) || !allowPaletteNavigation(item.href)) return
    closePalette()
    router.push(item.href)
  }

  return (
    <dialog
      ref={dialogRef}
      aria-label="Command palette"
      onCancel={event => {
        event.preventDefault()
        closePalette()
      }}
      onClick={event => {
        if (event.target === event.currentTarget) closePalette()
      }}
      className="no-print m-auto mt-[12vh] w-[min(36rem,92vw)] rounded-xl border border-gray-700 bg-gray-900 p-0 text-gray-100 shadow-2xl backdrop:bg-black/60"
    >
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2.5">
        <Search className="h-4 w-4 shrink-0 text-gray-400" aria-hidden="true" />
        <input
          ref={inputRef}
          type="search"
          role="combobox"
          aria-expanded={open}
          aria-controls={listId}
          aria-activedescendant={activeIndex >= 0 ? `${listId}-${activeIndex}` : undefined}
          aria-label="Jump to a page, action, or target"
          placeholder="Jump to a page or search targets… (> for pages only)"
          maxLength={200}
          value={input}
          onChange={event => {
            setInput(event.target.value)
            setCursor(0)
          }}
          onKeyDown={event => {
            if (event.nativeEvent.isComposing) return
            if (event.key === 'ArrowDown') {
              event.preventDefault()
              if (items.length > 0) setCursor(prev => (prev + 1) % items.length)
            } else if (event.key === 'ArrowUp') {
              event.preventDefault()
              if (items.length > 0) setCursor(prev => (prev - 1 + items.length) % items.length)
            } else if (event.key === 'Enter' && activeIndex >= 0 && items[activeIndex]) {
              event.preventDefault()
              selectItem(items[activeIndex])
            }
          }}
          className="min-w-0 flex-1 bg-transparent text-sm text-white placeholder:text-gray-500 focus:outline-hidden"
        />
        <button
          type="button"
          onClick={closePalette}
          aria-label="Close command palette"
          className="rounded-md p-1 text-gray-400 hover:bg-gray-800 hover:text-gray-100"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>

      <ul
        id={listId}
        role="listbox"
        aria-label="Command palette results"
        className="max-h-[55vh] overflow-y-auto p-1.5"
      >
        {items.length === 0 ? (
          <li className="px-3 py-6 text-center text-sm text-gray-400">
            {targetSearch.loading ? 'Searching targets…' : 'No matching pages or targets.'}
          </li>
        ) : (
          items.map((item, index) => {
            const selected = index === activeIndex
            const Icon = item.kind === 'target' ? Globe : Command
            return (
              <li
                key={item.id}
                id={`${listId}-${index}`}
                role="option"
                aria-selected={selected}
                onMouseEnter={() => setCursor(index)}
                onClick={() => selectItem(item)}
                className={`flex cursor-pointer items-center justify-between gap-3 rounded-lg px-3 py-2 text-sm ${
                  selected ? 'bg-blue-500/20 text-white' : 'text-gray-200 hover:bg-gray-800/80'
                }`}
              >
                <div className="flex min-w-0 items-center gap-2.5">
                  <Icon className="h-4 w-4 shrink-0 text-gray-400" aria-hidden="true" />
                  <div className="min-w-0">
                    <p className="truncate font-medium">{item.title}</p>
                    <p className="truncate text-xs text-gray-400">
                      {item.section}{item.detail ? ` · ${item.detail}` : ''}
                    </p>
                  </div>
                </div>
                <span className="flex shrink-0 items-center gap-1.5 text-xs text-gray-400">
                  {item.shortcut && <kbd className="rounded bg-gray-800 px-1.5 py-0.5 font-mono text-[11px]">{item.shortcut}</kbd>}
                  {selected && <CornerDownLeft className="h-3.5 w-3.5 text-blue-300" aria-hidden="true" />}
                </span>
              </li>
            )
          })
        )}
      </ul>

      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-gray-800 px-3 py-2 text-[11px] text-gray-400">
        <span>
          {canSearchTargets && targetSearch.loading
            ? 'Searching targets…'
            : canSearchTargets && targetSearch.error
              ? 'Target search unavailable.'
              : canSearchTargets && targetSearch.total > targetSearch.targets.length
                ? `Showing first ${targetSearch.targets.length} of ${targetSearch.total} matching targets.`
                : '↑↓ navigate · Enter open · Esc close'}
        </span>
        <span>⌘K palette · ⌘⇧U inbox</span>
      </div>
    </dialog>
  )
}
