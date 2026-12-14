'use client'

import { useEffect, useRef, type RefObject } from 'react'
import { registerOverlayLayer } from '@/lib/overlayStack.mjs'

// Count of open modals currently holding the background inert, so stacked
// modals (e.g. a drawer plus a confirm dialog) don't release it early.
let inertHolds = 0

function acquireBackgroundInert() {
  inertHolds += 1
  document.querySelector('main')?.setAttribute('inert', '')
}

function releaseBackgroundInert() {
  inertHolds = Math.max(0, inertHolds - 1)
  if (inertHolds === 0) document.querySelector('main')?.removeAttribute('inert')
}

/**
 * Shared modal accessibility behaviour: traps Tab focus inside `panelRef`
 * when this modal is the topmost modal layer, closes on Escape via the shared
 * LIFO overlay stack (so open popovers/Comboboxes or stacked confirm dialogs
 * dismiss first), restores focus to the previously focused element on close,
 * and makes the page background (`main`) inert.
 *
 * The modal must be rendered in a portal OUTSIDE `main` (e.g. document.body),
 * otherwise the inert background disables the modal itself.
 */
export function useModalA11y(
  open: boolean,
  panelRef: RefObject<HTMLElement | null>,
  onClose: () => void,
  initialFocusRef?: RefObject<HTMLElement | null>
) {
  // Track the latest onClose without re-running the effect (callers usually
  // pass inline lambdas); re-running mid-open would restore focus too early.
  const onCloseRef = useRef(onClose)
  useEffect(() => {
    onCloseRef.current = onClose
  })
  const initialFocus = useRef(initialFocusRef)
  useEffect(() => {
    initialFocus.current = initialFocusRef
  })

  useEffect(() => {
    if (!open) return
    const previouslyFocused = document.activeElement as HTMLElement | null
    const initial = initialFocus.current?.current
    if (initial && !initial.matches(':disabled')) initial.focus()
    else panelRef.current?.focus()
    acquireBackgroundInert()
    const layer = registerOverlayLayer({
      kind: 'modal',
      onDismiss: () => onCloseRef.current(),
    })

    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Tab' || !panelRef.current || !layer.isTopOfKind()) return
      const panel = panelRef.current
      const focusables = Array.from(panel.querySelectorAll<HTMLElement>(
        'a[href], button, input, select, textarea, [tabindex]'
      )).filter(el => el.tabIndex >= 0 && !el.matches(':disabled') && !el.closest('[inert]')
        && el.getClientRects().length > 0 && getComputedStyle(el).visibility === 'visible')
      if (focusables.length === 0) {
        e.preventDefault()
        panel.focus()
        return
      }
      const first = focusables[0]
      const last = focusables[focusables.length - 1]
      const active = document.activeElement as HTMLElement | null
      // The panel itself receives initial focus but is outside the tab order.
      const inside = active !== panel && panel.contains(active)
      if (e.shiftKey) {
        if (!inside || active === first) {
          e.preventDefault()
          last.focus()
        }
      } else if (!inside || active === last) {
        e.preventDefault()
        first.focus()
      }
    }
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('keydown', onKey)
      const restoreFocus = layer.isTopOfKind()
      layer.remove()
      releaseBackgroundInert()
      if (restoreFocus) previouslyFocused?.focus?.()
    }
  }, [open, panelRef])
}
