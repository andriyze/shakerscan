'use client'

import { useCallback, useEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { ChevronDown, X } from 'lucide-react'
import { cn } from '@/lib/cn'
import { measureScrollOverflow, nextModalScrollTop } from '@/lib/modalOverflow.mjs'
import { scrollBehavior } from '@/lib/motion.mjs'
import { useModalA11y } from './useModalA11y'

const SIZES = {
  sm: 'max-w-md',
  md: 'max-w-lg',
  lg: 'max-w-2xl',
  xl: 'max-w-4xl',
} as const

// Generic modal shell for non-confirm dialogs (create/edit forms, detail
// panels). Reuses useModalA11y for focus-trap + LIFO Escape + focus-restore +
// background inert, portals to <body>, and surfaces an explicit scroll cue
// whenever the body overflows vertically so content is never silently clipped.
export function Modal({
  open,
  title,
  onClose,
  size = 'md',
  footer,
  children,
}: {
  open: boolean
  title: string
  onClose: () => void
  size?: keyof typeof SIZES
  footer?: React.ReactNode
  children: React.ReactNode
}) {
  const panelRef = useRef<HTMLDivElement>(null)
  const bodyRef = useRef<HTMLDivElement>(null)
  const titleId = `modal-title-${title.replace(/\s+/g, '-').toLowerCase()}`
  const [scrollState, setScrollState] = useState({ canScrollUp: false, canScrollDown: false })

  useModalA11y(open, panelRef, onClose)

  const syncOverflow = useCallback(() => {
    const body = bodyRef.current
    if (!body) return
    const next = measureScrollOverflow({
      scrollTop: body.scrollTop,
      scrollHeight: body.scrollHeight,
      clientHeight: body.clientHeight,
    })
    setScrollState((current) =>
      current.canScrollUp === next.canScrollUp && current.canScrollDown === next.canScrollDown
        ? current
        : { canScrollUp: next.canScrollUp, canScrollDown: next.canScrollDown },
    )
  }, [])

  useEffect(() => {
    if (!open) {
      setScrollState({ canScrollUp: false, canScrollDown: false })
      return
    }
    const body = bodyRef.current
    if (!body) return
    const frame = requestAnimationFrame(syncOverflow)
    body.addEventListener('scroll', syncOverflow, { passive: true })
    window.addEventListener('resize', syncOverflow)
    const resizeObserver = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(syncOverflow) : null
    resizeObserver?.observe(body)
    const mutationObserver = typeof MutationObserver !== 'undefined' ? new MutationObserver(syncOverflow) : null
    mutationObserver?.observe(body, { childList: true, subtree: true, attributes: true })
    return () => {
      cancelAnimationFrame(frame)
      body.removeEventListener('scroll', syncOverflow)
      window.removeEventListener('resize', syncOverflow)
      resizeObserver?.disconnect()
      mutationObserver?.disconnect()
    }
  }, [open, syncOverflow])

  const scrollBodyDown = useCallback(() => {
    const body = bodyRef.current
    if (!body) return
    body.scrollTo({
      top: nextModalScrollTop({
        scrollTop: body.scrollTop,
        scrollHeight: body.scrollHeight,
        clientHeight: body.clientHeight,
      }),
      behavior: scrollBehavior(),
    })
  }, [])

  if (!open || typeof document === 'undefined') return null

  return createPortal(
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4" onClick={onClose}>
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        // Focusable so useModalA11y can move focus here on open (a plain div is
        // not, which would leave focus in the now-inert page until first Tab).
        tabIndex={-1}
        className={cn('flex max-h-[90vh] w-full flex-col rounded-lg border border-gray-800 bg-gray-900 shadow-xl focus:outline-hidden', SIZES[size])}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex shrink-0 items-start justify-between gap-4 border-b border-gray-800 p-4">
          <h2 id={titleId} className="text-lg font-semibold text-white">{title}</h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            className="rounded-sm p-1 text-gray-500 transition-colors hover:bg-gray-800 hover:text-gray-300 focus:outline-hidden focus-visible:ring-2 focus-visible:ring-blue-500"
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>
        <div className="relative flex min-h-0 flex-1 flex-col">
          {scrollState.canScrollUp && (
            <div
              aria-hidden="true"
              className="pointer-events-none absolute inset-x-0 top-0 z-10 h-4 bg-gradient-to-b from-gray-900 via-gray-900/70 to-transparent"
            />
          )}
          <div
            ref={bodyRef}
            data-modal-body="true"
            data-overflow-top={scrollState.canScrollUp ? 'true' : 'false'}
            data-overflow-bottom={scrollState.canScrollDown ? 'true' : 'false'}
            className="min-h-0 flex-1 overflow-y-auto p-4"
          >
            {children}
          </div>
          {scrollState.canScrollDown && (
            <>
              <div
                aria-hidden="true"
                className="pointer-events-none absolute inset-x-0 bottom-0 z-10 h-10 bg-gradient-to-t from-gray-900 via-gray-900/80 to-transparent"
              />
              <button
                type="button"
                data-modal-scroll-cue="true"
                aria-label="Scroll modal down for more content"
                onClick={scrollBodyDown}
                className="absolute bottom-2 right-3 z-20 inline-flex items-center gap-1 rounded-full border border-gray-700 bg-gray-900/95 px-2.5 py-1 text-[11px] font-medium text-gray-200 shadow-lg transition-colors hover:border-blue-500/60 hover:text-white focus:outline-hidden focus-visible:ring-2 focus-visible:ring-blue-500"
              >
                <span>More below</span>
                <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </>
          )}
        </div>
        {footer && <div className="flex shrink-0 justify-end gap-3 border-t border-gray-800 p-4">{footer}</div>}
      </div>
    </div>,
    document.body
  )
}
