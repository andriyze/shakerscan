// Pure scroll-overflow measurement for scrollable modal bodies.
// Prevents modals from silently clipping content on overlay-scrollbar OSes (e.g. macOS).

export const MODAL_SCROLL_THRESHOLD_PX = 4

/**
 * Determine whether a scrollable container has hidden content above or below
 * its visible viewport.
 */
export function measureScrollOverflow({
  scrollTop = 0,
  scrollHeight = 0,
  clientHeight = 0,
  threshold = MODAL_SCROLL_THRESHOLD_PX,
} = {}) {
  const overflowPx = Math.max(0, scrollHeight - clientHeight)
  const canScrollUp = scrollTop > threshold
  const canScrollDown = overflowPx > threshold && (scrollTop + clientHeight) < (scrollHeight - threshold)
  return {
    hasOverflow: overflowPx > threshold,
    canScrollUp,
    canScrollDown,
    overflowPx,
  }
}

/**
 * Compute the next scrollTop when clicking the modal scroll-down cue.
 */
export function nextModalScrollTop({ scrollTop = 0, scrollHeight = 0, clientHeight = 0 } = {}) {
  const maxScroll = Math.max(0, scrollHeight - clientHeight)
  const step = Math.max(120, Math.round(clientHeight * 0.7))
  return Math.min(maxScroll, scrollTop + step)
}
