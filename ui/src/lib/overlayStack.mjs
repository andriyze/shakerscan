// Shared LIFO dismissible overlay stack for modals, confirm dialogs, drawers,
// and popovers (Combobox, menus). Ensures Escape always dismisses ONLY the
// topmost open layer and stacked modals coordinate focus trapping cleanly.

/**
 * Create an isolated overlay stack (exported for unit tests; browser code
 * uses the default `overlayStack` / `registerOverlayLayer` below).
 */
export function createOverlayStack() {
  /** @type {Array<{ id: number; kind: string; onDismiss: () => void }>} */
  let layers = []
  let nextId = 1

  function top() {
    return layers.length ? layers[layers.length - 1] : null
  }

  function topOfKind(kind) {
    for (let i = layers.length - 1; i >= 0; i -= 1) {
      if (layers[i].kind === kind) return layers[i]
    }
    return null
  }

  function push({ kind = 'modal', onDismiss }) {
    const id = nextId++
    const entry = { id, kind, onDismiss }
    layers = [...layers, entry]
    return {
      id,
      isTop: () => top()?.id === id,
      isTopOfKind: () => topOfKind(kind)?.id === id,
      remove: () => {
        const before = layers.length
        layers = layers.filter((layer) => layer.id !== id)
        return layers.length !== before
      },
    }
  }

  function dismissTop() {
    const current = top()
    if (!current) return false
    current.onDismiss()
    return true
  }

  function size() {
    return layers.length
  }

  function reset() {
    layers = []
  }

  return { push, top, topOfKind, dismissTop, size, reset }
}

export const overlayStack = createOverlayStack()

let escapeAttached = false

function onDocumentKeyDown(event) {
  if (event.key !== 'Escape' || event.defaultPrevented) return
  if (!overlayStack.size()) return
  event.preventDefault()
  overlayStack.dismissTop()
}

function syncDocumentListener() {
  if (typeof document === 'undefined') return
  if (overlayStack.size() > 0 && !escapeAttached) {
    document.addEventListener('keydown', onDocumentKeyDown)
    escapeAttached = true
  } else if (overlayStack.size() === 0 && escapeAttached) {
    document.removeEventListener('keydown', onDocumentKeyDown)
    escapeAttached = false
  }
}

/**
 * Register a dismissible overlay layer on the shared document stack.
 * Call `handle.remove()` on unmount/close.
 */
export function registerOverlayLayer({ kind = 'modal', onDismiss }) {
  const handle = overlayStack.push({ kind, onDismiss })
  syncDocumentListener()
  return {
    id: handle.id,
    isTop: handle.isTop,
    isTopOfKind: handle.isTopOfKind,
    remove: () => {
      const removed = handle.remove()
      syncDocumentListener()
      return removed
    },
  }
}
