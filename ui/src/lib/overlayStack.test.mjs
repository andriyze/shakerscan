import assert from 'node:assert/strict'
import test from 'node:test'

import { createOverlayStack } from './overlayStack.mjs'

test('Escape dismisses only the topmost layer (Combobox inside Modal)', () => {
  const stack = createOverlayStack()
  const dismissed = []

  const modal = stack.push({ kind: 'modal', onDismiss: () => dismissed.push('modal') })
  const combobox = stack.push({ kind: 'popover', onDismiss: () => dismissed.push('combobox') })

  assert.equal(modal.isTop(), false)
  assert.equal(modal.isTopOfKind(), true)
  assert.equal(combobox.isTop(), true)

  // First Escape closes only the combobox, never the parent modal.
  assert.equal(stack.dismissTop(), true)
  assert.deepEqual(dismissed, ['combobox'])

  combobox.remove()
  assert.equal(modal.isTop(), true)

  // Second Escape closes the modal.
  assert.equal(stack.dismissTop(), true)
  assert.deepEqual(dismissed, ['combobox', 'modal'])
  modal.remove()
  assert.equal(stack.dismissTop(), false)
})

test('stacked modals track topmost modal for both Escape and focus trap ownership', () => {
  const stack = createOverlayStack()
  const dismissed = []

  const parentModal = stack.push({ kind: 'modal', onDismiss: () => dismissed.push('parent') })
  const confirmModal = stack.push({ kind: 'modal', onDismiss: () => dismissed.push('confirm') })

  assert.equal(parentModal.isTopOfKind(), false)
  assert.equal(confirmModal.isTopOfKind(), true)

  stack.dismissTop()
  assert.deepEqual(dismissed, ['confirm'])
  confirmModal.remove()

  assert.equal(parentModal.isTopOfKind(), true)
  stack.dismissTop()
  assert.deepEqual(dismissed, ['confirm', 'parent'])
})

test('out-of-order removal preserves stack ordering and idempotent remove', () => {
  const stack = createOverlayStack()
  const dismissed = []

  const first = stack.push({ kind: 'modal', onDismiss: () => dismissed.push('first') })
  const second = stack.push({ kind: 'popover', onDismiss: () => dismissed.push('second') })
  const third = stack.push({ kind: 'popover', onDismiss: () => dismissed.push('third') })

  assert.equal(second.remove(), true)
  assert.equal(second.remove(), false)
  assert.equal(stack.size(), 2)
  assert.equal(third.isTop(), true)

  stack.dismissTop()
  assert.deepEqual(dismissed, ['third'])
  third.remove()

  assert.equal(first.isTop(), true)
  first.remove()
  assert.equal(stack.size(), 0)
})
