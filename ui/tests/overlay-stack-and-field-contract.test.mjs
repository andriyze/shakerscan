import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const read = (file) => readFileSync(path.join(root, file), 'utf8')

test('modals and Combobox share the LIFO overlayStack instead of competing Escape listeners', () => {
  const modalA11y = read('src/components/ui/useModalA11y.ts')
  const combobox = read('src/components/ui/Combobox.tsx')

  assert.match(modalA11y, /registerOverlayLayer\(\{\s*kind:\s*'modal'/)
  assert.match(modalA11y, /layer\.isTopOfKind\(\)/, 'Tab focus trap belongs only to the topmost modal')
  assert.doesNotMatch(modalA11y, /e\.key === 'Escape'/, 'Modal Escape is coordinated solely by overlayStack')

  assert.match(combobox, /registerOverlayLayer\(\{\s*kind:\s*'popover'/)
  assert.doesNotMatch(combobox, /stopImmediatePropagation/, 'Combobox uses overlayStack instead of capture-phase event hijacking')
})

test('Modal surfaces scroll-overflow affordance using reduced-motion-safe scrollBehavior', () => {
  const modal = read('src/components/ui/Modal.tsx')
  assert.match(modal, /measureScrollOverflow/)
  assert.match(modal, /nextModalScrollTop/)
  assert.match(modal, /scrollBehavior\(\)/)
  assert.match(modal, /data-modal-body="true"/)
  assert.match(modal, /data-modal-scroll-cue="true"/)
  assert.doesNotMatch(modal, /behavior:\s*['"]smooth['"]/)
})

test('FIELD_BASE provides CSS-native aria-invalid highlighting and form primitives never clobber aria-invalid', () => {
  const input = read('src/components/ui/Input.tsx')
  const textarea = read('src/components/ui/Textarea.tsx')
  const select = read('src/components/ui/Select.tsx')

  assert.match(input, /aria-\[invalid=true\]:border-red-500\/80/)
  assert.match(input, /aria-\[invalid=true\]:ring-1/)
  assert.match(input, /export function isAriaInvalid/)

  for (const [name, source] of [['Input', input], ['Textarea', textarea], ['Select', select]]) {
    assert.match(source, /isAriaInvalid/, `${name} reads aria-invalid injected by <Field error=...>`)
    assert.ok(
      source.lastIndexOf('aria-invalid=') > source.indexOf('{...props}'),
      `${name} sets aria-invalid after {...props} so props cannot overwrite it`,
    )
  }
})
