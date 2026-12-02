import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

import { scrollBehavior } from '../src/lib/motion.mjs'
import { withoutTransitionProperty } from '../src/lib/pressClasses.mjs'

// The motion rules of docs/ui-guidelines.md that a source scan can check.
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const read = (file) => readFileSync(path.join(root, file), 'utf8')

function sources(dir) {
  return readdirSync(path.join(root, dir), { withFileTypes: true }).flatMap((entry) => {
    const rel = path.join(dir, entry.name)
    if (entry.isDirectory()) return sources(rel)
    return /\.(tsx?|mjs|css)$/.test(entry.name) && !/\.test\./.test(entry.name) ? [rel] : []
  })
}

const files = sources('src').map((file) => [file, read(file)])
const offenders = (pattern) => files.filter(([, text]) => pattern.test(text)).map(([file]) => file)

test('nothing uses transition-all, ease-in or a duration of 300ms or more', () => {
  assert.deepEqual(offenders(/\btransition-all\b/), [])
  // A class or a curve keyword; the theme's own `--ease-in: initial;` (which removes it) is not one.
  assert.deepEqual(offenders(/(?<![\w-])ease-in(?![\w:-])/), [])
  assert.deepEqual(offenders(/\bduration-(?:[3-9]\d\d|\d{4,}|\[\s*(?:0?\.[3-9]|[1-9]\d*(?:\.\d+)?)s\s*\]|\[[3-9]\d\dms\])/), [])
})

test('no transition on a layout or shadow property', () => {
  // A width, height, position, margin or shadow transition re-lays out or repaints each frame.
  assert.deepEqual(offenders(/transition-\[[^\]]*(?:width|height|top|left|margin|padding|box-shadow)/), [])
  assert.deepEqual(offenders(/transition(?:-property)?:\s*[^;]*(?:width|height|top|margin|box-shadow)/), [])
})

test('scripted scrolls respect reduced motion', () => {
  assert.deepEqual(offenders(/behavior:\s*['"]smooth['"]/), [])
  assert.equal(scrollBehavior(() => ({ matches: true })), 'auto')
  assert.equal(scrollBehavior(() => ({ matches: false })), 'smooth')
  assert.equal(scrollBehavior(undefined), 'auto')
})

test('the theme carries the motion tokens, the touch-safe hover and reduced motion', () => {
  const css = read('src/app/globals.css')
  assert.match(css, /--ease-out: cubic-bezier\(0\.23, 1, 0\.32, 1\);/)
  assert.match(css, /--ease-in: initial;/)
  for (const [name, ms] of [['press', 120], ['tip', 160], ['pop', 180], ['panel', 220]]) {
    assert.match(css, new RegExp(`--transition-duration-${name}: ${ms}ms;`))
  }
  // Hover only where some input hovers (touch-only screens get no sticky hover), and not gated on
  // the primary pointer, which is touch on a tablet with a trackpad attached.
  assert.match(css, /@custom-variant hover \{\s*@media \(any-hover: hover\) \{\s*&:hover \{/)
  assert.doesNotMatch(css, /pointer: fine/)
  assert.doesNotMatch(css, /@custom-variant hover \{\s*@media \(hover: hover\)/)
  assert.match(css, /@utility press \{[^]*?scale: 0\.97;/)
  // The press owns the transition list: colors, gradient stops, opacity (the disabled fade) and
  // scale all animate, each listed once.
  const pressList = css.match(/@utility press \{\s*transition-property: ([^;]+);/)
  assert.ok(pressList, 'press declares its transition-property first')
  const listed = pressList[1].split(',').map((name) => name.trim())
  for (const property of ['color', 'background-color', 'border-color', 'outline-color', 'text-decoration-color',
    'fill', 'stroke', '--tw-gradient-from', '--tw-gradient-via', '--tw-gradient-to', 'opacity', 'scale']) {
    assert.ok(listed.includes(property), `press transitions ${property}`)
  }
  assert.equal(new Set(listed).size, listed.length)
  assert.match(css, /transition-duration: var\(--transition-duration-press\);/)
  assert.match(css, /@utility pop-in \{[^]*?@starting-style \{\s*opacity: 0;\s*scale: 0\.95;/)
  assert.match(css, /&\[data-instant\] \{\s*transition: none;/)
  const reduced = css.slice(css.indexOf('@media (prefers-reduced-motion: reduce)'))
  assert.match(reduced, /transition-property: color, background-color, border-color, outline-color, text-decoration-color, fill, stroke, opacity;/)
  assert.match(reduced, /\.press:active:not\(:disabled\) \{\s*scale: none;/)
  assert.match(reduced, /\.animate-spin \{\s*animation: var\(--animate-pulse\);/)
})

test('buttons press and menus grow from their trigger, at once from the keyboard', () => {
  const button = read('src/components/ui/Button.tsx')
  assert.match(button, /rounded-lg press /)
  // A caller's transition class must not replace the press's transition list.
  assert.match(button, /\$\{buttonClasses\(variant, size\)\} \$\{withoutTransitionProperty\(className\)\}/)
  assert.doesNotMatch(button, /\$\{buttonClasses\(variant, size\)\} \$\{className\}/)
  for (const file of ['src/components/targets/inventory/RowMenu.tsx', 'src/components/ui/Combobox.tsx',
    'src/app/findings/TriageDock.tsx', 'src/components/HttpArchiveExport.tsx']) {
    const text = read(file)
    assert.match(text, /pop-in/, file)
    assert.match(text, /origin-(?:top|bottom)/, file)
    assert.match(text, /data-instant=/, file)
    assert.match(text, /event\.detail === 0/, file)
  }
})

test('Button drops a caller transition-property class and keeps everything else', () => {
  assert.equal(withoutTransitionProperty(undefined), '')
  assert.equal(withoutTransitionProperty(''), '')
  assert.equal(withoutTransitionProperty('w-full transition-colors mt-2'), 'w-full mt-2')
  for (const name of ['transition', 'transition-colors', 'transition-opacity', 'transition-transform',
    'transition-shadow', 'transition-all', 'transition-[color,opacity]', 'hover:transition-colors',
    'md:hover:transition-opacity', '!transition-colors', 'transition-colors!', 'transition-(--my-props)']) {
    assert.equal(withoutTransitionProperty(`px-2 ${name}`), 'px-2', name)
  }
  // Not a transition-property list: timing, opting out entirely, and look-alike names survive.
  for (const name of ['duration-200', 'ease-out', 'delay-75', 'transition-none', 'transition-discrete',
    'motion-safe:duration-150', 'no-transition-colors']) {
    assert.equal(withoutTransitionProperty(`px-2 ${name}`), `px-2 ${name}`, name)
  }
})
