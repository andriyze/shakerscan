import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const read = (file) => readFileSync(path.join(root, file), 'utf8')

test('the services table keeps a minimum width so it scrolls on a phone instead of squeezing', () => {
  const view = read('src/app/exposure/ServicesView.tsx')
  const table = view.match(/<div className="overflow-x-auto"><table className="([^"]+)"><thead[^>]*><tr>\{\['Listener'/)
  assert.ok(table, 'the listener table sits in a horizontal scroller')
  const classes = table[1].split(' ')
  assert.ok(classes.includes('w-full'), 'fills a wide screen')
  const min = classes.find((name) => /^min-w-\[/.test(name))
  assert.ok(min, 'has a minimum width for the scroller to act on')
  const [, value, unit] = min.match(/^min-w-\[(\d+(?:\.\d+)?)(rem|px)\]$/)
  const px = unit === 'rem' ? Number(value) * 16 : Number(value)
  // Wider than a phone (so six columns do not squeeze), narrower than a laptop's content column
  // beside the sidebar (so the Inspect column does not hide behind a scroll there).
  assert.ok(px >= 560 && px <= 704, `${min} is ${px}px`)
})

test('the target kind label holds phrasing content only', () => {
  const view = read('src/app/exposure/ServicesView.tsx')
  const label = view.match(/<label className="[^"]*">Target kind[^]*?<\/label>/)
  assert.ok(label)
  assert.doesNotMatch(label[0], /<div\b/)
  assert.match(label[0], /<span className="mt-1 block"><Select\b/)
  // Select renders a <span> wrapper, so it is valid inside a <label> too.
  assert.match(read('src/components/ui/Select.tsx'), /return \(\s*<span className=/)
})

test('the route error boundary shows the digest, never the raw message', () => {
  const page = read('src/app/error.tsx')
  assert.doesNotMatch(page, /\{\s*error(?:\?)?\.message\s*\}/)
  assert.doesNotMatch(page, /error(?:\?)?\.(?:message|stack)\s*&&/)
  assert.match(page, /error\?\.digest && \(/)
  assert.match(page, /\{error\.digest\}/)
  assert.match(page, /Something went wrong/)
  assert.match(page, /onClick=\{\(\) => reset\(\)\}[^]*?Try again/)
  for (const file of ['src/app/settings/arsenal/error.tsx']) {
    assert.doesNotMatch(read(file), /error(?:\?)?\.message/, file)
  }
})

test('Select merges a caller style and class without losing its own', () => {
  const select = read('src/components/ui/Select.tsx')
  // The caller's style is spread after the appearance reset, so it can add properties, and the
  // caller's className comes last in the class list.
  assert.match(select, /\{ error, fullWidth = true, className = '', style, children, \.\.\.props \}/)
  assert.match(select, /style=\{\{ WebkitAppearance: 'none', appearance: 'none', \.\.\.style \}\}/)
  assert.match(select, /className=\{cn\(fieldClasses\(error\), 'appearance-none pr-9', fullWidth && 'w-full', className\)\}/)
  // `style` is taken out of props, so the later spread cannot overwrite the merged object.
  assert.ok(select.indexOf('{...props}') > select.indexOf('style={{'))
  // The global reset sits in the base layer, below utilities, so a caller class still wins.
  const css = read('src/app/globals.css')
  const rule = css.indexOf('select.appearance-none {')
  assert.ok(rule > 0)
  const opened = css.slice(css.lastIndexOf('@layer', rule), rule)
  assert.match(opened, /^@layer base \{/)
  assert.doesNotMatch(opened, /\n\}/, 'the base layer is still open at the rule')
})
