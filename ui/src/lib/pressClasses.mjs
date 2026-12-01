// `press` (globals.css) sets the element's whole transition-property list: colors, opacity and
// the 0.97 scale. A caller's transition-property class (transition, transition-colors,
// transition-[...], also behind a variant such as hover:) would replace that list, so the press
// would snap and a disabled fade would jump. Duration, easing and transition-none are kept.
const TRANSITION_PROPERTY = /^(?:[\w-]+:)*!?transition(?:-(?:colors|opacity|transform|shadow|all|\[[^\]]*\]|\([^)]*\)))?!?$/

export function withoutTransitionProperty(className) {
  if (!className) return ''
  return className.split(/\s+/).filter((name) => name && !TRANSITION_PROPERTY.test(name)).join(' ')
}
