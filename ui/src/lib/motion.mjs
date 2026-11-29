// How a scripted scroll moves: smoothly, unless the person asked their system for reduced motion.
// Pass the result as `behavior` to scrollTo/scrollIntoView instead of a literal 'smooth'.
export function scrollBehavior(media = globalThis.matchMedia) {
  if (typeof media !== 'function') return 'auto'
  return media('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth'
}
