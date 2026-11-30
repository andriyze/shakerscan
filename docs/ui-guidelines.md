# UI guidelines: motion and interaction

**Status:** maintained UI guideline for every change under `ui/src`; written 2026-11-29.

Small details decide whether the UI feels solid or cheap. These rules apply to every change under
`ui/src`; `ui/tests/ui-motion.test.mjs` checks the ones a source scan can see.

## When something moves

- Animate only to give feedback (a press, a menu opening from its button), to show where
  something came from, or to show a change of state. Never for decoration.
- Actions people repeat all day stay instant: switching pages or tabs, paging a table, sorting,
  filtering, and anything opened from the keyboard.

## Easing and timing

Use the tokens in `ui/src/app/globals.css`, never a hand-written curve or time:

| Token | Tailwind class | Use |
| --- | --- | --- |
| `--ease-out` `cubic-bezier(0.23, 1, 0.32, 1)` | `ease-out` (also the default for `transition-*`) | anything entering or leaving |
| `--ease-in-out` | `ease-in-out` | something moving across the screen, such as a switch's knob |
| `--transition-duration-press` 120ms | `duration-press` | button presses |
| `--transition-duration-tip` 160ms | `duration-tip` | tooltips |
| `--transition-duration-pop` 180ms | `duration-pop` | menus, popovers, dropdowns |
| `--transition-duration-panel` 220ms | `duration-panel` | panels, drawers, progress |

- There is no `ease-in` (the theme removes it): a UI that starts slowly feels like it lags.
- Everything finishes in under 300ms.
- A tooltip may wait before it first appears; once one is showing, its neighbours open at once.

## What may animate

- Only `transform` (Tailwind's `scale`, `translate`, `rotate`) and `opacity`. Never width,
  height, top, margin or box-shadow, and never `transition-all`. A progress bar grows with
  `scaleX`, not `width`.
- Nothing scales from 0; a menu starts at `0.95`.
- A popover grows from its trigger: set `origin-top-right`, `origin-bottom` and so on to the side
  the trigger is on. A modal stays centred.
- Prefer transitions to `@keyframes` for anything that can be interrupted (a menu opened and
  closed quickly). Keyframes are for loops that cannot be interrupted, such as a spinner, and
  those stay fast.

## Ready-made utilities

- `press` on a button: shrinks to 0.97 while held (`Button` has it).
- `pop-in` on a menu or popover panel: fades in and grows from 0.95 in 180ms when it appears and
  closes at once. Add `data-instant` when the menu was opened from the keyboard (a click with
  `event.detail === 0`, or a key handler) so it appears without animating. `RowMenu` and
  `Combobox` show the pattern.
- `scrollBehavior()` from `@/lib/motion.mjs` for `scrollTo`/`scrollIntoView`, instead of a literal
  `'smooth'`.

## Touch and reduced motion

- `hover:` only applies on a device that hovers with a fine pointer (a mouse or trackpad); the
  theme redefines the variant, so a tap on a phone never leaves a hover style stuck.
- With reduced motion requested, nothing moves: transitions keep colours and opacity only, menus
  fade without growing, spinners become a slow fade and scripted scrolls jump.

## Checking a change

Look at new motion slowed down (Chrome DevTools, Animations panel, 25% or 10%), and look again
the next day with fresh eyes.
