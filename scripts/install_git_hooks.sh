#!/usr/bin/env bash
# Configure this checkout to use the repository's .githooks/pre-push gate.
#
# Setting core.hooksPath disables every hook in the current hooks directory. When another
# hooksPath is configured, or the default hooks directory holds active hooks, this refuses and
# names them; pass --force to replace them anyway.
set -euo pipefail
FORCE=0
for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
    -h|--help) echo "usage: $0 [--force]"; exit 0 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

ROOT="$(git rev-parse --show-toplevel)"
current="$(git -C "$ROOT" config --get core.hooksPath || true)"
if [ "$current" = ".githooks" ]; then
  chmod +x "$ROOT/.githooks/pre-push"
  echo "core.hooksPath is already .githooks for $ROOT"
  exit 0
fi

conflicts=()
if [ -n "$current" ]; then
  conflicts+=("core.hooksPath is set to '$current'")
else
  hooks_dir="$(git -C "$ROOT" rev-parse --git-path hooks)"
  case "$hooks_dir" in /*) ;; *) hooks_dir="$ROOT/$hooks_dir" ;; esac
  if [ -d "$hooks_dir" ]; then
    for hook in "$hooks_dir"/*; do
      [ -f "$hook" ] || continue
      case "$hook" in *.sample) continue ;; esac
      conflicts+=("active hook $hook")
    done
  fi
fi

if [ "${#conflicts[@]}" -gt 0 ] && [ "$FORCE" != 1 ]; then
  echo "Refusing to set core.hooksPath=.githooks: it would disable your existing hooks:" >&2
  for conflict in "${conflicts[@]}"; do
    echo "  - $conflict" >&2
  done
  echo "Chain them from .githooks yourself, or rerun with --force to replace them." >&2
  exit 1
fi
if [ "${#conflicts[@]}" -gt 0 ]; then
  echo "warning: --force given; these hooks no longer run:" >&2
  for conflict in "${conflicts[@]}"; do
    echo "  - $conflict" >&2
  done
fi

git -C "$ROOT" config core.hooksPath .githooks
chmod +x "$ROOT/.githooks/pre-push"
echo "Configured core.hooksPath=.githooks for $ROOT"
