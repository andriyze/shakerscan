#!/usr/bin/env bash
# Configure this checkout to use the repository's .githooks/pre-push gate.
set -euo pipefail
ROOT="$(git rev-parse --show-toplevel)"
git -C "$ROOT" config core.hooksPath .githooks
chmod +x "$ROOT/.githooks/pre-push"
echo "Configured core.hooksPath=.githooks for $ROOT"
