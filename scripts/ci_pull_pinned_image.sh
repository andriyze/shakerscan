#!/usr/bin/env bash
# Pull a digest-pinned Docker Hub image for CI and print the reference that was pulled.
#
#   scripts/ci_pull_pinned_image.sh mirror.gcr.io/library/postgres:18.6-alpine3.23@sha256:...
#
# The mirror (mirror.gcr.io) is tried first, then Docker Hub itself, each up to
# CI_PULL_ATTEMPTS times (3) with a growing pause. Both carry the same digest, so the image is
# byte-identical whichever source served it. The mirror can answer with a transient 429 or an
# HTML error page; several parallel CI jobs pulling the same image make that likelier. Callers run
# the printed reference, because a digest reference cannot be re-tagged to the mirror's name.
set -euo pipefail

reference="${1:?usage: ci_pull_pinned_image.sh <mirror.gcr.io/...@sha256:...>}"
case "$reference" in
  mirror.gcr.io/*@sha256:*) ;;
  *) echo "::error::expected a digest-pinned mirror.gcr.io reference, got $reference" >&2; exit 2 ;;
esac
attempts="${CI_PULL_ATTEMPTS:-3}"
pause="${CI_PULL_PAUSE_SECONDS:-10}"
docker_hub="docker.io/${reference#mirror.gcr.io/}"

for source in "$reference" "$docker_hub"; do
  for attempt in $(seq 1 "$attempts"); do
    if docker pull --quiet "$source" >&2; then
      echo "$source"
      exit 0
    fi
    echo "::warning::pull ${attempt}/${attempts} of $source failed" >&2
    if [ "$attempt" -lt "$attempts" ]; then sleep $(( pause * attempt )); fi
  done
done
echo "::error::could not pull $reference from the mirror or Docker Hub" >&2
exit 1
