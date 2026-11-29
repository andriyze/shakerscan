#!/usr/bin/env bash
# Published-release check, run by release.yml right after promotion.
#
# The candidate run and acceptance tested the certified image digests; nothing is retested here.
# This proves that what a new user receives IS those digests:
#   1. the release's loose `release-candidate-receipt.json` is certified for VERSION and the
#      release's `release-image-lock.env` is exactly the lock derived from it;
#   2. the git tag vVERSION points at the certified commit;
#   3. every `<image>:VERSION` tag resolves to the certified digest and pulls by that digest;
#   4. the pulled scanner and API images report VERSION and the certified commit;
#   5. the public installer, asked for VERSION, installs this version with the same image lock
#      (it verifies every runtime file against the tag's MANIFEST.sha256 and that manifest against
#      the lock's RUNTIME_MANIFEST_SHA256).
# It starts no stack: the installed-stack E2E of the candidate run covers the running services.
set -euo pipefail

VERSION="${1:?usage: scripts/public_install_smoke.sh VERSION [receipt.json]}"
RECEIPT="${2:-public-smoke-receipt.json}"
REPOSITORY="${GITHUB_REPOSITORY:-andriyze/shakerscan}"
# Overridable only so the offline contract test can run this against a local tree.
INSTALL_URL="${SHAKERSCAN_PUBLIC_INSTALL_URL:-https://install.shakerscan.com}"
ASSET_ROOT="${SHAKERSCAN_RELEASE_ASSET_ROOT:-https://github.com/${REPOSITORY}/releases/download}"
TAG_REMOTE="${SHAKERSCAN_PUBLIC_TAG_REMOTE:-https://github.com/${REPOSITORY}.git}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RETRY="$ROOT_DIR/scripts/retry-command.sh"

[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.-]+)?$ ]] || {
    echo "published check: invalid version $VERSION" >&2
    exit 1
}
WORK="$(mktemp -d "${TMPDIR:-/tmp}/shakerscan-published-check.XXXXXX")"
WORK="$(cd "$WORK" && pwd -P)"
trap 'rm -rf "$WORK"' EXIT

fail() {
    echo "published check: $*" >&2
    exit 1
}

fetch() {
    curl --fail --silent --show-error --location --proto '=https,file' --tlsv1.2 \
        --retry 4 --retry-delay 5 --retry-all-errors "$1" --output "$2"
}

# 1. The certified receipt and the lock published with the release.
fetch "$ASSET_ROOT/v${VERSION}/release-candidate-receipt.json" "$WORK/receipt.json"
fetch "$ASSET_ROOT/v${VERSION}/release-image-lock.env" "$WORK/release-image-lock.env"
jq -e --arg version "$VERSION" '
    .schema_version == "shakerscan-release-candidate/v2"
    and .version == $version
    and (.candidate_sha | test("^[0-9a-f]{40}$"))
    and .certification.status == "pass"
    and .certification.images == .images
    and ([.images.scanner, .images.api, .images.ui, .images.signer, .images.model_intake]
         | all(test("^sha256:[0-9a-f]{64}$")))
    and (.runtime_manifest_sha256 | test("^[0-9a-f]{64}$"))
' "$WORK/receipt.json" >/dev/null || fail "the release receipt is not a certified receipt for $VERSION"
source_sha="$(jq -r '.candidate_sha' "$WORK/receipt.json")"
jq -r '
    "SCANNER_IMAGE=shakerscan/shakerscan-scanner@" + .images.scanner,
    "API_IMAGE=shakerscan/shakerscan-api@" + .images.api,
    "UI_IMAGE=shakerscan/shakerscan-ui@" + .images.ui,
    "SIGNER_IMAGE=shakerscan/shakerscan-model-intake-signer@" + .images.signer,
    "MODEL_INTAKE_IMAGE=shakerscan/shakerscan-model-intake@" + .images.model_intake,
    "RUNTIME_MANIFEST_SHA256=" + .runtime_manifest_sha256
' "$WORK/receipt.json" > "$WORK/expected-lock.env"
cmp -s "$WORK/expected-lock.env" "$WORK/release-image-lock.env" || \
    fail "release-image-lock.env differs from the lock derived from the certified receipt"

# 2. The tag a user installs from is the certified commit.
tag_sha="$(git ls-remote "$TAG_REMOTE" "refs/tags/v${VERSION}^{}" | awk '{print $1}')"
[[ "$tag_sha" == "$source_sha" ]] || fail "tag v$VERSION points at '${tag_sha}', not the certified $source_sha"

# 3 and 4. Each published version tag serves the certified digest and pulls by it.
# The lock is read on descriptor 3 so no command in the loop can consume it.
while IFS='=' read -r variable locked <&3; do
    [[ "$variable" == *_IMAGE ]] || continue
    image="${locked%@*}"
    digest="${locked##*@}"
    published="$("$RETRY" docker buildx imagetools inspect "${image}:${VERSION}" \
        | awk '$1 == "Digest:" && !found {print $2; found=1}')"
    [[ "$published" == "$digest" ]] || fail "${image}:${VERSION} resolves to '${published}', not $digest"
    "$RETRY" docker pull "${image}:${VERSION}" >/dev/null
    docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "${image}:${VERSION}" \
        | grep -qx "${image}@${digest}" || fail "the pulled ${image}:${VERSION} is not $digest"
    case "$variable" in
        SCANNER_IMAGE|API_IMAGE)
            docker run --rm -e SCANNER_EXPECTED_VERSION="$VERSION" -e SCANNER_EXPECTED_REVISION="$source_sha" \
                --entrypoint python3 "$locked" /app/release_identity.py --verify >/dev/null || \
                fail "${image}@${digest} does not report version $VERSION at $source_sha"
            ;;
    esac
done 3< "$WORK/release-image-lock.env"

# 5. The public installer resolves VERSION to the same tree and lock. SHAKERSCAN_START=0: files
# only, no containers.
home="$WORK/home"
mkdir -p "$home"
fetch "$INSTALL_URL" "$WORK/installer.sh"
HOME="$home" SHAKERSCAN_HOME="$home/.shakerscan" SHAKERSCAN_BIN_DIR="$home/.local/bin" \
    SHAKERSCAN_INSTALL_VERSION="$VERSION" SHAKERSCAN_START=0 SHELL=/bin/bash \
    sh "$WORK/installer.sh" >/dev/null
[[ "$(tr -d '[:space:]' < "$home/.shakerscan/VERSION")" == "$VERSION" ]] || \
    fail "the public installer did not install $VERSION"
cmp -s "$home/.shakerscan/release-image-lock.env" "$WORK/release-image-lock.env" || \
    fail "the public installer installed a different image lock"

jq -n --arg version "$VERSION" --arg source_sha "$source_sha" \
  --arg scanner "$(sed -n 's/^SCANNER_IMAGE=//p' "$WORK/release-image-lock.env")" \
  --arg api "$(sed -n 's/^API_IMAGE=//p' "$WORK/release-image-lock.env")" \
  --arg ui "$(sed -n 's/^UI_IMAGE=//p' "$WORK/release-image-lock.env")" \
  --arg signer "$(sed -n 's/^SIGNER_IMAGE=//p' "$WORK/release-image-lock.env")" \
  --arg model_intake "$(sed -n 's/^MODEL_INTAKE_IMAGE=//p' "$WORK/release-image-lock.env")" \
  --arg tested_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" '{
  schema_version: "shakerscan-public-smoke/v3",
  version: $version,
  source_sha: $source_sha,
  images: {scanner:$scanner, api:$api, ui:$ui, signer:$signer, model_intake:$model_intake},
  tested_at: $tested_at,
  method: "published-release-check",
  scope_exclusions: [],
  checks: {
    receipt_lock_binding: "pass",
    tag_source: "pass",
    published_digests: "pass",
    manifest_pull: "pass",
    image_identity: "pass",
    installer_resolution: "pass"
  }
}' > "$RECEIPT"
echo "Published-release check passed; receipt: $RECEIPT"
