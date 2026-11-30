# Release process

**Status:** current immutable-candidate publication process; revised 2026-11-28.

ShakerScan releases use one immutable source commit and one set of image digests. Protecting
`main`, building, accepting, publishing, and moving the stable channel are separate gates, and each
gate runs *before* the change it guards becomes visible to anyone.

## 0. Repository controls

`.github/rulesets/main.json` is the source of truth for how `main` is protected. It requires a pull
request, resolved review threads, linear history, no bypass actors, and three required checks that
report on every pull request:

| Check | Workflow | What it proves |
| --- | --- | --- |
| `commit-policy` | `commit-policy.yml` | A `release:` commit carries only metadata (`VERSION`, notes, ledger, `install/STABLE_VERSION`). |
| `python-suite` | `python-suite.yml` | Backend, release, and shared-contract changes run the complete partitioned Python suite and static gates from the locked dependency set. UI source-only changes run focused UI-facing Python contracts. The suite runs as four parallel shards; this job passes only when every shard and the static gates passed and the shard manifests cover every test file exactly once, and it publishes the single merged report. |
| `smoke` | `e2e-pr.yml` | Backend pull requests run the relevant E2E area when its ownership is isolated, or all five for shared and mixed changes, plus real-stack browser acceptance and the five-image vulnerability gate. UI source-only pull requests run UI unit/build and mocked browser contracts without building the scanner stack. UI image or dependency changes keep the stack and image gate. The merge queue checks combined source with UI unit/build and mocked browser contracts. The work runs as four parallel shards (`dast`, `core`, `browser`, `images`), each on its own stack built by `./scanner.sh build` with layers restored from the Actions cache main keeps warm; this job passes only when every shard passed and the union of their E2E scorecards meets the same completeness requirements. |

Pull requests and merge groups are scoped first by a `changes` job (`scripts/ci_smoke_scope.py`,
`pr_scope`). A change limited to `docs/**` (outside `docs/generated/`) and top-level `*.md` that
the installer does not ship (`README.md` and `AGENTS.md` are in `install/MANIFEST.sha256`) is
`docs`: `commit-policy`, the static gates, the public repository hygiene check and every test that
reads the changed files run, and the Python shards, the PostgreSQL job, the smoke shards, CodeQL,
`ssh-runtime` and the data lifecycle `acceptance` are skipped. Adding workflow metadata
(`.github/workflows/**`, `ISSUE_TEMPLATE`, `rulesets`, `CODEOWNERS`, `dependabot.yml`) makes it
`workflows`, which adds actionlint, the workflow contract tests and CodeQL's Actions analysis. Any
other path, including the workflows that define these scoped jobs, composite actions, the CodeQL
config and requirement locks, is `code` and runs everything. `python-suite` and `smoke` always
report and fail unless the change was classified and its scope's jobs passed. Pushes to `main` and
the release workflows are unscoped.

Each E2E scorecard records per-area execution time. The candidate reuses a complete
`python-suite` report for its exact SHA. For a UI source-only
or metadata-only commit, it runs the complete suite inside the candidate image. Certification
runs every E2E area and the vulnerability gate on the final
multi-architecture manifests with attestation, and adds what only
final images can prove: the recall benchmark, the fault receipts, and the upgrade rehearsal. The
pull-request check exists so those repeats confirm rather than discover: between 2.0.0 and 2.2.0,
fifty-six of sixty candidates failed on gates no pull request had run. The PR check tolerates only
the rows the release owner recorded as declared debt (printed as warnings); a candidate dispatched
without `waive_e2e_debt` fails on exactly those rows. `v2-contracts.yml` is a manual stack
acceptance and runs nothing on pull requests.

A committed ruleset is a promise until it is imported. Apply and verify it with:

```bash
python3 scripts/apply_main_ruleset.py --apply    # create or update the live ruleset from the file
python3 scripts/apply_main_ruleset.py --check    # exit 1 when main is under-protected
```

The **Release candidate** workflow runs the same `--check` and refuses to build from an
unprotected `main`. The ruleset does not require an approving reviewer; CODEOWNERS routes review
requests only. Store Docker Hub credentials as repository secrets.

## 1. Freeze and build a candidate

Merge the intended commit through protected `main`, obtain successful exact-SHA CodeQL, then run
**Release candidate** with `version`, the exact 40-character SHA, and the CodeQL run ID. The
workflow is named **CodeQL analysis**; look the run up by name for the exact SHA, because a stale
default-setup record called "CodeQL" also exists and makes the bare name ambiguous:

```bash
gh run list --commit "$SHA" --json databaseId,workflowName,conclusion \
  --jq '.[] | select(.workflowName == "CodeQL analysis" and .conclusion == "success") | .databaseId'
```

Optional
real-fleet Scan parity, Model Intake physical acceptance, and Connected Device physical acceptance
run IDs may be supplied when those support boundaries are being qualified.

The workflow verifies every supplied workflow identity, conclusion, and head SHA; checks that
`install/MANIFEST.sha256` is current and that `main` is protected; reuses the `python-suite` report
and its database-backed (`postgres` job) report for the exact SHA (running them only when a
UI-only or metadata-only merge skipped the full suite); runs
the installer smoke, the external wire ceilings, and the native builds; bakes version plus source revision into `/opt/shakerscan/release-manifest.json`;
pushes only `candidate-<sha>-<run-id>` multi-architecture manifests; and uploads
`release-candidate-receipt.json`. The receipt binds the five final image digests (scanner, API, UI, Model Intake signer, Model Intake), the signed
provenance verification, and the digest of the installer manifest. Each platform build publishes
BuildKit provenance and an SBOM; the final multi-architecture digests receive GitHub/Sigstore build
attestations that are verified immediately. Vulnerability scans of the five final manifests run in
parallel with certification; both must succeed for the run to be promotable.

Certification runs the exact-manifest installed-stack E2E, the stateful previous-stable upgrade and
rollback (baseline digests read from `RELEASES.md`), the preservation matrix, the DAST recall
benchmark, and the fault receipts, then seals the receipt. It starts as soon as the manifests
exist, in parallel with the installed-stable upgrade, the seeded upgrade-path sweep, the image
scans, and the `sbom` job, which exports the release SBOMs of the final digests (see
`docs/sbom.md`). The `promotable` job publishes the promotion-ready receipt artifact only after
all of them passed and the exported SBOMs matched the certified digests.

Release certification requires complete candidate image bindings on E2E, DAST, and fault receipts.
The installed-stack runner inspects the digest-addressed images and every running application
container before and after testing, and verifies the baked API release identity. Source-checkout
diagnostics and caller-supplied digest claims cannot certify a release.

Never deploy by a mutable version or `latest` during acceptance. Use the candidate tag or, for the
strongest binding, the digests in the receipt. Any application-code change creates a new candidate
SHA and requires a new candidate build.

## 2. Optional physical support-boundary acceptance

Operators may qualify Model Intake KVM, an authorized physical Connected Device, or a clean
hosted-installer control plane with multiple broker VPS nodes on the exact candidate digest. These
receipts exercise host-specific support boundaries; they are optional operational evidence, not a
release-promotion requirement. An omitted receipt is recorded as not run, never passed.

## 3. Publish the immutable version

Run **Promote release** with the version, candidate SHA, and candidate workflow run ID. The workflow
verifies that the candidate run succeeded for the exact SHA, downloads its receipt, checks the
installer manifest digest against the checked-out tree, compares every registry digest, re-verifies
every signed provenance attestation, downloads the candidate's SBOM export and binds it to the
certified receipt, signs the SBOM index and the SBOM archive, creates version tags from those
digests, and creates an **annotated** `v<version>` git tag on the candidate commit. It performs no
build, no test, and no SBOM generation, so it takes minutes. The GitHub Release attaches
`release-image-lock.env` (five image digests plus `RUNTIME_MANIFEST_SHA256`) and the certified
`release-candidate-receipt.json` as loose files under those exact names, so the evidence outlives
workflow-artifact retention, and `shakerscan-<version>-sbom.tar.gz` with its `.sha256` and
`.sigstore.json`. The individual SPDX/CycloneDX catalogs and `sbom-*` files are inside that archive
and, from 2.15.2 on, are not attached separately. The published-release check below adds
`public-smoke-receipt.json`, so a release carries exactly six assets. `latest` and the installer
remain unchanged.

Promotion must happen within the candidate artifact's 30-day retention; afterwards, cut a new
candidate. Expired `candidate-*` tags are removed by the **Candidate tag cleanup** workflow, which
is a dry run unless dispatched with `delete: true`.

## 4. Published-release check and stable promotion

The certified digests were tested by the candidate run; the published release is checked, not
retested. Promote release's `published-check` job runs `scripts/public_install_smoke.sh <version>`
right after publishing. It proves that the release's lock is the one derived from the certified
receipt, that the `v<version>` tag is the certified commit, that every `<image>:<version>` tag
resolves to and pulls by the certified digest, that the scanner and API images report the version
and commit, and that the public curl installer, asked for this version, installs it with the same
lock (the installer verifies every runtime file against `install/MANIFEST.sha256` and the manifest
against the lock). It starts no stack. It attaches the content-free
`public-smoke-receipt.json` (`shakerscan-public-smoke/v3`) to the release and prints its URL,
hash, and the stable-promotion command in the run summary.

What still covers a running install: the candidate's frozen-source installer smoke and installed
upgrade on the same tree, and its installed-stack E2E on the same digests. What the check accepts
as a risk: a defect that only appears when a stack is started from the published tags and that the
frozen-source installer smoke of the same tree does not show.

Then run **Promote stable channel** with the version and that receipt. In this order, the workflow:

1. validates the receipt schema, hash, source SHA, and image digests against the release lock;
2. moves each `latest` alias to the already-published version digest without rebuilding;
3. pushes a `release/stable-<version>` branch that bumps `install/STABLE_VERSION` and prints the
   `gh pr create` command in the run summary.
   The same commit records the version's RELEASES.md ledger row via
   `scripts/record_release_ledger.py`, from the release's `release-image-lock.env` and source
   commit, so the channel never moves ahead of the ledger the upgrade smoke reads its
   baseline from.

Open and merge that pull request last. The hosted installer resolves `install/STABLE_VERSION`
from `main` at request time, so the merge is the public promotion; every gate above has already
run by then. The Cloudflare worker serves the bootstrap script from the resolved release tag, so
`main` no longer carries live installer code.

## Stop conditions

Stop and cut a new candidate for any identity mismatch, stale fleet, failed or missing coverage,
heartbeat authority loss, migration failure, digest drift, build-receipt mismatch, manifest
mismatch, unaccepted high/critical dependency finding, or published-release check failure. Roll back by
pinning the previous immutable version/digest; do not overwrite an existing version tag.
