# Service Intelligence

**Status:** maintained service-intelligence and Hunt-integration reference.
**Reconciled:** 2026-12-07. This document describes current behavior and known coverage gaps.

## Purpose and operator workflow

Open **Exposure** (`/exposure`). Browse matching web targets
and devices, then click any listener row to open the slide-over Service Inspector drawer. The view
shows the relationship from domain/target to address, transport/port, service/product/version,
candidate advisories, CISA KEV / EPSS signals, curated Zero Wire briefings, public exploit
references, investigation activities, and retained evidence.

The five detail tabs in the slide-over drawer are Overview, Weaknesses, Components, Activities, and
Evidence/history. Filters, target-page position and selected service are URL-backed. Search matches
**target name or locator**, not a truncated global service list. Web/AI posture scores are
deliberately not reused as service-inventory metrics. A service relationship is not a proven attack
path.

“Prepare investigation in Hunt” opens the existing Hunt draft with the owning target and a
server-derived service reference. It does not start a run, attach credentials, approve network
traffic or expand scope. An active planner is still needed. Hunt can read exactly the same
projection using `POST /hunts/{hunt_id}/query` with:

```json
{"kind":"service_intelligence","filter":{"id":"SERVICE_UUID"},"limit":1}
```

The Hunt's stored target—not a caller-supplied target ID—owns that query. Returned labels,
CVE descriptions and references are untrusted evidence data, not planner instructions.

## Implemented

- Read-only `GET /exposure/services`, target pagination and explicit evidence-window limits.
- Read-only `GET /exposure/advisories/{cve_id}` and `GET /exposure/targets/{target_id}`, and a per-CVE
  evaluation on `GET /exposure/services?advisory_id=` with no candidate cap.
- Web observations from canonical Scan `ports.discover`, `service.fingerprint`, `web.probe`
  and the baseline `http.request` action. Canonical result and content-hashed observation
  manifest validators are reused; malformed, unavailable or over-budget objects produce a warning.
- Existing device service inventory, including inconclusive UDP and `not_observed` states.
  Immutable scan locator and locator-history timestamps determine whether device observations
  are current or historical. Unknown/historical bindings cannot produce a Hunt handoff.
- Stable service-context IDs distinguish owner, observed address, transport, port and positively
  observed application origin. Device contexts also retain their observed locator generation.
  Network-only listeners and positively observed virtual-host contexts are intentionally distinct.
- Nmap method/confidence/tunnel provenance is retained. Port-table names are not product identity.
  A fresh port-only result does not refresh an old product fingerprint.
- Candidate CVEs from the existing hash-pinned, curated device advisory snapshot; the existing
  matcher remains authoritative for matching semantics. A request-local product/CPE index and
  memoization avoid matching the entire snapshot for every repeated listener.
- Explicitly typed `exploit_references` in a pinned advisory snapshot are displayed as research
  links. A vendor advisory URL is never mislabeled as an exploit. No external reference is
  downloaded, imported as a template or executed by this feature.
- Advisory activities for HTTP(S), SSH, database services, SMB, messaging and unknown protocols.
  Available capability metadata comes from the canonical registry. Compatibility is not authority:
  the actual Hunt manifest, target binding, policy, approvals, placement and budgets still decide.
- Exactly scoped active-finding associations and verbatim existing proof/verdict fields. Ambiguous
  origins/backends remain target-scoped. Existing Exposure endpoint relationships are also fixed to
  use owning target plus exact origin/path instead of root domain/path.
- Read-only Hunt query projection, service-ID filtering and snapshot/target-bound pagination cursors.
- Hunt observations from settled `ports.discover`, `service.fingerprint`, `web.probe`,
  `http.request` and `collections.replay_safe` receipts now feed the same projection as Scan
  evidence. The existing reservation store persists those content-hashed receipts atomically with
  action settlement. Reads validate owner, action, receipt, budget, frozen addresses and service
  host before normalizing; they never trust Redis replies, planner notes or result summaries.
  The source Hunt and action remain linked in evidence/history and the UI.

## Deliberate execution boundaries

Supplied-credential validation is distinct from vendor-default and common-password assessment.
The latter two are visible as **not implemented** in this workflow: generic active/network approval
must not authorize password guessing. The device authenticated-active profile is unchanged.
A future credential-assessment capability needs separately bound approval, persistent shared
per-account/per-service attempt budgets, cooldowns, lockout and health stop conditions, secret
redaction, and a deterministic authenticated-identity proof contract.

No new scanner, scan type, independent Hunt engine, vulnerability score or proof predicate is added.
This API does not perform network discovery, login attempts or exploitation on GET or on UI navigation.
Protocol review suggestions with no compatible registered capability remain manual; buttons do not
pretend those capabilities exist.

## Corporate applications and edge appliances

HTTP evidence names common corporate products (mail portals, identity providers, VPN gateways
and application delivery controllers, CI and collaboration servers, administration consoles)
from three passive sources: an exact technology name the HTTP probe reported, an anchored page
title, and a content-discovery hit on a product-specific path whose answer differs from the
host's measured answer for a path that cannot exist. Scan reports list them under
`discovery.corporate_surface` as unconfirmed leads with their basis. A version is used only when
the fingerprint read a plain dotted version; CPE names are derived only for products whose
versions map one-to-one onto the NVD product, so matches (including known-exploited ones) stay
candidates for prioritisation until a deterministic check applies.

## Accuracy and coverage limits

The bundled snapshot is an offline dataset, not complete/live NVD coverage. Zero candidates
means **no match in that snapshot**, not “no vulnerabilities.” Configure the existing
`DEVICE_INTEL_DB_PATH` and `DEVICE_INTEL_DB_SHA256` pair for a reviewed custom snapshot. A missing or
incorrect digest fails closed; its trust status remains visible. This feature never performs a live
CVE, KEV, EPSS or exploit-site query.

### Optional sources are off until enabled

Vendor-declared ranges and curated briefings are optional sources. Neither takes part in matching,
ranking or Hunt leads until an operator enables it: in Settings, under "Advisory intelligence
sources", or with `PUT /settings/automation` (`intel_vendor_declared_ranges`,
`intel_curated_briefings`). `GET /settings/automation` reports both under `intelligence_sources`.
The choice is stored durably and a value that cannot be read counts as off. Changing it is an
operator's decision, like every settings write; an agent hands over the command. Enabling a
source fetches nothing: it only lets data already in the verified snapshot be used. Device
posture never uses vendor-declared ranges, whatever the setting.

```bash
shakerscan api PUT /settings/automation '{"intel_curated_briefings":true,"intel_vendor_declared_ranges":true}'
```

### Vendor-declared ranges

NVD analysis can trail publication by days or weeks. A snapshot built with `--vendor-ranges`
carries, for a CVE NVD has not analysed, the affected ranges the CVE's own publisher declared.
Such a candidate reports `range_source: cna` (otherwise `nvd`) and the Services view labels it
"Vendor-declared range". It is a candidate like any other; only ranges with a plain version bound
for a curated product are taken, and a platform-conditional or open-ended declaration is left out.

### Curated briefings

A snapshot built with `--zero-wire` marks the CVEs named in a
[Cloudflare Radar Zero Wire](https://radar.cloudflare.com/zero-wire) briefing. A candidate then
carries `briefing` (source, briefing id, publication date, recommended-action label and a link
built from the id) and ranks after known-exploited candidates and before exploitation likelihood;
a Hunt opens a lead for it even when no bundled check exists. Only that metadata is kept: the
briefing's prose is untrusted third-party text and never enters the snapshot, a lead or planner
context. A briefing is a reason to look early. It is not evidence about the target, changes no
score, and verifies nothing. It is as current as the snapshot or signed bundle that carries it.

`scripts/zero_wire_intel.py` reports the coverage gap from the same feed: briefed CVEs the
snapshot cannot match to a service (product outside the curated list, or no bounded NVD range
yet) and briefed CVEs no bundled check names.

```bash
curl -fsS https://radar.cloudflare.com/zero-wire/feed -o zero-wire.rss
python3 scripts/zero_wire_intel.py --feed zero-wire.rss \
  --snapshot scanner/data/device_advisories.json --templates /path/to/nuclei-templates
```

### Signed intelligence bundles

Newer data can arrive without a new image as a signed bundle installed under `results/intel`
(`SHAKERSCAN_INTEL_BUNDLE_DIR` inside the containers): `device_advisories.json`, a `manifest.json`
naming its SHA-256, size, `generated_at` and a monotonic `bundle_version`, and `manifest.sig`, a
signature over the manifest. The loader uses the bundle only when each signature verifies
under a key the engine trusts (the vendor keys in `scanner/scanner_tools/intel_bundle.py`, or keys an
operator pins with `SHAKERSCAN_INTEL_TRUSTED_KEYS=<key id>=<base64 public key>`), the snapshot
matches the signed digest, and the bundle is not older than the snapshot built into the image.
Otherwise the built-in snapshot stays in force and the page names the reason (`untrusted_key`,
`bad_signature`, `older_than_builtin`, `version_rollback`, ...). The highest `bundle_version` ever in
force is recorded outside the bundle directory (`results/intel.high-water` and the
`intel_bundle_high_water` table, which API startup copies back to the file), and a lower bundle is
refused. Setting `DEVICE_INTEL_DB_PATH`/`DEVICE_INTEL_DB_SHA256` at all, even to the built-in file,
is an operator pin: it freezes the intelligence and no bundle replaces it. The image sets neither.

`./scanner.sh intel status` shows what is in force; `./scanner.sh intel install <archive, directory
or https URL>` verifies a bundle inside the engine and activates it, refusing a lower
`bundle_version` than the recorded mark (even when the installed bundle no longer verifies; with a
configured database that cannot be reached it refuses) and keeping the previous bundle as
`results/intel.previous`.
`POST /exposure/intel/sync` (the sync action on Settings → Threat Intelligence; a person's decision,
never an agent's and never run on its own) downloads `shakerscan-intel-latest.tar.gz` from the
project's `intel-latest` GitHub release and runs the same checks. The URL is fixed, redirects are
followed only within GitHub's release hosts over HTTPS, and the download stops at 36 MiB or 180
seconds. It is the only outbound request the API makes for intelligence; an air-gapped host uses
the upload or `./scanner.sh intel install` instead.
Bundles are built and signed with `scripts/intel_bundle.py` (`keygen`, `build`, `verify`); the
private key never belongs in a checkout.

#### Migrating bundle signing

`keygen` defaults to ML-DSA-87. The new private key file contains base64 PKCS#8 DER.
Existing base64 Ed25519 seeds still produce v1 bundles. To generate a legacy key explicitly,
pass `--algorithm ed25519`. Use the project's pinned cryptography runtime for signing and verification.

1. Distribute the new public pin through a trusted channel before changing publishers. Add it to
   `SHAKERSCAN_INTEL_TRUSTED_KEYS` and to the publisher's `INTEL_BUNDLE_TRUSTED_KEY`.
   Separate pins with commas. Keep the old pin so the publisher can verify the previous release.
2. For mixed fleets, supply both key files as a single two-line signing secret, Ed25519 first
   and ML-DSA-87 second. Older readers verify the v1 Ed25519 signature over the entire manifest.
   Upgraded readers require both pins and both valid signatures. The embedded ML-DSA-87 signature
   covers the sorted compact JSON manifest with both signer IDs and a trailing newline, omitting
   only the embedded signature field.
3. Once upgraded readers have the new pin and a verified dual or v2 bundle, set
   `SHAKERSCAN_INTEL_REQUIRE_MLDSA=1` and recreate services to refuse Ed25519-only bundles.
   Without this setting, a legacy-only bundle remains acceptable under a trusted legacy pin.
4. Once all readers have upgraded, use the ML-DSA-87 key alone to emit v2. Older readers cannot
   load v2 and will fall back to built-in intelligence. Retire the legacy publishing key only
   after checking the release and recovery procedures.

#### Publishing

**What works today.** The engine ships with the project's trusted vendor public key pinned in
`TRUSTED_BUNDLE_KEYS` (`scanner/scanner_tools/intel_bundle.py`, key id `3c9089636c61e88c`), so
official bundles signed by that key verify out of the box. Bundles signed by any other key still
fail closed with `untrusted_key` and keep the built-in snapshot in force unless the operator pins
additional public keys via `SHAKERSCAN_INTEL_TRUSTED_KEYS` (for example for custom bundles built
with `scripts/intel_bundle.py`).

The publisher is the **Publish signed intelligence bundle** workflow. Its `build` job runs from any
branch: it refreshes and self-checks the snapshot, signs and verifies it with a throwaway key and
uploads the snapshot for inspection; it reads no secret. Run it with `publish_release` disabled to
check the publisher. Its `publish` job runs only on `main` and only in the protected
`intel-publish` environment, which must hold the secret `INTEL_BUNDLE_SIGNING_KEY` (the contents
of the private key file); the variable `INTEL_BUNDLE_TRUSTED_KEY` holds `<key_id>=<public_key>`
from the `keygen` output. A missing setting fails the publish job before version resolution.
After configuring both values, dispatch the workflow from `main` with `publish_release` enabled.
Confirm that `intel-latest` contains `shakerscan-intel-latest.tar.gz` and verify the archive with
the pinned public key before announcing it.
Each publish creates a new, immutable `intel-<YYYYMMDDNN>` release (the next free serial for the
UTC day) and never uploads over an existing one; a version that already exists, or that is not
higher than every published version and the signed version `intel-latest` serves, is refused.
`intel-latest` then moves to the new bundle. Its two files are replaced one after the other, so a
download at that moment can miss a file or get an archive and `.sha256` that disagree; both fail
closed, and the installer trusts only the signed manifest inside the archive (which pins the
snapshot digest) and refuses a lower version than the one in force. Use the versioned release for
a reproducible install. Releases that ship this pinned key verify official bundles automatically;
older installations (or operators pinning a rotated/custom key) can set
`SHAKERSCAN_INTEL_TRUSTED_KEYS` and recreate the services to apply the change.

### Rows, verification and Hunt

Each target lists one row per listener product/version (`listener_groups`), ordered by the most
severe candidate or linked finding, then known exploitation; the same listener seen by several
Scans, Hunts or addresses is one row whose observations stay inspectable, an identity is marked
stale once per row, and inconclusive rows with nothing linked are folded by default.

A candidate whose CVE has a check in this release carries `verification`. When the listener is the
target's own origin, **Verify** submits an ordinary Scan with `verify_templates` (the named checks
only, `policy.active_testing` and the `nuclei_active` family, under the target's standing
authorization and budgets). The worker runs each named check or records why it did not:
`intrusive`, `never_requested_path` (the check requests a path Scans never request, such as
`/actuator/heapdump`), `needs_oob_interaction` (Scans run without interactsh), `needs_state_changing_http`,
`exploit_class_needs_exploit_tier` (checks tagged rce, lfi, sqli, deserialization, ssti, xxe,
code-injection, cmdi or ssrf, or with a code/javascript/flow step, need state-changing authority;
admission refuses them up front when the snapshot classes them `safety: exploit`), or
`not_in_template_bundle`; checks that follow redirects run but cannot give a reliable negative
(`needs_redirects`, Scans disable redirects). This selection is recorded on the step's receipt.
The outcome is read back from durable records: `check_matched` links the finding with its own
proof state; `check_not_matched` is reported only when every check for the CVE was requested, ran
in every active-template step, and can give a reliable negative, and is evidence about those checks
only; anything else is `inconclusive` with the reasons. A version match without a run stays a
candidate.

Hunt reads the same rows with `query kind=service_intelligence filter={"view": "candidates"}`: one
row per listener and CVE, known exploited and likely first, with the check that exists and its
verification state.

A version/CPE match is always a candidate in this projection—even if a matcher could promote a
record elsewhere. Confirm product/build, affected component/configuration and distribution backports.
Candidate-local validation is marked `no_linked_validation`; existing active findings are shown
separately. This version does not infer a CVE proof relationship from matching text in a finding title.

Web history covers at most 12 recent supported canonical Scan actions per target, with a 2 MiB/
2,000-observation per-manifest read limit. Each target returns at most 500 service contexts and
300 active finding associations. Each service retains up to 12 evidence/history entries and 30 CVE
candidates. Limits and source failures remain visible. Device history reflects its existing current
service inventory, not a newly materialized all-time service-history database. Missing older entries
or an incomplete scan never resolve a finding or establish clean posture.

Hunt history covers up to 12 recent supported, settled receipts per target, with a 2 MiB /
2,000-observation read budget per receipt. Partial, failed and cancelled actions can retain
positive service evidence without being reported as completed tests. Retries reference the same
canonical action; reads do not create another ledger or duplicate observations. Existing owner /
receipt deletion and retention remove that source from the projection. Device locator changes
remain historical; changed web locators do not silently rebind old Hunt observations. HTTP
fingerprints without a recorded backend address remain explicitly unattributed to an IP.

Older Hunt output without a matching canonical durable receipt is not imported or treated as
verified history. This is a bounded shared read model over persisted evidence, not an unlimited
materialized service-history database. No all-time backfill or new Scan planning behavior is
implied. Raw banners, response bodies, credential values and private manifest paths are not returned.
Application origins strip paths, query strings and fragments and reject embedded credentials.

## API

`GET /exposure/services` accepts `target_kind=all|web|device`, optional repeatable `target_id` (up
to 500 UUIDs), `root_domain`, `search` (target label/locator), `limit` (1–200, default 10),
`offset`, `scan_id`, `advisory_id`, `advisory_status`, `include_candidates`, `intel` (`briefed`,
`kev`), and `sort` (`risk`).
The response contract is `service-intelligence/v1`. Pagination totals refer to matching **targets**,
including targets with no retained service observations. Domain filtering and finding linkage must
never be used as scope authorization. Registry risk/approval fields are descriptive, not approval receipts.

A ranked query (`sort=risk`, `intel=`, `advisory_status=`) computes a few stale rank summaries
itself (up to 250 targets, within about 2 s) and answers complete. When only the UTC day has
changed (service freshness ages), the previous day's ranks are served, still `complete`, while a
background job re-ranks for the new day; the API also starts that job just after each UTC
midnight. A larger unranked scope is
ranked by a background job, and the answer reports `ranking.state=warming`: retry the same
query after a delay. Its first page can preview inventory order or the matches ranked so far. A
filtered preview's count is a lower bound (`total_kind=at_least` when a list/v1 count was
requested). Previews do not offer a continuation. A request with an existing cursor or nonzero
offset returns no rows while warming, with `has_more` still true (list/v1 returns the request's
own cursor as `next_cursor`); repeat it once `ranking.state` is `complete`.

Additional threat-intelligence routes:
- `GET /exposure/briefings` — lists curated Zero Wire briefings from the loaded intelligence snapshot.
- `GET /exposure/intel/status` — reports the active snapshot source (`builtin` vs. installed offline
  bundle), version, generation timestamp, SHA-256, signing key ID, record count, and opt-in flags.
- `POST /exposure/intel/install` — hot-installs a signed offline threat-intelligence bundle
  (`.tar.gz`) without restarting the stack or contacting external services. Disabled by default until
  the operator explicitly enables `intel_external_bundle_updates`. Official bundles signed by the
  pinned vendor key (`3c9089636c61e88c`) verify out of the box; custom bundles require pinning their
  public key via `SHAKERSCAN_INTEL_TRUSTED_KEYS` (see Signed intelligence bundles above).
- `POST /exposure/intel/sync` — on-demand operator action (person-only, disabled by default until
  `intel_external_bundle_updates` is enabled) that downloads `shakerscan-intel-latest.tar.gz` from
  GitHub Releases and verifies it through the same signature, SHA-256, freshness, and
  high-water checks.

`scan_id` keeps only the listeners that Scan observed, on the Scan's own target (404 for an unknown
Scan, 422 when `target_id` or `target_kind` names another target). The evidence window is the same, so
a Scan older than the retained window shows `observed: false`. Every target carries `observed`; a
target with no retained service observation is listed with `observed: false`, never left out.

### One CVE: lookup and per-listener evaluation

`GET /exposure/advisories/{cve_id}` reads one CVE from the loaded snapshot. The id must match
`CVE-YYYY-NNNN…` exactly (uppercase, 4 to 19 digits), or the answer is 422. A CVE the snapshot does
not hold is still 200, with `in_snapshot: false`: absence from a curated offline snapshot says nothing
about whether the CVE exists or applies.

```json
{"id": "CVE-2024-6387", "in_snapshot": true,
 "snapshot": {"status": "available", "generated_at": "2026-11-27T19:46:40+00:00", "snapshot_sha256": "8342…",
              "source": "builtin", "bundle": {"status": "absent", "bundle_version": null, "generated_at": null,
              "key_id": null}, "record_count": 23198},
 "records": [{"product": "openssh", "cpe": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "version": null,
              "version_start_including": "8.6", "version_start_excluding": null,
              "version_end_including": "9.8", "version_end_excluding": null,
              "versions": [], "versions_count": 0, "range_source": "nvd"}],
 "records_truncated": false, "withheld": {"vendor_declared_ranges": 0},
 "title": "…", "severity": "high", "published": "2024-07-01", "cvss_score": 8.1,
 "known_exploited": null, "epss": {"score": 0.60503, "percentile": 0.99363}, "briefing": null, "checks": []}
```

The optional sources apply as they do to candidates: with vendor-declared ranges off, `cna` records are
left out of `records` and counted in `withheld`; with curated briefings off, `briefing` is null.

`GET /exposure/services?advisory_id=CVE-…` keeps the same target pagination (`limit` 1–200, `offset`,
or list/v1 `cursor`) and adds, per target, `advisory_evaluation`: that CVE evaluated for every listener,
and at the page level `advisory` (`in_snapshot`, `evaluated`, `withheld_reason`). The evaluation runs
the engine's matcher over that one CVE's records, so it is not subject to the 30-candidate cap: a CVE
ranked past the cap is evaluated like the first.

```json
{"advisory_id": "CVE-2024-6387", "status_counts": {"affected": 1, "not_affected": 1, "unresolved": 0},
 "listeners": [
  {"service_id": "61c1…", "transport": "tcp", "port": 22, "address": "192.0.2.1", "status": "affected",
   "unresolved_reason": null, "not_affected_basis": null, "version_evaluation": "affected",
   "match_type": "exact_cpe_version_range", "confidence": "high",
   "component": {"id": "f0ea…", "role": "service", "product": "OpenSSH", "product_status": "identified",
                 "version": "8.9", "version_status": "reported", "package_version": null, "distribution": null},
   "matching_range": {"version_start_including": "8.6", "version_end_including": "9.8"}, "excluding_ranges": [],
   "observation": {"kind": "scan", "evidence_ref": "scan:…", "scan_id": "…", "hunt_id": null,
                   "action_id": "…", "sha256": "…", "observed_at": "2026-11-20T00:00:00+00:00"},
   "identity_stale": false},
  {"service_id": "96f3…", "port": 2222, "status": "not_affected", "not_affected_basis": "version_outside_range",
   "version_evaluation": "not_affected", "matching_range": null,
   "excluding_ranges": [{"version_end_excluding": "4.4"}, {"version_start_including": "8.6", "version_end_including": "9.8"}]}]}
```

- `affected`: an identified product whose version the product reported, with no distribution package,
  inside an exact CPE range (the same rule as a candidate's `applicability_status`).
- `not_affected`: `version_outside_range` (the advisory names the product; the reported version is
  outside every range, listed in `excluding_ranges`) or `no_observed_component_named` (no component this
  listener showed is a product the advisory names; an unobserved component is not ruled out).
- `unresolved`, with `unresolved_reason`: the candidate reasons (`product_probable`,
  `version_not_reported`, `version_inferred`, `distribution_package`, `advisory_range_unresolved`), or
  `identity_unknown` (port-only or no identity), `snapshot_unavailable`, `advisory_not_in_snapshot`, and
  `vendor_declared_ranges_disabled` (the CVE carries a publisher-declared range and that source is off,
  so it is withheld exactly as it is from candidates).

A listener with several components is affected when any is, unresolved when any cannot be decided,
and not affected otherwise; `component` names the deciding one and `observation` the receipt (Scan
action, Hunt receipt or device service) its identity came from.

### One target's whole exposure

`GET /exposure/targets/{target_id}` (optional `target_kind=all|web|device`; a connected device shares
its host target's id, so both inventories are returned unless one is picked) returns that target's
listeners and components, and on every listener `advisories`: every advisory the snapshot holds for
its components, each evaluated as above, with its range, `range_source`, severity, CVSS, KEV, EPSS,
briefing and checks. There is no candidate cap; withheld advisories are counted in `withheld`. 404
when no active target has the id.

The MCP tool `shakerscan_asm` reads all three: `advisory`, `exposure_services` (with `advisory_id` and
`scan_id`) and `exposure_target` (advisory rows, affected first, paged with `limit`/`offset`).

Hunt queries accept `kind=service_intelligence`, optional `filter.id`, `limit` (1–500) and `cursor`.
A cursor cannot move to another target/filter and is rejected when the evidence snapshot changes.

## Acceptance and current gaps

Focused Python tests cover ownership, exact origins, nonstandard ports, port-only hints, ambiguous
backends, UDP uncertainty, changed device locators, stale identity, private-data projection, advisory
candidate semantics, hash tampering, read-only routing and scoped Hunt pagination. An optional
PostgreSQL test uses only temporary tables when `SERVICE_INTELLIGENCE_TEST_DATABASE_URL` is supplied.
Playwright coverage exercises desktop/mobile browsing, CVE/evidence/activity separation, no writes
on navigation, search/history restoration, and visible source failures.

Run the focused suite:

```sh
python -m pytest -q tests/test_service_intelligence.py tests/test_service_intelligence_routes.py \
  tests/test_service_intelligence_postgres.py tests/test_hunt_service_sources.py \
  tests/test_hunt_service_sources_postgres.py tests/test_exposure_advisory_lookup.py \
  tests/test_mcp_exposure_advisories.py
npm --prefix ui run test:unit
# With the UI running and Chromium installed:
cd ui && npx playwright test tests/browser/service-intelligence.spec.ts
```

Current gaps are intentionally explicit: all-time service-history materialization and legacy backfill; reviewed
CVE-specific verifier bindings and result feedback; live/offline-refresh KEV and EPSS provenance;
additional protocol adapters; separately governed credential assessment; and evidence-backed
consequential attack paths. These are product gaps, not promises implied by a populated service table
or a public exploit reference.
