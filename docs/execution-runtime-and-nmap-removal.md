# Execution reliability, optional Go migration and Nmap removal

**Proposed engineering design for review.** Baseline [3ee4a4b7](https://github.com/andriyze/shakerscan/tree/3ee4a4b7c98eb7be3e3d4fe3a3f1d412aa12567c). This document changes no shipped behavior.

## Decisions requested

1. Fix the existing Python process lifecycle and evidence accounting first. Treat that version as the production candidate and the baseline a new implementation must beat.
2. Retire Nmap independently of runtime language. Keep every other tool. Require equivalent customer outcomes for all supported features before declaring a lossless cutover. Several outcomes are unproven today.
3. Authorize a bounded Go experiment only if measured problems remain. Keep the API, queue ownership, planner, policy, analysis, UI and reporting in their current languages. Leave Docker, legacy queue retirement and installer work outside this change.

The two tracks share contract tests. Neither needs to wait for the other's implementation. Avoid changing the runtime and provider set in the same rollout. A regression should have one plausible cause.

## A. Make the current execution path reliable

### A1. Establish the baseline

Use [common.py](../scanner/scanner_tools/common.py) as the starting point. Inventory callers of both execution paths and direct subprocess calls. For each, record returned type, input mode, accepted exit codes, required output streams, parser ownership, cancellation source, containment, timeout semantics, credential handling and artifact policy. Keep specialized sandbox controls in [bounded_exec.py](../scanner/scanner_tools/bounded_exec.py). Preserve the prohibition on subprocess execution during report-only assembly.

| Observed behavior | Consequence | Regression test |
| --- | --- | --- |
| Buffered execution uses `communicate()` | Memory grows with output before any preview limit applies | Generate output above the capture cap on both streams and track peak memory |
| Streaming uses `readline()` with the default reader limit | A long record can raise before the larger capture cap applies | Exercise 65,535, 65,536 and 70,000 byte records, with and without a final newline |
| Reader tasks are joined during cleanup | A reader failure can leave a child writing to a pipe nobody drains | Raise from a callback while a synthetic child continues writing. Assert bounded termination and a recorded cause |
| Streaming status and generic receipt are computed separately | Truncation, memory termination and cancellation can disappear from the receipt | Compare caller result, stored receipt and report for each termination reason |
| [process_memory.py](../scanner/scanner_tools/process_memory.py) relies on Linux procfs | Enforcement availability varies by platform | Simulate unavailable accounting. Distinguish unavailable, disabled and enforced |
| [discovery.py](../scanner/scanner_tools/discovery.py) consumes records through a callback | A shortened saved preview can coexist with a complete parser result | Confirm all callback records arrive when only the preview is capped |

An isolated Python 3.12 check with a child printing 70,000 ASCII bytes plus newline raised `ValueError` at the default limit. A 131,072-byte reader accepted all 70,001 bytes. This isolates framing as the cause. A larger fixed limit alone moves the failure boundary. The [Python subprocess documentation](https://docs.python.org/3/library/asyncio-subprocess.html) also explains the memory cost of buffered collection.

### A2. Specify one internal result and preserve existing callers

Create an internal versioned result with adapters back to today's tuple and streaming result. Use additive optional fields in stored receipts. Read old receipts indefinitely with missing facts marked unknown. Generate public contracts from the application. Do not change existing public status enums in place.

| Dimension | Required facts |
| --- | --- |
| Identity | Schema version, job and attempt identifiers, execution ID, worker build, backend, tool version |
| Process | Spawned, exit code or signal, elapsed monotonic time, terminal reason, cleanup outcome |
| Limits | Requested and effective deadlines, memory enforcement availability, limit reached, cancellation observed |
| Output per stream | Bytes observed and retained, preview truncated, drain complete, artifact reference if permitted |
| Interpretation | Parser finished, rejected records, missing required evidence, coverage and reason |
| Delivery | Existing lease owner and generation, durable result reference and finalization outcome |

Separate process success, evidence retention and assessment completeness. A zero exit with a rejected required record is incomplete. A shortened preview with a complete parse may still be complete. A cancelled run retains whatever evidence policy permits and remains cancelled. A missing provider yields unavailable coverage. No missing evidence becomes a clean result. When evidence is mandatory for verification, a storage failure blocks verification even if parsing succeeded.

### A3. Implement in small Python changes

1. Add failing tests using local fixture programs in [streaming tests](../tests/test_streaming_discovery.py) and [receipt tests](../tests/test_subprocess_receipts.py). Include simultaneous stdout and stderr, large stdin, slow consumers, invalid UTF-8, no newline, a descendant retaining a pipe and a parent that exits first.
2. Separate byte draining, record framing, capture and parsing. Bound each independently. Start draining before waiting on input writes. On an oversized record, record the failure once, discard to a safe boundary under the existing deadline and never parse a prefix as a whole record. Bound pending callbacks. Surface callback errors immediately.
3. Give one lifecycle owner responsibility for spawn, deadlines, cancellation, child reaping, reader shutdown and final receipt. Make cleanup idempotent. Preserve the first causal failure and record secondary cleanup errors separately. Exercise cancellation during spawn, output, shutdown and finalization.
4. Preserve existing argument redaction, stderr withholding, secret isolation, report-only restrictions and resource policies. Avoid persisting raw output by default. Verify synthetic secret markers never appear in previews, logs, metrics or failure messages.
5. Migrate one caller class at a time behind compatibility adapters. Retain small buffered calls with explicit bounds. Reject incomplete required output explicitly. Remove duplicate lifecycle logic only after all callers pass their contract tests.
6. Keep [job_queue.py](../api/job_queue.py) authoritative for lease ownership and acknowledgement. A stale attempt cannot publish over its successor. Validate a worker crash before and after durable publication, lease reassignment, duplicate completion and retry. Never silently rerun a job with uncertain side effects.

## B. Decide whether Go earns its operational cost

| Candidate | Reason to consider | Reason to stop |
| --- | --- | --- |
| Corrected Python | Existing contracts, low deployment cost, fixes the reproduced issue directly | A remaining measured resource or reliability problem is attributable to supervision |
| Go helper | Independently packaged process boundary, straightforward concurrent I/O, potential isolation of supervisor failures | Extra process, IPC, packaging and startup costs erase the benefit |
| Rust | Useful for a demonstrated native memory or latency constraint with maintainers available | No demonstrated requirement beyond what Python or Go can meet |
| C | Narrow integration with a required OS interface if no maintained binding exists | Manual memory management and unsafe boundary cost for output handling. No current justification for a C runner |

Go's [default scanner token limit](https://pkg.go.dev/bufio#MaxScanTokenSize) is 64 KiB. A direct translation risks repeating the same bug. [Go os/exec](https://pkg.go.dev/os/exec#Cmd) documents cancellation and WaitDelay. Neither proves descendant cleanup on every platform. Require the same failure tests for every candidate.

### B1. Benchmark before building another runtime

Use deterministic local fixture processes only. Compare current Python, corrected Python and, if justified, a Go prototype. Pin toolchain, hardware, container limits and fixture seed. Run Linux amd64 and arm64 on supported images. Include native macOS only where native execution is supported. Record host and guest separately on Docker Desktop.

- Exercise short jobs, idle waits, sustained output, large single records, slow storage, callback failure, cancellation, parent death and concurrent jobs at 1, 4 and 16 within declared capacity.
- Warm up first, alternate candidate order and run at least 30 paired batches per workload. Collect at least 1,000 completed observations before interpreting p99. Repeat on a second run and publish raw summaries, variance and paired confidence intervals.
- Measure peak total memory, supervisor-only memory, CPU seconds per job, startup cost, p50/p95/p99 end-to-end latency, cancellation-to-reap time, file descriptor growth, residual processes and incomplete receipts. Include IPC and artifacts. Separate child costs from supervisor costs.
- Normalize only timestamps and generated IDs when comparing semantic output. Require zero unexplained differences, orphaned processes, duplicate publications, secret leaks or lost required records. Run a sustained mixed-load soak with failure injection.

**Proposed decision thresholds, subject to review before measurements.** Stop with Python if it meets agreed resource and reliability objectives. Otherwise require a repeatable reduction of at least 20% in peak total memory or p95 end-to-end time on the affected representative workload, or resolution of a reproducible reliability failure that remains in corrected Python. Require no greater than 5% regression in unaffected p95 latency or peak memory, no correctness regressions and an identified maintainer. If uncertainty spans the threshold, collect more data or stay with Python. These are decision criteria, not benchmark results.

### B2. Conditional Go migration

1. Build a fixture-only helper against the versioned result. Keep a worker-local boundary with no listening network service. Use a version handshake and bounded messages. Reject unsupported versions before starting work. Keep policy decisions, queue access, database writes and finalization in Python.
2. Validate parity against stored fixtures, including helper disappearance, malformed responses, blocked consumers and worker shutdown. Maintain a single owner for each child. Never expose a general-purpose command endpoint or pass queue credentials to the helper.
3. If the benchmark passes, package a pinned, checksummed helper for each supported platform with license inventory and build provenance. Test mixed worker versions. Keep Python the default until readiness and rollback tests pass.
4. Select one backend per attempt before execution. Roll out to one internal worker, then a small opt-in cohort, then the fleet after two representative clean reporting cycles. Compare aggregate errors, memory, cancellation and receipt completeness. Never execute a customer job twice for comparison.
5. On any correctness failure stop new assignments to the helper, drain or reconcile in-flight attempts and route new work to corrected Python. Retain both readers for historical results. Remove the experimental helper if it fails the gate. Any later daemon, CLI or queue rewrite needs a separate decision.

## C. Remove Nmap without silently reducing coverage

**Release constraint.** Keeping the existing tools does not establish equivalent behavior. The binary, NSE runtime and Nmap-specific execution interfaces cannot remain functional in a fully Nmap-free release. Preserve the underlying supported outcomes through independently licensed capabilities where equivalence is demonstrated. Keep historical identities truthful. If the requirement includes executing arbitrary Nmap scripts or producing identical native output, record that incompatibility explicitly. A compatibility label cannot resolve it.

### C0. What disappears if the scanner image loses Nmap today?

**Audit baseline [3ee4a4b7](https://github.com/andriyze/shakerscan/tree/3ee4a4b7c98eb7be3e3d4fe3a3f1d412aa12567c).** Assume a clean rebuild with the executable absent from every worker, all other tools intact, fresh worker reports and no code or configuration changes. Removing a package from a future build does not change running containers. This analysis separates reachable product behavior from code that remains installed behind a failed readiness check.

| Customer workflow | Day-one result | What remains |
| --- | --- | --- |
| Web Scan with network discovery off | No direct loss identified in the standard web action plan. A separate tool health check fails | HTTP and browser workflows, web identification and native HTTPS assessment have independent paths |
| Full or discovery Scan with network discovery on | Required service identification cannot produce its normal result when applicable. Network coverage can be partial or blocked | The separate open-port action may still supply observations if admitted. It cannot supply the missing service records |
| New connected-device scan | **HTTP 503** when no qualifying worker remains | Saved devices and prior results remain readable. Installed native checks do not make a new job admissible |
| Verify an individual device service | **HTTP 503** under the same condition | Earlier verification history remains. The verification implementation also depends on Nmap |
| Hunt | Three named capabilities lose their execution provider. Existing plans referencing them cannot obtain those receipts | Other eligible capabilities and saved sessions have separate paths. This is not a global Hunt shutdown |
| Exposure and service intelligence | Fewer fresh identities and fewer ways to refresh them. No automatic deletion implied | Earlier evidence, open-port observations and web-derived identity still have readers |
| SMTP and TLS | One SMTP detail field and an Nmap-specific TLS evidence path are exposed. Invocation depends on the caller | Independent STARTTLS and native HTTPS evidence survive at the module level |
| Installation diagnostics | Required-tool health returns failed and readiness false | This diagnostic alone does not establish that the whole API or every web job stops |

#### Evidence from the readiness check

[Worker reporting](../api/worker.py#L20241) inventories binaries found on the worker. [Device readiness](../api/devices/router.py#L722) looks for a fresh, build-current report with **both** tools on the same worker. The [scan route](../api/devices/router.py#L1491) and [verify route](../api/devices/router.py#L1865) check readiness before queue submission.

An isolated check ran the source readiness function, [capacity state](../api/devices/readiness.py) and the initial guards of both routes. Redis reports, build matching, feature enablement and HTTP exceptions were simulated. The check stopped before authorization and dispatch.

| Fresh current worker reports | Capable count | State | Scan guard | Verify guard |
| --- | ---: | --- | --- | --- |
| One with both tools | 1 | ready | passed | passed |
| One with Naabu only | 0 | not_ready | 503 | 503 |
| One with Naabu only and one with both | 1 | ready | passed | passed |

Mixed fleets can hide a coverage gap. A passing guard proves at least one qualifying report, without proving which worker will run a job. Jobs already in flight and separate scheduling paths need integration tests. The [tool health module](../scanner/scanner_tools/health_check.py#L125) independently marks Nmap required, [fails the aggregate](../scanner/scanner_tools/health_check.py#L252) and [sets ready_to_scan false](../scanner/scanner_tools/health_check.py#L322). Do not conflate this with the HTTP service health endpoint.

#### Scan and Hunt contracts

[Scan policy parsing](../api/scan/contracts.py#L708) defaults network discovery to false. This is a contract default. A caller or product preset can explicitly enable it. [Action planning](../api/scan/action_plan.py#L1542) marks both network actions required for applicable full and discovery plans. [Parallel planning](../api/scan/parallel_compiler.py#L969) also budgets for both. An unaffected endpoint shard does not prove full parent coverage.

| Existing contract | Evidence available without Nmap | Exact gap |
| --- | --- | --- |
| [ports.discover](../api/runtime/capability_registry.py#L1402) | Naabu provides open-port observations | No equivalent service identity in that output. The [device receipt](../scanner/scanner_tools/device_posture.py#L947) also explicitly disclaims complete closed versus filtered classification |
| [service.fingerprint](../api/runtime/capability_registry.py#L1363) | Web-specific observations or previous service evidence may exist separately | Loss of this action's current service and version observations for Scan and Hunt. No interchangeable provider established |
| [service.nse_check](../api/runtime/capability_registry.py#L1380) | Some HTTP and TLS facts have independent sources | All seven [reviewed NSE checks](../api/capabilities/nse.py#L23) lose this execution path and its script-specific receipts |
| [service.snmp.inspect](../api/runtime/investigation_specs.py#L23) | No independent equivalent receipt established | The [SNMP adapter](../api/capabilities/snmp.py) also requires the Nmap runtime. This is separate from the seven checks above |

The seven checks cover HTTP security headers, HTTP methods, HTTP TRACE, TLS cipher enumeration, RTSP methods, SSH algorithms and SSH host keys. A web response may contain the same header values. A successful authenticated SSH session does not document an algorithm inventory. No alternative was established for the complete set of observations, their scope and their provenance. The [agent tool registration](../api/agent_tools.py#L849) is another reference to the same binary, not an additional independent capability.

**What a report should say.** The [network receipt reducer](../api/scan/continuation.py#L993) handles these cases differently.

- Successful port action with zero open ports and a service action skipped as not applicable can produce a successful network stage.
- Open-port observations plus a failed, blocked or missing expected service receipt yield partial network coverage in this reducer. The observed port remains valid. Unknown service identity is not a negative finding.
- With no receipts at all the reducer returns no summary. With only blocked actions and no observations it reports blocked. Do not infer the overall job status solely from this stage.

#### Connected devices and native overlap

The following code remains in the image. The two API guards above prevent customers from receiving these results through the usual new device jobs on an all-Nmap-free fleet.

| Evidence category | Existing independent contribution | Remaining limitation |
| --- | --- | --- |
| Reachability | [Native reachability](../scanner/scanner_tools/device_reachability.py#L188) recognizes direct TCP acceptance and refusal as positive evidence | Loss of the additional Nmap-only positive reason. Some previously resolved cases can become inconclusive |
| TCP inventory | [Naabu parsing](../scanner/scanner_tools/device_posture.py#L660) records confirmed ports and the known address | A port and an address do not establish product, build, service identity or CPE |
| Product and protocol | [Native adapters](../scanner/scanner_tools/service_protocols.py) can produce structured identity, version and authentication evidence for supported replies | [Device identification](../scanner/scanner_tools/device_service_identity.py) is part of a larger pipeline. Its supported subset has no measured equivalence to the previous inventory |
| UDP and device descriptors | [Core device protocols](../scanner/scanner_tools/device_protocols.py#L317) include SSDP and mDNS. Additional native UDP results can confirm selected observations | The [required UDP stage](../scanner/scanner_tools/device_posture.py#L1231) and its unresolved-state counts are distinct. The [later native receipts](../scanner/scanner_tools/device_posture.py#L2220) are optional |
| Host metadata | Stored device metadata and known addresses remain | [XML-derived fields](../scanner/scanner_tools/device_posture.py#L580) can include vendor, hostname and OS matches when supplied. Parser support does not establish that every profile collected those fields |
| Web origins, policies and advisories | Existing interpretation and policy modules remain | Missing upstream service records can leave fewer inputs. No fresh whole-device verdict follows from retaining these modules |
| Individual verification | Existing data and validation rules remain | [device_probe.py](../scanner/scanner_tools/device_probe.py#L162) invokes Nmap directly. Changing only the readiness predicate would still leave this operation broken |

If an incomplete device result reaches [scoring and decision logic](../scanner/scanner_tools/device_posture.py#L1572), the score is capped at 69 and the decision requires review unless a blocking finding takes precedence. A rejected submission instead returns 503 and produces no new score.

#### TLS, mail, reporting and data quality

- **HTTPS.** The [baseline action](../api/scan/action_plan.py#L1432) uses [native TLS inspection](../api/capabilities/tls.py#L207), including protocol, certificate and trust evidence. [testssl.sh is packaged](../scanner/Dockerfile#L206) and has a [separate wrapper](../scanner/scanner_tools/tls_scanner.py#L271). Packaging does not establish that it runs on every assessment. SSLyze is optional in [health checks](../scanner/scanner_tools/health_check.py#L145) and absent from the reviewed scanner requirements and lock file. Do not count it as guaranteed release coverage.
- **TLS reports.** The [cipher display](../ui/src/lib/tlsPostureModel.mjs#L151) accepts both generic and Nmap-specific data. The [grading branch](../scanner/grading.py#L481) subtracts eight points for Nmap weak indicators on non-local/private targets. Losing that input can remove this particular deduction. It does not predict an eight-point increase for every report. No current default caller of the [standalone cipher helper](../scanner/scanner_tools/nmap.py#L33) was established. Treat this as a conditional or historical compatibility risk.
- **SMTP.** In the [STARTTLS helper](../scanner/scanner_tools/smtp_scanner.py#L352), OpenSSL supplies negotiated session evidence. The optional offered-cipher list is populated separately from Nmap. The [command wrapper](../scanner/scanner_tools/smtp_scanner.py#L117) returns empty stdout on a missing executable, and the caller ignores the error and exit code. An empty list can therefore mean unavailable evidence. The module also has separate MX and banner logic. Default production invocation was not established.
- **Exposure.** [Scan sources](../api/exposure/service_sources.py#L109) and [Hunt sources](../api/exposure/hunt_service_sources.py#L24) retain independent HTTP and port evidence. Product/version correlation may lose inputs. A missing refresh does not establish remediation. Preserve prior timestamps, confidence and source. Flag stale evidence separately.
- **Incorrect attribution risk.** [Interface identity](../scanner/scanner_tools/device_evidence.py#L100) and [service state](../scanner/scanner_tools/device_evidence.py#L133) assign a literal Nmap source. These labels can misrepresent merged evidence. Include a synthetic non-Nmap record in export tests and require its actual source. Preserve accurate historical labels.
- **Historical data.** Package removal alone does not delete rows or remove readers. Retain old report rendering and export fixtures. A helper definition, parser, UI field or archived tool receipt alone does not prove that a current default scan executes that helper.

#### Release checklist for the gap analysis

1. **Block a drop-in package removal.** The two submission failures, diagnostic failure, three provider-bound capabilities and device verification dependency are concrete incompatibilities. A green web-only test is insufficient.
2. **Verify independent behavior.** Compare the same offline web, TLS, mail and exposure fixtures before and after removal. Validate that unrelated tools remain installed and that required versus optional evidence is visible. Include zero-port, missing-service, unsupported, mixed-fleet and previously saved records.
3. **Require a disposition for each unsupported outcome.** Record parity evidence or explicit acceptance of changed scope by product owners. Keep unknown outcomes open. No evidence here establishes an equivalent implementation for every lost function.
4. **Measure customer impact separately.** From historical assessment records, count distinct jobs requesting each capability, jobs with useful evidence unique to it, affected confirmed findings, score changes and retests. Split web-only, network-enabled, Hunt and device workloads. Deduplicate shared evidence by asset and observation. Report denominators and unknowns. No production telemetry, paired image run or complete integration suite was used for this audit, so no percentage of lost findings is claimed.

### C0.1. Can Naabu cover 99% without carrying Nmap licensing forward?

**Decision. Keep the existing Naabu dependency. Do not approve a one-for-one substitution or an upgrade on the strength of the MIT label.** The current open-port result is already attributed to Naabu. Keeping that result is continuity of existing coverage. It does not count as replacement of any evidence that only Nmap supplied. No audited configuration establishes both full outcome parity and independence from Nmap materials.

#### Version-specific findings

| Source reviewed | Finding | Product decision |
| --- | --- | --- |
| [ShakerScan image recipe](../scanner/Dockerfile#L70) and [Naabu v2.3.7 license](https://github.com/projectdiscovery/naabu/blob/v2.3.7/LICENSE.md) | ShakerScan builds v2.3.7. The project's own code is MIT with a copyright and permission notice condition | Keep the pin during the comparison. Verify notice delivery in the actual release |
| [v2.3.7 README](https://github.com/projectdiscovery/naabu/blob/v2.3.7/README.md#L330) | The documented service discovery integration requires a separate Nmap installation | Removing that installation also removes the documented dependency of this feature |
| [v2.3.7 module list](https://github.com/projectdiscovery/naabu/blob/v2.3.7/go.mod#L7), [import](https://github.com/projectdiscovery/naabu/blob/v2.3.7/pkg/runner/nmap.go#L8) and [wrapper license](https://github.com/Ullaakut/nmap/blob/v3.0.6/LICENSE) | The source references an MIT-licensed Go wrapper. Its name appearing in an inventory does not prove that the Nmap executable, scripts or databases ship. The wrapper license does not grant rights to those assets | Classify inventory hits by exact component and origin. Confirm the resolved graph because the image build changes dependency versions |
| [Later upstream documentation, fixed revision](https://github.com/projectdiscovery/naabu/blob/36c5e6e277b30b47b53d1e76db19b7c51192c0a7/README.md#L439) | Upstream documents a separate Nmap service-probe database for certain service-version and UDP features. It explicitly says it does not distribute that database. This is a different revision from the ShakerScan pin | Do not credit those features to v2.3.7 or assume a future upgrade removes the data dependency. An absent executable alone is insufficient evidence |
| [Nmap license annotations](https://nmap.org/npsl/npsl-annotated.html) and [OEM terms overview](https://nmap.org/oem/) | The publisher specifically discusses reading covered data files, dedicated execution and output parsing. Rights vary with version and use | Review exact artifacts and retained readers with counsel. Do not assume a customer-supplied installation, separate process or translated data changes the rights. OEM licensing is a separate commercial option if the removal decision changes |

There are three different denominators. **Web jobs unaffected** can be high because many jobs never requested network evidence. **Existing port observations retained** can also be high because Naabu already produces them. **Nmap-dependent outcomes preserved** remains unknown. The first two do not estimate the third. For a fleet with no qualifying worker, the two guarded device submission paths in C0 fail before useful work can happen.

#### What to keep, build and defer

| Product responsibility | Reuse | Implement in ShakerScan | Remaining release condition |
| --- | --- | --- | --- |
| Availability and routing | Existing worker reports, build checks and device capacity states | A per-workflow availability explanation shared by API, UI and scheduling. Preserve refusal when required evidence cannot be supplied | No false readiness on a mixed fleet. A clearly unavailable workflow still counts as lost functionality |
| Evidence and exposure history | Current Naabu observations, native structured records and existing Scan and Hunt readers | Source attribution per observation, original timestamps, historical schema readers, freshness and explicit unknown values | Preserve genuine observations. Never relabel an open port as a confirmed product, a missing refresh as remediation or an old result as current |
| Web, mail and TLS reports | Existing web evidence, native HTTPS results, OpenSSL session records and already reviewed report fields | Distinguish unavailable from empty, record the reason for score differences and retain prior evidence in historical reports | A negotiated session cannot substantiate the entire offered cipher list. Do not mark unobserved checks passed |
| Device posture, individual verification and Hunt | Existing saved results, permissions, budgets and UI history | Capability availability, audit trail for retired actions and a customer-visible limitations section | Verification, Nmap-derived service identity, required UDP accounting, the seven script outcomes and SNMP inspection remain unproven. No substitute approved by this review |
| Release compliance | [Existing Syft tooling](../.github/actions/sbom-tools/action.yml), [manifest checks](../scripts/release_sbom_coverage.py#L197), [release inventory](../scripts/release_sbom_stage2.py) and [notices](../THIRD_PARTY_NOTICES.md) | A release evidence ledger mapping each artifact to origin, license, distribution class, notices, reviewer and decision | Inspect every shipped architecture. A package list alone does not inventory all data, embedded assets or runtime dependencies |

**No new production dependency is proposed.** Keep the work above in the current API, reporting and release languages. It does not require the Go experiment. Do not recreate a third-party database, translate scripts, copy signatures or generate a substitute dataset from restricted inputs. An independently authored implementation still requires provenance review for any embedded material.

#### Existing license obligations to verify

- [TLSX v1.3.0](https://github.com/projectdiscovery/tlsx/blob/v1.3.0/LICENSE) is MIT at the [pinned version](../scanner/Dockerfile#L81). Keep its copyright and permission notice. Its presence in the image supplies no proof of equivalent report fields.
- [The bundled testssl.sh revision](https://github.com/testssl/testssl.sh/blob/5296954a701dd00240bec32feadffaa7eacb2bba/LICENSE) carries GPLv2 terms. This is an existing obligation. Review the actual source, modifications, bundled binaries and source-delivery method for distributed builds. Do not generalize the license of the script to every bundled file or to every independent application in the image.
- [ShakerScan's notices](../THIRD_PARTY_NOTICES.md#L7) refer to module source recorded in the SBOM. Verify that recipients actually receive required copyright and permission text for compiled MIT components. A module reference alone does not demonstrate this. Some [generated SPDX fields](../scripts/release_sbom.py#L423) use `NOASSERTION`. Treat those as unresolved evidence where material to the decision.
- Use the existing SBOM pipeline first. If file-level provenance remains unclear, [ScanCode Toolkit](https://github.com/aboutcode-org/scancode-toolkit#license) is an optional review aid in isolated CI, outside customer images. Review its own component and data terms if adopted. A scanner match requires human review.

#### Acceptance evidence for a removal release

1. **Separate distribution models.** Record internal assessment operations, published open-source images and proprietary self-hosted deliveries separately. For each, record the entity distributing or using the component, actual contents, rights relied upon and how notices and source obligations are satisfied. Verify the applicable license of the actual package version. This design is not a legal clearance.
2. **Check the built artifacts.** Compare immutable image digests per platform, package catalogs, linked modules, shipped layers, license bundles, scripts, data files and installer downloads. Include host-mounted resources and runtime file dependencies in an isolated offline fixture review. Distinguish historical labels and permissively licensed wrappers from covered material. Block unexplained provenance, missing notices or unapproved runtime data use. Do not infer clearance from a clean package-name search.
3. **Test business outcomes.** Take a fixed cohort of historical jobs with required Nmap-dependent outcomes. Count each required outcome once per job and asset. For each, require independently verified equivalence in meaning, scope, freshness, confidence and completeness. Count unknown, blocked and unavailable cases in the denominator. Report unmeasured cases separately and use “unknown” when there is no baseline. Replay verifies interpretation only. Collection equivalence requires separate evidence.
4. **Publish two measures.** Outcome retention equals equivalent required outcomes divided by baseline required outcomes. Job retention equals jobs preserving every required outcome divided by baseline jobs requiring any of them. Break down by workflow and severity. Publish counts alongside percentages. A high weighted average cannot waive a failed mandatory workflow or lost critical finding.
5. **Make a release decision.** Keep the full-parity gate closed until both licensing and functional evidence pass. If removal is urgent, explicitly approve and communicate any reduced scope under C3. A truthful incomplete report protects the customer but does not restore missing coverage.

### C0.2. Which product, version and CVE claims depend on Nmap?

**Decision. Treat device product and version data as mixed-source until individual claims can be attributed.** Exposure's advisory calculation works on stored records without running Nmap. Its inputs can still depend on Nmap. Losing an input can change which advisories appear, even when the advisory snapshot and matcher are unchanged. Keep the device parity gate closed. Treat new device submission availability (C0), surviving software identities and verified findings as three separate measures.

This is a source and offline reporting audit at [3ee4a4b7](https://github.com/andriyze/shakerscan/tree/3ee4a4b7c98eb7be3e3d4fe3a3f1d412aa12567c). No live collection, production database, paired fleet or per-provider coverage experiment was available. The analysis concerns the interpretation of existing evidence. It does not specify a substitute fingerprinting engine.

| Question | What the code establishes | What remains unknown |
| --- | --- | --- |
| Is a service label a product? | No. [Identity fields](../scanner/scanner_tools/service_identity.py#L104) separate protocol, product, version, announced build, version basis and authentication. A port hint by itself proves none of these | How many distinct products have independently supported names |
| Who supplied the displayed product? | [Device XML parsing](../scanner/scanner_tools/device_posture.py#L500) reads product, version and the first CPE. [The merge](../scanner/scanner_tools/device_posture.py#L974) retains nonempty values. [Native identity handling](../scanner/scanner_tools/device_service_identity.py#L75) saves a nested record and only fills empty top-level product and version fields | A populated top-level field does not tell us whether native evidence agrees, disagrees or is absent |
| Who supplied the version? | Product and version fallbacks are independent. A pre-existing product can be paired with a version from another source. The nested build string has a different meaning from an upstream version | Whether the sources refer to the same product and build. A native identification count cannot be interpreted as version coverage |
| Does every product need a provider-supplied CPE? | No. [Exposure](../api/exposure/service_intel.py#L475) can use supplied identifiers or derive identifiers from known products. [HTTP and application observations](../api/exposure/service_inventory.py#L167) are separate evidence paths | A derived identifier is an interpretation of its input, not independent corroboration. A web application and its listener can be different components |
| Does CVE correlation require Nmap at evaluation time? | Neither the [Exposure enrichment path](../api/exposure/service_intel.py#L434) nor [device advisory review](../api/devices/router.py#L3148) runs Nmap to evaluate stored identities. Both consume a snapshot and stored identity data | The share of advisories that would lose their only supporting identity without Nmap |
| Does losing a candidate mean losing a verified finding? | No. [Exposure candidates](../api/exposure/service_intel.py#L541) start without linked validation. [Device proof](../api/family_proof.py#L97) requires authoritative identity as well as an exact identity, affected range and verified snapshot | How many independently validated findings relied on a particular source |

**Historical evidence limit.** Rechecked the [pre-removal benchmark directory](https://github.com/andriyze/shakerscan/tree/f56580eb50ef73ad6c2a9c40042d0d8541b312d6/results/benchmark-runs) associated with [the scorecard cleanup](https://github.com/andriyze/shakerscan/commit/97e873e53434048787a82143a7b603dc588d6770). The 54 JSON files contain 43 distinct scan IDs after repeats and error-only records are excluded. None contained the checked product or version source fields, protocol identity, identity evidence tier or CVE candidate list. They summarize web benchmarks. Zero of these files supports a field-level dependency estimate. Neither 0% nor 99% follows from them.

#### Findings in the reporting path

**1. Highest priority. Missing evidence can be recorded as a refutation.** [Device advisory review](../api/devices/router.py#L3152) looks for the requested advisory in a result list limited to 50. It sets `version_outside_affected_range` when the match is absent. [The matcher](../scanner/scanner_tools/device_advisories.py#L516) can stop at its limit. Absence can also mean unknown identity or a changed snapshot. [The family evaluator](../api/family_proof.py#L166) treats that flag as refuting evidence. An isolated check of the evaluator produced `inconclusive` for empty evidence and `refuted` with that flag. This demonstrates the predicate, not a count of incorrect production decisions.

Require explicit, comparable version evidence and a specific advisory exclusion before reporting an out-of-range result. Keep missing identity, missing advisory and truncated results inconclusive with distinct reasons. Test that disappearance of a provider never closes a prior finding by itself.

**2. A retained table label can suppress a separately observed identity.** [Device source projection](../api/exposure/service_sources.py#L25) reads both the stored detection method and nested identity. It forwards selected nested metadata while taking product and version from the stored service columns. [Normalization](../api/exposure/service_inventory.py#L214) clears product, version and CPE for a table label and excludes the associated identity fields. This is correct for an uncorroborated hint. The same branch can discard a separate observed claim when both survive in one row.

An offline check passed a fictional product and version with a nested identified record through the actual device source and normalization functions. Only the method varied.

| Stored method | Output product | Output version | Output protocol | Components |
| --- | --- | --- | --- | ---: |
| table | absent | absent | absent | 0 |
| probed | Example | 1.2 | example | 1 |
| absent | Example | 1.2 | example | 1 |

This reproduces a projection difference. It does not establish how often the persistence layer writes this combination. Add a database round-trip test before estimating prevalence. Keep a bare table hint untrusted. Where separately supported claims exist, report their own provenance and surface conflicts rather than silently combining evidence.

**3. The final source label cannot measure contribution.** [Evidence construction](../scanner/scanner_tools/device_evidence.py#L100) writes a literal Nmap label for interface and service-state observations. [Component provenance](../api/exposure/service_components.py#L79) records basis, evidence reference, recipe and source field, but a merged service row can already contain multiple producers. [Network component conversion](../api/exposure/service_components.py#L39) labels a parsed upstream version as reported. This label alone does not prove who observed it. Count neither literal Nmap labels nor generic network fingerprints as exclusive Nmap credit. Treat untraceable older records as unknown.

**4. A fresh product can coexist with a stale version.** [Component merging](../api/exposure/service_components.py#L91) intentionally retains a version when a later product claim lacks one. A synthetic versioned claim on December 1 and product-only refresh on December 20 yielded recent product and stale version on December 21 under the seven-day policy. [Field freshness](../api/exposure/service_components.py#L157) distinguishes these. The [candidate summary](../api/exposure/service_intel.py#L560) copies service-level identity staleness. Do not present that single flag as evidence of a fresh version. Show the timestamp and freshness of the version actually used for the advisory.

**5. Candidate totals cannot establish source coverage.** The [Exposure component selection](../api/exposure/service_intel.py#L379) prefers named components and falls back to a legacy service identity. [Candidate projection](../api/exposure/service_intel.py#L563) keeps one entry per advisory ID per service and displays at most 30. [Component storage](../api/exposure/service_components.py#L33) also bounds history and references. Review original retained claims before deduplication where available. Report truncation and unavailable history as unknown.

#### How to interpret CVE claims

- [Applicability](../api/exposure/service_intel.py#L406) distinguishes an identified product and reported upstream version in an exact affected range from probable names, inferred or missing versions, distribution packages and unresolved ranges. A candidate labelled affected is still a candidate. Local remediation status is a separate fact.
- The [identity evidence tier](../scanner/scanner_tools/device_advisories.py#L156) defaults to fingerprint evidence when an authoritative tier is missing or invalid. The [matcher](../scanner/scanner_tools/device_advisories.py#L519) distinguishes an exact fingerprint match from authoritative inventory. Native and external fingerprints both need independent evidence for a stronger claim.
- [NIST's CPE explanation](https://nvd.nist.gov/general/faq-sections/cpe-faqs) distinguishes product identifiers from applicability statements. [Red Hat's backporting guidance](https://access.redhat.com/security/updates/backporting) explains why an upstream version alone can misrepresent patch status. Preserve package revisions and vendor status. Never present a missing or incomparable version as fixed.

#### Required decision report before removing a provider

Use authorized, retained records only. Hold the advisory snapshot, observation window, freshness cutoff and enabled intelligence sources fixed. Keep device, Scan, Hunt and web application cohorts separate. For each asset and component, report independent counts for protocol, product, exact version or build, CPE, advisory candidate and verified finding. Require compatible component identity, observation time and evidence for each field. A copied claim, derived CPE or repeated export counts once.

| Evidence category | Decision rule |
| --- | --- |
| Nmap-only in retained evidence | A traceable Nmap claim exists and the comparable source records are complete with no equivalent independent claim |
| Independently supported | An independently attributable record supports the same field for the same component and time window. Report agreement with Nmap separately |
| Conflicting | Product, build, component or time binding disagrees. Do not give either source exclusive credit |
| Unknown | Missing provider history, incomplete job, stale version, merged-only source, absent comparison or truncated evidence |

Publish the four counts and denominator for each field. Report Nmap-only divided by all eligible records as a documented lower bound, with unknowns and conflicts visible. Distinguish advisory candidates that lose support from independently verified findings whose evidence remains valid. Do not estimate what a different collector would have discovered from historical absence. Require review of all unsupported customer-critical identities before declaring parity.

### C1. Freeze a compatibility ledger

At implementation start, inventory tracked references to Nmap, NSE, related packages, paths, data files, output formats and generated contracts. Include runtime images, release archives, SBOMs, installer defaults, UI, documentation and downstream enterprise packaging. Classify each occurrence as execution, readiness, historical reader, presentation, fixture, negative assertion or unrelated match. GitHub search is capped and cannot establish completeness.

For each supported outcome record its owner, current public fields, source evidence, supported platforms, current consumers, fixture ID, expected result, candidate evidence, license review, test result and disposition. Use sanitized archived results where permitted and independently authored synthetic fixtures. Keep restricted data and third-party databases out of the fixtures. **Unknown means blocked for a parity release.**

| Surface and source anchors | Preservation requirement | Evidence required before cutover |
| --- | --- | --- |
| [Device readiness](../api/devices/router.py), [capacity states](../api/devices/readiness.py), worker projection, health checks | Replace the hardcoded Nmap plus Naabu test with explicit requirements for each supported workflow. Preserve build freshness and separate disabled, starting, stale and unavailable states | Mixed-version worker fixtures show each job eligible only on a capable current worker. Unrelated jobs remain available |
| Device reachability, posture, device_probe, device_service_identity | Retain evidence strength, uncertainty, identity, timestamps and coverage boundaries | Matched positive, negative, ambiguous, unavailable and partial records. A label inferred from a port never becomes a verified identity |
| TCP enrichment and UDP coverage, [coverage UI](../ui/src/lib/networkScanCoverage.mjs) | Preserve distinct stages, denominators, no-response semantics and truncated counts. Keep Naabu | Compare normalized coverage summaries and UI snapshots. Silence never becomes confirmed absence |
| Hunt registry, worker projection, investigation specs, NSE and related capability contracts | Preserve supported observations, authorization boundaries, accounting, provenance and saved investigation history. Retire provider-specific execution IDs explicitly | Generated inventories agree across API, UI and workers. Old writes receive an actionable unsupported response. Saved reads continue. No substitute advertised without evidence |
| SMTP, TLS, grading and report sections | Preserve supported evidence fields, confidence and score interpretation | Compare archived and synthetic complete, missing and contradictory evidence through JSON, UI and report output. Missing evidence cannot improve a grade |
| [Service inventory](../api/exposure/service_inventory.py), exposure history and target posture | Preserve stable asset identity, deduplication, prior source and change history | Import historical results twice. No duplicate assets, false closures, artificial new findings or source relabeling |
| CLI, settings, traffic attribution, help, generated types and skills | Show only available current functionality. Continue displaying historical tool names | Snapshot new and historical views. Deprecated writes fail clearly. Regenerate from authoritative contracts |
| Scanner image, API image, deployment and enterprise consumers | Keep all unrelated tools, permissions they require and supported packaging paths | Artifact inventory diff, cold start, health and upgrade tests for each supported image and architecture |

At the baseline, [devices/router.py](../api/devices/router.py#L758) explicitly requires both tools and publishes provider details near lines 787–795. [Dockerfile.api](../scanner/Dockerfile.api#L107) already rejects Nmap. Keep that negative assertion. Removing every textual match would break useful guards and historical compatibility.

### C2. Sequence the changes

1. **Readers first.** Introduce an additive internal observation envelope with source and schema version, evidence reference, confidence, time, completeness and reason. Map historic records on read without rewriting originals. Preserve null versus empty, stable IDs and existing export fields. Keep golden reports for previous releases.
2. **Separate availability from history.** Derive availability from approved current capabilities. Use one definition for health, routing and presentation. Treat missing declarations conservatively. Deploy readers and API compatibility before new worker images. Test old API with new worker and new API with old worker. For incompatible pairs refuse the assignment before execution and surface the upgrade requirement.
3. **Review each dependency.** For every active row require an independent license review and evidence of equivalent outcomes. Record unresolved gaps separately. Existing tools remain in scope and must pass unchanged regression suites. Never assume two producers are equivalent based on similar names. Do not bundle copied Nmap scripts, probes, databases or derivatives.
4. **Retire execution.** Once outcomes are accepted, remove active adapters, launch paths, mandatory health checks, provider-specific declarations and installation hooks. Retain only reviewed historical readers, test fixtures and absence checks. Old queued work must be drained before cutover or explicitly held for review. Never translate a queued provider-specific request silently.
5. **Remove distribution artifacts.** Remove the package from [scanner/Dockerfile](../scanner/Dockerfile), check transitive packages and every shipped layer, local caches included in artifacts, executable paths, bundled scripts and data. Verify a host installation cannot reactivate retired behavior. Review native packages and downstream enterprise images separately. Update [third-party notices](../THIRD_PARTY_NOTICES.md) to match shipped artifacts while preserving historical obligations. Review privileges against all retained tools before making changes.
6. **Update consumers together.** Regenerate inventories and types, update operator help and release notes, exercise the CLI, UI, reports and enterprise readiness against the candidate. Coordinate the enterprise deployment and documentation work in its own repository. No enterprise changes are included here.

The [Nmap license annotations](https://nmap.org/npsl/npsl-annotated.html) discuss data files and software designed to execute and parse Nmap. Review the actual shipped version and distribution model with counsel, including any retained compatibility code. Moving execution to another language, separating a process or relying on a host install does not establish clearance.

### C3. Release and rollback

- **Parity gate.** Require every supported outcome to have an owner, approved license disposition and passing fixture plus integration evidence. Have maintainers compare supported behavior on independently validated builds. Offline replay proves compatibility of consumers only. It cannot establish current collection equivalence.
- **Packaging gate.** Require no Nmap runtime dependency or covered material in shipped artifacts, no retired execution paths, no unrelated tool removals and no new unapproved licenses. Require matching release notes, SBOM and inventories.
- **If a gap remains.** Block the full-parity release. If distribution must stop immediately, hold affected distribution or obtain explicit product approval for a documented reduced-coverage release. Mark unavailable outcomes in advance and in the final report. Do not call that release functionally equivalent.
- **Rollback.** Keep an approved Nmap-free recovery image and backward-compatible readers. Rehearse restoring the prior compatible API and routing configuration without reintroducing restricted artifacts. If no approved image can supply an outcome, pause those jobs and preserve pending work. Do not roll back to an unapproved image.

## D. Reviewable delivery order

| Change | Responsible area | Dependencies | Acceptance artifact |
| --- | --- | --- | --- |
| A1 | Runtime and QA | None | Reproduction tests and baseline metrics |
| C1 | Product, packaging and QA | None | Outcome ledger and artifact inventory |
| A2–A3 | Runtime and reporting | A1 | Corrected Python, compatibility tests and failure receipts |
| C2 readers and readiness | API, UI and data | C1 | Historical report comparisons and mixed-version matrix |
| B1 | Runtime and operations | A3 | Reproducible benchmark and written go/no-go decision |
| C2 retirement and C3 | Release, enterprise and licensing reviewers | C1, compatible readers, independently accepted outcomes | Signed-off ledger, image diff and rehearsed recovery |
| B2, only if justified | Runtime and release | B1 and a stable provider baseline | Canary measurements and tested Python fallback |

Run focused tests first, then the repository's Python, PostgreSQL, generated inventory, UI and image checks applicable to each change. Include [receipt tests](../tests/test_subprocess_receipts.py), [network readiness](../ui/src/lib/networkReadiness.test.mjs), [coverage snapshots](../ui/tests/network-scan-coverage.test.mjs) and [service intelligence](../tests/test_service_intelligence.py). Preserve existing test gates. Replace obsolete execution assertions with behavioral coverage for the corresponding outcome before retiring them.

A successful end state may be corrected Python with no Go helper. A successful Nmap retirement requires both a clean distribution and evidence that each promised outcome survived.
