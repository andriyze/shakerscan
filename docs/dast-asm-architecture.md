# DAST Execution and Continuous ASM Architecture

**Status (reconciled 2026-12-30):** current implementation reference. This document describes the
shipped local and broker execution model and its safety boundaries. Future fleet work belongs in
[`multi-node-architecture.md`](multi-node-architecture.md); release gates belong in
[`release-process.md`](release-process.md).

## Purpose

ShakerScan has two related ways to test web applications:

- **One-shot DAST** runs a bounded scan against a target and produces one logical report.
- **Continuous ASM** retains endpoint inventory and coverage state, then schedules small discovery
  or testing waves to improve that state over time.

They share workers, scanner modules, proof contracts, findings, budgets, cancellation, and build
fingerprints. They do not share the same product lifecycle: DAST answers “what did this assessment
find?”, while ASM answers “what remains untested and what bounded work should run next?”

## Local execution model

The API persists a scan and queues work in Redis. Workers claim jobs, execute scanner modules, write
heartbeats and result state to PostgreSQL, and persist findings through the common evidence and
proof gates.

### One deterministic Scan

Every new assessment uses the same deterministic Scan pipeline. `fast`, `balanced`, `thorough`, and opt-in `deep`
are resource ceilings; active testing, network discovery, and subdomain discovery are explicit
permissions. Historical mode names are translated only at the compatibility boundary and do not
select a second engine or module registry. Phases are ordered where later work depends on earlier
discovery, while individual capabilities may apply their own bounded concurrency.

Fast does not continue slow request-body SQLi candidates beyond what one 375-second round can
fund: a technique whose next unit needs more is reported inconclusive for budget. Use Balanced,
Thorough or Hunt for slow request bodies. On every ceiling, SQLi verdicts are per technique: a
technique that no round, or the candidate's part of the Scan's residual, can fund is reported
inconclusive for budget while the candidate's other techniques still run, and a candidate still
waiting when the Scan ends is reported inconclusive for an exhausted budget. The continuation
residual is shared between the verifier lanes rather than taken by SQLi first.

### Parent, plan, shard, merge

Eligible active scans can use the shipped local scatter/gather path:

1. The **parent** represents the user-visible logical scan.
2. A placed **discovery** job runs on the selected local or broker node and persists its result.
3. A local-only **plan** resolves budgets and commits the complete child set before queue publication.
4. A capability-preserving **backbone** and self-contained endpoint **shards** run concurrently.
5. The **merge** job combines evidence, receipts, findings, coverage, and failure state into the
   parent result.

Child implementation rows are hidden from normal scan lists. Scan detail exposes logical progress
and shard rollups. A parent cannot report stronger completion or coverage than its children support:
failed, cancelled, partial, stale, missing, or malformed shard telemetry degrades the rollup.

Parallel coverage adds breadth across workers without changing Scan identity: the backbone retains
browser, DOM-XSS, posture, and global checks, while endpoint shards avoid repeating them. Use one
deterministic Scan with the benchmark's fixed policy and budget for quality comparisons. Treat
parallel coverage as a separately bounded compound workload when validating scatter/gather
correctness, endpoint breadth, or multi-node execution.

## Continuous ASM loop

Continuous ASM maintains a target-scoped endpoint inventory and selects the next bounded action:

1. **Observe:** normalize endpoints from scans, crawling, JavaScript, API artifacts, discovery, and
   application-graph facts.
2. **Measure:** calculate coverage from completed attempts and family proof, not endpoint presence
   alone.
3. **Explain:** return gaps, blocked prerequisites, scheduler state, and recommended campaigns.
4. **Act:** queue discovery or claim an untested/stale endpoint batch.
5. **Record:** persist attempts, receipts, findings, coverage effects, and the next eligible action.

`POST /targets/{id}/asm/improve` is the normal entry point. It chooses recon, testing, or `wait`
based on inventory and active work. Manual recon and test endpoints remain available for explicit
operator control.

ASM waves are a first-class schedule kind: `schedules.schedule_kind = 'asm_improve'`. Legacy rows
encoded as `scan_options.kind = 'asm_improve'` remain readable for compatibility, but new clients
should use the first-class kind.

## Inventory, claims, and coverage

Endpoint inventory is durable and target-scoped. Normalization prevents equivalent URLs from
becoming competing work, while method, source, API-likeness, auth observations, graph relationships,
and freshness remain available for prioritization.

Workers claim endpoint work with durable ownership and live lease renewal
(`keep_test_batch_leased`) while tests execute. Settlement runs under a row lock so an expired or
reclaimed lease falls back conservatively to `partial` rather than clobbering a later owner, and
per-endpoint V2 receipt evidence projects into durable coverage state. Scheduled `asm_improve`
waves honor the target's standing authorization, and Certificate Transparency monitoring (Gungnir)
is tenant-scoped with per-root-domain daily and hourly caps. Attempts distinguish at least:

- completed testing;
- skipped or blocked work;
- cancellation;
- timeout or failure;
- partial execution or exhausted budget;
- missing/unobserved telemetry.

Only completed, applicable attempts contribute positive coverage. Missing telemetry never means
clean. Family rollups distinguish completed proof from attempts, and auth/BOLA coverage cannot be
claimed from configured identities alone.

Supported focused ASM families are `all`, `sqli`, `xss`, credential-gated `auth`, and gated `bola`.
Auth requires an accepted primary context. BOLA additionally requires a second distinct accepted
principal and explicit deep/exploit intent.

## Budgets and metering

Every path resolves bounded time, endpoint, parameter, payload, redirect, response-size, and request
controls where the adapter supports them. Receipts report enforcement and metering quality rather
than implying exactness where only an estimate or adapter-reported value exists.

Parallel-coverage discovery is a separate placed job with a three-minute passive budget. It must finish
and persist a non-empty manifest before fan-out; a failed discovery fails the parent visibly instead
of creating empty endpoint shards.

Scope sharding partitions the parent's request ceiling across disjoint children. Parallel coverage is an
explicit compound workload: one complete backbone plus separately bounded endpoint slices. Endpoint
children never inherit the full parent request ceiling and do not repeat crawl/browser/Nuclei work;
the parent records the planned aggregate and backbone request budgets. The merge uses aggregate
receipts and fails conservatively when consumption or completion cannot be trusted.
ASM uses smaller target-scoped batches and applies scheduler limits such as active-work exclusion,
minimum interval, daily caps, allowed windows, and stale-worker rejection.

## Proof and findings

All DAST and ASM findings use the same proof authority:

- deterministic evidence and replay control verified status;
- AI may explain, correlate, plan, or downgrade within policy, but cannot manufacture proof;
- configured or attempted auth does not prove accepted auth;
- a finding label does not prove distinct-principal BOLA;
- incomplete attack chains remain partial rather than rendering as fully observed exploitation.

Registry `severity_rules` may remain advisory with the current wired severity caps. The executable
proof contracts and caps for XSS, SQLi, BOLA, auth, mass assignment, and JWT remain authoritative.

Findings from ordinary assessments use the DAST source. Scanner findings launched by Continuous ASM
use ASM context. Scanner findings driven by Hunt are exposed through the Hunt source so a
single finding does not present competing user-facing origins.

## SARIF 2.1.0 export and CI/CD release gates

Completed Scans expose two machine-consumable release outputs:

- **SARIF 2.1.0 (`GET /scans/{id}/sarif`, `shakerscan scan sarif`):** exports structured rules,
  locations, and redacted request/response evidence (cookie and header secrets scrubbed) for code
  scanning and security dashboards.
- **Deployment decision (`GET /scans/{id}/deployment-decision`, `shakerscan scan gate`):** evaluates
  product-separated policy profiles fail-closed against active findings and execution completeness.
  By default, the gate passes only a complete, unblocked Scan with an explicit `allow` and all
  required evidence. The optional `--allow-review` flag can waive review or approval when other
  policy evidence is missing. Incomplete execution and truncated active-finding history always
  prevent a pass. See [CLI exit codes](client.md#scan-reports-and-release-gates).

## Cancellation, failure, and stale builds

Cancellation is cooperative across parent, child, tool, and active-check boundaries. A parent waits
for terminal child state or reports an honest degraded result; it does not convert unfinished work
into success.

Workers advertise a build fingerprint. Release and benchmark submissions can require a uniform
current fleet. Scan records stamp the expected fingerprint and stale-worker count at submission so
results cannot later be mistaken for current-build evidence.

### Maintenance loops and bounded queue reads

The control plane's maintenance loops (stale-scan checker, lost-handoff recovery, scheduler,
Continuous ASM dispatcher, artifact retention, and the workers' budget-reservation sweep) each run
in one process at a time: the process holding the loop's PostgreSQL advisory lock. A tick that
outlives its time bound gives up that lock so another process can take over. Every tick does
bounded work: batches read from a cursor, never a whole table or the whole Redis keyspace.
A tick that gave up its lock may still be finishing while the next leader's first tick runs, so
the Continuous ASM dispatcher also claims each target before dispatching it: the recon or test
stamp it writes is a compare-and-set on the value its tick read, and a tick that finds it already
moved leaves the target to the dispatch that moved it. A dispatch that then fails gives the stamp
back.

The indexes these loops and the bounded lists read through are built after the API starts serving,
concurrently, by one process at a time; the same builder drops indexes they made redundant.
`GET /health` reports the outcome as `loop_indexes`: `ok`, `building`, or `failed` when declared
indexes are missing or invalid and no build is running (the next start retries them), with the
names and this process's last run.

The loops read the Redis queues in pages and stop after `SHAKERSCAN_QUEUE_SCAN_MAX_ENTRIES` entries
(default 20,000). A job not seen in a read that stopped at that bound, or that failed, is treated as
unknown, never as missing. While a backlog is larger than the bound, a pending Scan whose queue
entry was lost is therefore not queued again or flagged "queue handoff unknown" until the backlog
drains below it. Likewise a running Scan is never terminated for a missing heartbeat until its job
record has been looked up directly, or a complete non-blocking walk of the job records has found
none naming it. `GET /queue/stats` uses the same bounded reads, writes nothing (apart from a
five-second cache), and reports `queue_consistency.complete: false` when a bound was reached.

Broker fleets add authenticated leases, acknowledgement, fencing, artifact transfer, placement, and
partition behavior around the same self-contained shard contract. Discovery follows placement;
fan-out and merge remain local-only control-plane work. Those requirements are defined in
[`multi-node-architecture.md`](multi-node-architecture.md).

## User-facing surfaces

- **New Scan** selects a resource ceiling, explicit permissions, optional parallel coverage, and
  lower custom ceilings.
- **Scans / Scan Detail** show one logical assessment, progress, partial/failure state, receipts,
  coverage, proof, SARIF download, release gate decision, and report output.
- **Continuous ASM** shows target coverage, family rollups, gaps, recommendations, scheduler state,
  endpoint inventory, and the target campaign timeline.
- **Schedules** manages recurring normal scans and first-class `asm_improve` waves.
- **Dashboard** summarizes queue, worker, stale-build, ASM, and release-relevant operational state.

The normal ASM action is **Improve coverage**. Hunt is a separate AI-driven investigation and
must not be presented as another ASM batch or compatibility `/research` campaign.

## Primary API surface

```text
GET  /scan/contracts
POST /scans
POST /scans/batch
GET  /scans/{id}
GET  /scans/{id}/sarif
GET  /scans/{id}/deployment-decision
POST /scans/{id}/cancel

GET  /targets/{id}/asm/endpoints
GET  /targets/{id}/asm/coverage
GET  /targets/{id}/asm/gaps
GET  /targets/{id}/asm/activity
POST /targets/{id}/asm/improve
POST /targets/{id}/asm/recon
POST /targets/{id}/asm/test

GET  /workers
GET  /queue/stats
```

The exhaustive route, schema, CLI, registry, table, and UI inventory is generated in
[`functionality-reference.md`](functionality-reference.md).

## Acceptance boundaries

A release claim for this architecture requires:

- parent/shard/ASM rollups that fail conservatively under missing or malformed telemetry;
- bounded active work and effective cancellation;
- proof-gated critical/high findings;
- accepted-auth and distinct-principal evidence for authenticated claims;
- a current, uniform worker fleet for benchmark evidence;
- one deterministic fixed-policy scorecard for DAST quality and separate scatter/gather tests for
  parallel safety;
- migration and rollback validation for durable inventory, attempts, schedules, and results.

Future improvements belong in focused architecture/decision documents, not in this current
architecture reference.
