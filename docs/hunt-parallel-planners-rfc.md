# RFC: Parallel sub-planners and other lessons from agentic attack harnesses

**Status:** proposal (RFC); phases 1 to 5 implemented in part (see "Implementation state"),
hardened after an architecture review on 2026-12-18 ("Review hardening"). Parallel slots stay
off by default until phase 6 has measured them; Features 2 to 4 are the recommended next work
(see "Recommended order"). Drafted 2026-12-17 against `main` at `9d0cff9e7`. Code, migrations,
tests and the live contracts stay authoritative.

## Why this RFC

Public reporting on ARTEX, an open-source agentic attack harness (Unsupervised Learning's
"ARTEX, Taken Apart", December 2026, drawing on a community fork's public architecture docs),
describes a design close to Hunt's. Both keep memory and structure in the server and treat the
model as a stateless, swappable reasoner. Each has an advantage over the other:

- **ARTEX** spends more effort per unit of time. A planner wakes on every graph change, many
  workers each claim one small task, workers read each other's traces, and a task winds down
  when a wake-up queues nothing new.
- **Hunt** produces work people can trust. The server owns scope, authorization, budgets and
  approvals, and only deterministic proof creates a verified finding. ARTEX's operator
  configures every one of its guardrails, including an automatic-approval "turbo" mode, and its
  model judges its own findings.

This RFC proposes taking ARTEX's throughput features into Hunt without giving up any of Hunt's
trust boundaries. The main feature is **parallel sub-planners inside one Hunt**. Five smaller
features follow, and the RFC also lists the ARTEX features we explicitly reject.

## Current Hunt architecture (as of `9d0cff9e7`)

This section is written from the code, not from [hunt-architecture.md](hunt-architecture.md),
whose direction section dates from 2026-09. Several things have changed since then that matter
to this proposal.

### Lanes that already run in parallel inside one Hunt

1. **The engine lane.** A web or API Hunt maps and tests its target itself
   (`api/hunt/auto_discovery.py`, `api/hunt/server_sweep.py`):
   - Discovery: crawl, content discovery, description and product probes.
   - A deterministic sweep: reads of every mapped route, default credentials, function-level
     authorization, the injection verifiers from a long queue, and `request.verify` checks from a
     short queue.

   Every step is an ordinary capability call with a fixed idempotency key, under the same scope,
   pacing, reservation and approval checks as the planner's calls. Its actions carry
   `input_summary.engine_work`. Its progress is tracked in process memory (`_STATE`). A restarted
   API reports steps that never ran as not run, and only the recorded finish survives on the Hunt
   row.
2. **The planner lane.** One external planner (the operator's coding agent) drives the Hunt
   through `/hunts/{id}`. The run service steers it toward what no deterministic check can do
   (`ENGINE_WEB_ACTION`): use the application as its users do, compare two accounts, and work
   multi-step and business-logic paths.
3. **Actions in flight.** A capability call can return `running`. A Hunt may hold up to
   `long_actions_per_hunt(workers)` long actions at once (capped by `MAX_LONG_ACTIONS_PER_HUNT`,
   16), and engine work leaves at least one long slot for the planner
   (`api/hunt/agent_job_concurrency.py`). Admission takes the Hunt row lock, so two calls cannot
   both reserve the last slot or the last unit of a budget.

### Coordination primitives that already exist

| Primitive | Where | What it does today |
|---|---|---|
| Lead board | `api/hunt/hunt_hypotheses.py` | Shared by every Hunt on a target. Claims are compare-and-set with a 15-minute lease. The claim owner is `hunt:<uuid>`. Leads are released when the Hunt ends (`hypothesis_release.py`). |
| Activity wait | `api/hunt/activity.py` | Returns ids and states once an action settles, a permission request is decided or a lead moves. Waits up to 15 seconds. Written for "a planner with several things in flight". |
| Attempts index | `api/hunt/attempts.py` | Every settled testing action on the target, grouped by capability, method, route template and principal. Visible across concurrent Hunts. |
| Traffic search | `api/hunt/traffic_search.py` | Archived calls across the target's Scans and Hunts, as references and metadata only. |
| Coverage ledger and gaps | `coverage_ledger.py`, `coverage_gaps.py` | Exact angles bound to actions that really ran; untested authorization boundaries in the application graph. |
| Checkpoint and continue | `/hunts/{id}/checkpoint`, `knowledge_continue.py` | Bounded handoffs for a new planner or context window. Advisory only. |
| Planner lease | `planner_lease.py`, `planner_gateway.py` | Optional authenticated ingress. The operator issues one lease per Hunt, with a `planner_id`. The planner listener has no route that issues leases or decides permission requests. |
| Yield report | `yield_measures.py` | Offline calibration: requests spent, and findings and lead outcomes per capability and lead source. |

### Gaps that matter here

- **Actions carry no planner identity.** `hunt_actions` records the capability and the
  `engine_work` marker, but nothing says which planner session made a call.
  `planner_identity` reaches the request scope only through the gateway, where operator-identity
  checks use it, and it is never persisted.
- **Lead claims are per Hunt.** Two sub-planners in one Hunt would both be `hunt:<uuid>`, so the
  compare-and-set claim cannot stop them from taking the same lead.
- **The activity wait cannot be split by planner.** Every waiter sees every settlement.
- **Budgets are one pool.** One busy planner can use up a budget that another lane needed.
- **The engine lane's progress is not durable.** It does not survive an API restart.
- **"Done" is the planner's call alone.** Nothing on the server says that the frontier has
  stopped producing anything new.

Concurrent Hunts on one target already provide coarse parallelism. They do not share one
objective, one authority snapshot or one budget, and an operator has to authorize and watch each
of them.

## Proposed architecture

```text
                    operator: objective · authorization · budget · approvals
                                          │
                     ┌────────────────────┴────────────────────┐
                     │              HUNT (one run)              │
                     │  authority snapshot · budget · manifest  │
                     └───┬─────────────┬───────────────┬───────┘
                         │             │               │
              ┌──────────▼───┐  ┌──────▼───────┐  ┌────▼─────────────┐
              │ engine lane   │  │ lead planner │  │ sub-planners 1..N │
              │ discovery +   │  │ decomposes,  │  │ each works the    │
              │ sweep (code)  │  │ assigns,     │  │ leads it claimed, │
              │ durable steps │  │ merges       │  │ within its slice  │
              └──────┬────────┘  └──────┬───────┘  └────┬─────────────┘
                     │   every action: same admission, scope, approvals,  │
                     │   reservation under the Hunt row lock, evidence     │
                     └──────────────┬───────────────────────┬─────────────┘
                                    ▼                       ▼
                    shared target knowledge          deterministic proof
             (inventory · lead board · attempts ·   (the only path to
              coverage · traffic · interpretations)    "verified")
```

A Hunt keeps one authority snapshot, one budget, one manifest and one proof path. Inside it,
**planner slots** add attribution, claim ownership, an optional budget slice and a fair share of
the Hunt's in-flight slots. A slot never adds authority. Every action from every slot goes
through the same admission that a single planner's action goes through today.

Roles are conventions, not separate APIs:

- **The lead planner** is slot `lead`, the session that started or adopted the Hunt. It reads
  the frontier, proposes and orders leads, asks for slots, and merges what the slots report into
  the debrief. Only the lead planner may call `finish`.
- **A sub-planner** is a slot named by the lead (`s1`, `s2`, …). It claims leads, runs
  capabilities, records candidates, angles and interpretations, and releases or settles its leads.
  It cannot finish, cancel or resume the Hunt, request a budget raise, or create slots.
- **The engine lane** keeps the reserved slot name `engine`. Its attribution replaces today's
  `input_summary.engine_work` marker.

The planning side, meaning how the lead splits work and which model each slot runs, belongs in
the Hunt skill and the planner's own tooling (AGENTS.md invariant 8). The server owns the
mechanism and the bounds: slot identity, claims, slices, fair share and attribution.

## Feature 1: parallel sub-planners

### 1a. Slot identity and attribution

- Add a nullable `planner_slot TEXT` to `hunt_actions`, and the same field on the rows a planner
  writes: candidates, coverage events, interpretations, and lead test records. A slot name
  matches a short closed pattern. `engine` is reserved, and `lead` is the default when no slot is
  given.
- How a slot is named:
  - **Local OSS, no gateway:** a `X-ShakerScan-Planner-Slot` header (or MCP tool argument) on
    `/hunts/{id}/*` calls. It is attribution, not authentication. A slot grants nothing, so the
    planner naming itself is safe, the same way an idempotency key is safe.
  - **Gateway mode:** the operator issues one lease per slot
    (`shakerscan hunt lease <id> --slots N`). Each lease binds `planner_id` to a slot name, and
    the gateway overwrites any header with the slot its lease names. This keeps the gateway rule
    that no route on the planner listener issues credentials.
- The Hunt's record and debrief, `GET /hunts/{id}/record` and the HTTP transaction export gain
  a per-slot breakdown. The yield report gains a slot dimension for offline comparison.

### 1b. Lead claims per slot

- The claim owner for a Hunt slot becomes `hunt:<uuid>/<slot>`, and `_HUNT_OWNER` accepts both
  forms. The compare-and-set claim then keeps two slots off one lead, using the existing code
  path. Arsenal and other Hunts still see the holder as that Hunt (`_holder`), and the slot
  appears only to the Hunt that owns it.
- Lead leases keep their existing defaults. When the lead planner ends a slot, or the slot's
  gateway lease expires, its claims go back on the board through `hypothesis_release` with the
  same state rules as a Hunt ending: `claimed` and `testing` return to `open`.
- Retraction stays per Hunt. An operator who retracts a Hunt retracts every slot. A per-slot
  retraction view is out of scope.

### 1c. Budget slices and fair share

- The lead planner may give a slot an optional **slice**: a ceiling on some or all Hunt budget
  dimensions, held in the Hunt's policy JSON and set through a planner-allowed route that only
  slot `lead` may call. Admission checks the slot's slice and the Hunt's ceiling in the same
  transaction under the existing Hunt row lock.
  - The total of all slices may never exceed the Hunt's ceiling.
  - Budget that no slice holds is shared.
  - A slice can only narrow. A sub-planner cannot widen its own slice or anyone else's, and the
    lead planner cannot widen a slice past the Hunt's remaining budget. Raising the Hunt's
    budget is still a person's `budget.raise` decision.
- Long in-flight slots are shared fairly. The engine keeps its current rule (it uses all but one
  long slot). The planner share is split round-robin across live slots, so one sub-planner that
  queues sixteen SQL injection verifications cannot starve the others. A refused admission
  reserves and records nothing, as today.
- `budget_warnings` and `policy_adjustments` name the slot when a slot's slice is what bound the
  action.

### 1d. Waiting and merging

- `query kind=activity` accepts `filter.planner_slot`. A sub-planner then waits only for its own
  actions and claims, plus lead moves on the target. The lead planner waits on everything.
- A new read, `query kind=slots`, returns one row per slot, computed from existing records with
  no new store:
  - claimed and settled leads
  - actions by status
  - candidates recorded and verified
  - budget used against its slice
  - its last activity time

  The lead planner merges slot results from this read and from the existing checkpoint, not from
  text that sub-planners pass back to it.
- The checkpoint gains `slots`, so a replacement lead planner can adopt a running set of slots.

### 1e. What does not change

- One authority snapshot per Hunt: scope, permissions, credential selection and grants.
- One approval path. A slot's `awaiting_permission` action raises the same permission request,
  and the operator approves it once per request, not per slot.
- One proof path. Slots record candidates, and only deterministic verifiers verify.
- One idempotency space per Hunt. The same key from two slots is the same action.
- Idle expiry counts activity from any slot.

### 1f. Review hardening

An architecture review of the first implementation found five ways several planners in one Hunt
still got in each other's way. Each fix below only narrows what a sub-planner can do or shows it
more; none grants anything.

- **Hunt-wide decisions are the lead's, enforced.** A sub-planner that finished its own lead and
  reflexively called `finish` ended the whole Hunt: its siblings and the engine's lane with it.
  `finish`, `cancel` and `resume` now refuse a sub-planner with 403 `planner_slot_not_lead`. A
  sub-planner's call that needs more Hunt budget may wait on a `budget.raise` already pending, but
  does not open one: it is refused 403 `planner_slot_not_lead`, reserving and recording nothing,
  and the lead's own call opens the request. (A person still decides every raise.)
- **Closing a slot.** `POST /hunts/{id}/planner-slots/{slot}/close` (lead only) returns that
  slot's `claimed` and `testing` leads to `open` at once, instead of after their 15-minute claim
  lease, and admits nothing more from it (409 `planner_slot_closed`, unrecorded). Closing is
  final for the Hunt: a crashed sub-planner that comes back cannot resume under the old name, and
  the lead starts its replacement under another slot name. Actions already in flight settle.
- **One target, shared pressure.** The pacing itself was already Hunt-wide: a 429 with
  `Retry-After` or a recognised WAF ban sets a hold on the origin that every worker observes,
  whichever slot triggered it (`runtime/target_backoff`, shared through Redis). What no planner
  could see was that the target was pushing back. `activity` and `query kind=slots` now carry
  `target_pressure`: counts of throttled, unavailable, unanswered and refused answers over the
  Hunt's newest archived exchanges in the last two minutes, a level (`none`, `elevated`, `high`)
  and advice. Refusals alone are only `elevated`, because authorization tests expect them.
- **Principal affinity.** Two sub-planners on one signed-in session rotate each other's refresh
  and CSRF tokens. A slice may name `principals`, the signed-in principal slots that planner slot
  may use (`[]` for anonymous only). Admission refuses a call with another identity (403
  `planner_slot_principal_outside_affinity`, unrecorded). Anonymous requests touch no session and
  are always allowed. The skill tells the lead to split slots along these lines.
- **Duplicate tests across slots.** One idempotency space catches only identical keys. A call may
  set `skip_if_attempted`: admission then refuses it (409 `attempt_already_made`, unrecorded,
  naming the action and slot) when this Hunt has completed, or has in flight, the same capability
  with the same input, from any slot or the engine. Failed and refused attempts do not count, and
  the match is the exact input, not the route template, so a different parameter or payload on
  the same route is still a new test.

### Expected effect, and how to measure it

Measured Hunts were already shown to "map little, request little and finish early". The engine
lane fixed mapping, so the remaining gap is the human-like work only a planner does: accounts,
multi-step flows, and comparisons across principals. Sub-planners spread that work across leads.

Use the independent paired-run protocol in
[hunt-investigation-evaluation.md](hunt-investigation-evaluation.md) on the bench fixtures (Juice Shop, crAPI, honey) with **1, 2 and 4 slots** at the same Hunt
budget, and compare:

- verified finding classes, and time to the first verified finding
- duplicate attempts per lead, from the attempts index grouped by slot
- requests and model spend per verified finding
- leads left open at finish, and claims that expired without settling

Ship the default only if two or more slots beat one at equal budget without raising duplicate
attempts or the false-positive rate.

### Phase 6 results (2026-12-18, first pass)

Proxmox lab, engine `674fa3f6b` (phases 1 to 5, before the review hardening in 1f), one H arm
per cell, 45 min wall, DeepSeek V4.1 Flash via OpenCode Go for every slot, Hunt budget pinned to
`balanced` (`max_duration_seconds` 28800, checked on every Hunt). k = 1, so each cell is a single
run.

| App | Slots | Wall (s) | Candidates (recall) | Proven (recall) | Engine-proven | Sub-slot actions |
|---|---|---|---|---|---|---|
| Juice Shop | 1 | 1868 | 16 (0.34) | 8 (0.17) | 8 | – |
| Juice Shop | 2 | 1883 | 13 (0.28) | 9 (0.19) | 7 | 95 |
| Juice Shop | 4 | 1899 | 13 (0.28) | 8 (0.17) | 7 | 112 |
| crAPI | 1 | 1868 | 12 (0.48) | 4 (0.16) | 3 | – |
| crAPI | 2 | 1085 | 9 (0.36) | 6 (0.24) | 6 | 40 |
| crAPI | 4 | 1181 | 12 (0.48) | 5 (0.20) | 4 | 115 |
| honey | 1 | 1873 | 54 (0.37) | 46 (0.31) | 39 | – |
| honey | 2 | 846 | 54 (0.37) | 45 (0.31) | 39 | 120 |
| honey | 4 | 2290 | 54 (0.37) | 45 (0.31) | 40 | 268 |

What it shows:

- The mechanism works. Sub-planners claimed leads and ran 40 to 268 actions of their own. No
  run was invalid, and with the budget pinned no budget raise was requested.
- No recall gain at this sample size. Proven recall moves by one finding at most, except crAPI,
  where 2 slots proved two more classes than 1 slot. That is within single-run noise. On honey the
  engine sweep finds the same 54 candidates in every arm, so planner work cannot change that count.
- crAPI with 2 or 4 slots and honey with 2 slots finished well inside the wall. With equal
  recall that is cheaper, but one run per cell cannot separate it from planner variance.
- Not measured yet: duplicate attempts per lead, time to the first verified finding, and
  requests or spend per verified finding grouped by slot.

Decision for now: parallel slots stay off by default and the skill keeps "one planner by
default". Next measurement: k ≥ 3 per cell on an engine that includes 1f, adding duplicate
attempts per slot from the attempts index.

## Feature 2: a quiet-frontier signal

ARTEX lets a task end when a wake-up queues nothing new. Hunt can offer the same signal as a
server-computed, advisory field on `checkpoint` and `query kind=activity`:

```json
"frontier": {"quiet": true, "since": "<cursor time>", "reasons": [
  "engine_sweep_drained", "no_new_inventory", "no_open_unclaimed_leads",
  "no_untested_coverage_gaps", "no_unverified_candidates"]}
```

All of these inputs already exist. `quiet` never ends a Hunt. It tells the lead planner that
finishing would lose nothing the server can see. When the signal is false, the planner gets the
reasons to keep going, which addresses the finish-early pattern.

## Feature 3: errors that become leads

ARTEX workers read each other's traces, so one worker's error message becomes the next worker's
lead. Hunt already shares attempts and traffic across planners. What it lacks is a server
classification of *why* an attempt answered the way it did.

- Add a closed `response_class` to settled HTTP actions, derived by the server from the response
  it already holds. Example classes: `stack_trace`, `sql_error`, `template_error`, `waf_block`,
  `rate_limited`, `validation_error`, `auth_challenge`, `redirect_to_login`. Expose it in
  `attempts` and `traffic`.
- Extend `followup_leads`, which is keyed by vulnerability class and never by application, so
  that some response classes open leads once, with the action as lineage. For example,
  `sql_error` opens an injection lead on that input, and `stack_trace` opens a lead on the
  framework's information exposure. As today, this writes leads only: it sends no traffic and
  proves nothing.
- This must stay a universal technique. A class is decided by response shape, never by a route,
  a product name or a benchmark noun: techniques ship, application facts do not.

## Feature 4: a durable engine lane

ARTEX keeps a todo list per task so that a multi-step chain survives across wake-ups. The Hunt
equivalent that is missing is the engine lane's progress. Move the in-process `_STATE` of
`auto_discovery` and `server_sweep` into a small durable step record on the Hunt (step name, key
digest, status, attempt count). On startup, run service recovery resumes the steps a restart
interrupted. Fixed idempotency keys already make a resumed step safe to send again. This removes
today's "steps that never ran are reported as not run" outcome and keeps an engine restart from
silently thinning coverage.

## Feature 5: capability gaps instead of model-written scripts

ARTEX lets the model write a script when no tool fits. Hunt must not do this (invariant 3).
Instead, when the planner wants an action the manifest cannot express, it records a structured
`capability_gap`:

- the capability it would need
- the input it would take
- the lead it would serve

This is an interpretation kind with no authority and no traffic. The yield report then shows how
often each gap appears, so which registry entry to add next can be decided from data. The planner
continues with what it can do and reports the gap as a coverage gap, as bound skills already do
with `missing_capabilities`.

## Feature 6: model choice per slot (guidance only)

ARTEX runs a cheap model for most calls because the graph and the loop carry the reliability
between calls. Hunt's records do the same. Recommend in the Hunt skill, with no server change:

- a strong model for the lead planner, which decomposes the work, judges what to run next and
  writes the debrief
- cheaper models for sub-planners that work one bounded lead each

The slot attribution from Feature 1 makes the cost and yield of each choice measurable from the
yield report.

## Features we reject

| ARTEX feature | Why Hunt will not adopt it |
|---|---|
| Automatic approval ("turbo") | A person decides approvals, permission requests and budget raises, and a planner can never decide them. A slot changes nothing about this. |
| The model judges findings | Invariant 7: only deterministic proof contracts verify. Slots record candidates. |
| Model-written scripts and a local shell | Invariant 3. See Feature 5 for the alternative. |
| Scope off unless configured | Invariant 4: every network action is bound to its target and its destinations are checked, always. |
| A server-side planner that wakes on every graph change | Planning stays in the external planner and skills (invariant 8). The activity wait already gives a planner a push-like signal without a server scheduler (invariant 10). |
| A console reachable without authentication | The operator listener stays local or behind Tailscale or an allowlist, and planner ingress is leased per Hunt and per slot. |

## How this fits the invariants

| AGENTS.md invariant | Effect of this RFC |
|---|---|
| 2: no target-specific Hunt engines | Slots are a property of the one runtime, for every target kind. |
| 3: no local shell | Unchanged. Feature 5 records the gap instead. |
| 4: target binding | Unchanged. Every slot's actions are admitted the same way. |
| 5: one registry entry | Unchanged. Slots call the same manifest. |
| 6: reserve before execution | The slice check is added to the same reservation and Hunt row lock. |
| 7: deterministic proof | Unchanged. Feature 3 writes leads only. |
| 8: strategy in skills or the planner | Splitting work and choosing models live in the skill. The server provides mechanism and bounds. |
| 10: no parallel registries or orchestration engines | Slots reuse the lead board, activity, attempts, checkpoint and ledger. No new queue or scheduler. |
| 11: shared target knowledge | Every slot writes the same shared records. |
| 12: investigation efficacy | Adoption depends on the measurement in Feature 1. |

## Phases

Each phase is one PR, with behavioral tests that fail without it.

1. **Attribution:** `planner_slot` on actions and planner-written rows, the header and MCP
   argument, `engine` replacing the `engine_work` marker (keep reading the old marker), and a
   per-slot breakdown in the record and export.
2. **Claims and waiting:** slot claim owners, release when a slot ends, `activity`
   filtered by slot, `query kind=slots`, and `slots` in the checkpoint.
3. **Slices and fair share:** optional slices in policy, admission checks under the row lock,
   round-robin planner long slots, and slot-aware budget warnings.
4. **Gateway slot leases:** `--slots N`, and the gateway overwriting the slot header from its
   lease.
5. **Skill:** lead and sub-planner guidance in `skills/hunt/SKILL.md`, including model choice
   per slot.
6. **Measurement:** run the 1, 2 and 4 slot comparison. Make the default and the skill guidance
   depend on the result.
7. **Independent features:** Features 2, 3, 4 and 5 can ship in any order after Phase 1. Feature
   4 does not depend on slots at all.

### Recommended order

Features 4 (a durable engine lane), 3 (errors that become leads) and 2 (a quiet-frontier signal)
make every single-planner Hunt, on the CLI and in Enterprise's autonomous runs, more thorough and
more resilient to restarts, with no coordination risk between planners. Ship them first. Keep
parallel slots off by default until phase 6 shows that two or more slots beat one at equal Hunt
budget on Juice Shop, crAPI and honey without more duplicate attempts or false positives.

This branch carries the RFC together with phases 1 to 5 and their hardening. Before merge it
should be split into the RFC alone and one PR per phase, each reviewed on its own.

## Enterprise and multi-tenancy

- **Tenancy.** `hunt_planner_slices` is a tenant-owned child of `hunt_runs`
  (`api/tenant_schema.py`): it gets `tenant_id`, row-level security, and the tenant copied from
  its Hunt on insert, like every other Hunt table. Slot names are scoped by the Hunt, so two
  tenants' slots never meet.
- **Gateway.** The engine trusts the `shakerscan.planner_slot` scope key over the header, so an
  authenticated ingress decides the slot. The Enterprise gateway must do what the OSS planner
  gateway does: derive the slot from its own authenticated session or lease, strip any
  `X-ShakerScan-Planner-Slot` header the client sent, and set the scope key (or forward the header
  only after it has replaced it). It must never forward a client-chosen slot unchecked: a
  sub-planner that can name itself `lead` regains every lead-only decision above.
- **Audit.** Every action already records its slot (`hunt_actions.planner_slot`, or the engine
  marker), and a permission request records the action that raised it, so "who asked" is
  derivable per slot. The gateway's own audit log should store actor and slot together.
- **Autonomous runner.** Enterprise's autonomous Hunt runner drives one planner today. Spawning
  bounded sub-planners from it means: one gateway lease per slot under the run's identity, the
  lead's slice and principal partition set before the sub-planners start, `close` for any
  sub-planner that ends or times out, and the same phase 6 evidence before it is on by default.
  That work lives in the Enterprise repository and is not part of this change.

## Implementation state

Implemented (`api/hunt/planner_slots.py`, tests `tests/test_hunt_planner_slots.py` and
`tests/test_hunt_planner_slots_postgres.py`):

- **Slot naming.** The `X-ShakerScan-Planner-Slot` header on `/hunts/...` requests, or the
  `shakerscan.planner_slot` scope key an ingress sets, which wins. The MCP server sends the header
  when `SHAKERSCAN_PLANNER_SLOT` is set. A malformed name or `engine` is refused with 422
  `invalid_planner_slot`.
- **Attribution.** `hunt_actions.planner_slot` (nullable) is written for sub-planner slots only,
  in the admission transaction. Two deliberate differences from 1a:
  - NULL means the lead, and the engine keeps its existing `input_summary.engine_work` marker
    (`ACTION_SLOT_SQL` derives `lead`/`engine`), so the action INSERTs and the fixtures that define
    `hunt_actions` are unchanged.
  - Planner-written rows other than actions (candidates, coverage events, interpretations) are
    not attributed yet.
- **Claims per slot (1b).** Sub-planners claim as `hunt:<id>/<slot>`, and the lead keeps
  `hunt:<id>`. Claim, transition and frontier ranking use the slot's owner, while authorship and
  test records stay the Hunt's. A Hunt's views show `held_by_this_slot` and the holding `slot`, and
  other Hunts see only `hunt:<id>`. Ending a Hunt releases every slot's claims.
- **Waiting and merging (1d).** `query kind=activity` takes `filter.planner_slot`, and each lead
  reports `held_by_this_slot`. `query kind=slots` reports actions by status, live claims and last
  activity per slot.

- **Slices and fair share (1c, phase 3; `api/hunt/planner_slices.py`).**
  - The lead planner sets or removes a sub-planner's slice with
    `PUT|DELETE /hunts/{id}/planner-slots/{slot}/slice`. A sub-planner gets 403
    `planner_slot_not_lead`. The body is `limits` per ledger dimension, plus `expected_revision`
    for compare-and-set. A slice is stored in `hunt_planner_slices`.
  - A slice is at most the Hunt's ceiling, and all slices together stay within it.
  - Admission checks the slot's use against its slice under the Hunt row lock, right after the
    long-slot check. Use is the slot's reservations: held while live, settled after. A refusal is
    409 `planner_slot_slice_exhausted` naming the slot and each shortage, and it reserves and
    records nothing. The same key goes through once the lead widens the slice.
  - While two or more planner slots have long work in flight, each may hold at most an equal
    share of the long slots the engine leaves free. Past that a call is refused with 429
    `planner_slot_long_share`. A single planner is never affected.
  - `query kind=slots` shows each slice's limit, use and remainder.
  - The gateway allows the slice routes.
- **Differences from 1c.**
  - Slices live in their own table, not the Hunt's policy JSON, so the authority snapshot is
    unchanged.
  - A slice is a ceiling, not a reservation: budget no slice uses stays shared, and nothing is
    held back for a slot.
  - Only durable reservations count toward a slice. The few capabilities admitted without one
    are bound by the Hunt's ceiling alone.
  - On a local engine the lead is not authenticated, because a slot is self-named. A slice is
    coordination between cooperating planners, not a security boundary. Behind the gateway,
    slot leases (phase 4) make the slot authenticated.
  - Ordinary `budget_warnings` do not name slots. The refusal and the `slots` read do.

- **Gateway slot leases (phase 4; `planner_lease.py`, `planner_gateway.py`).**
  - `python -m hunt.planner_lease --slots N` writes one lease per slot (`lead`, `s1`, ...,
    up to 8) into one grant file. Each slot's bearer goes to its own owner-only file,
    `<token-file>.<slot>`.
  - The gateway finds the lease the bearer belongs to and sets the request's slot from it.
    Every `x-shakerscan-*` header is stripped, so a sub-planner cannot claim to be the lead.
  - A grant file with one lease and no `planner_slot` is the lead, as before.
  - A grant file that repeats a slot, bearer or planner, names two Hunts, or lists more than 8
    leases fails closed.
- **Differences from phase 4.**
  - The CLI is the existing `python -m hunt.planner_lease`, not a new `shakerscan hunt lease`
    command.
  - Every slot lease shares one lifetime. To revoke one slot, rewrite the grant file without
    it; the gateway reads the file on every request.
  - An expired or revoked slot lease does not release that slot's lead claims. They lapse with
    their own claim lease, or are released when the Hunt ends.

- **Skill guidance (phase 5; `skills/hunt/SKILL.md`, "Several planners in one Hunt").**
  - When to split: one planner by default, at most four sub-planners, and only for several
    independent leads that need planner work. This stays provisional until phase 6 measures it.
  - The lead proposes leads on the board, optionally sets slices, waits on every slot, merges
    from `kind=slots`, candidates and the board rather than from sub-planner prose, and alone
    finishes once no slot has actions in flight.
  - A sub-planner claims before testing, hands leads back with `open`, waits on its own slot,
    and on a slice or share refusal collects, reports and resends the same key later.
  - Models per slot: the strongest model for the lead; a cheaper one for a sub-planner only if
    it has already driven a single-planner Hunt correctly.
  - `shakerscan api` now sends the slot header from `SHAKERSCAN_PLANNER_SLOT`, as
    `shakerscan mcp` already did. Sub-agents inside one session share its MCP server, so the
    skill gives them their own slot through `shakerscan api`.
- **Differences from phase 5.** None left: "sub-planners do not finish, cancel, resume, set
  slices or ask for budget raises" was guidance at first, and is now enforced (1f).

- **Review hardening (1f).** Lead-only `finish`, `cancel` and `resume` (`require_lead` in
  `planner_slots.py`); lead-only budget raises (`permission_admission.settle_refusal`);
  `close` and principal affinity (`planner_slices.py`, columns `closed_at` and `principals`);
  `target_pressure` (`api/hunt/target_pressure.py`); `skip_if_attempted` on the capability
  request, the MCP tool and `shakerscan hunt call --skip-if-attempted`
  (`attempts.require_not_attempted`); `hunt_planner_slices` registered as tenant-owned.

Not yet implemented:

- Releasing a slot's claims when its gateway lease expires or is removed from the grant file.
  The gateway reads leases per request and sees no revocation event; the lead's `close` releases
  them at once, and otherwise they lapse with their claim lease or when the Hunt ends.
- Cross-slot serialization of state-changing requests on one principal. Affinity partitions
  identities between slots instead.
- `slots` in the checkpoint, and a per-slot breakdown in `/record`.
- Features 2 to 6.

Known gap: the shared claim refusal names the holder's owner text, so another Hunt refused a
claim can read the holding slot's name. It contains a name, not authority or content.

## Open questions

- Should slices be required once there are two or more slots, or stay optional with fair share
  as the only default protection? This proposal leaves them optional.
- Should a sub-planner be allowed to propose leads, or only claim leads the lead planner
  proposed? This proposal allows proposing, because the lead board already deduplicates.
- How many slots is the ceiling? Start at 4, the planner share of
  `MAX_LONG_ACTIONS_PER_HUNT` divided by four, and revisit after measurement.
- Does Enterprise need per-slot roles at the gateway, or is a lease per slot under the same
  operator identity enough?
