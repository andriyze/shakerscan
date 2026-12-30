# Hunt investigation evaluation

**Status**: Evaluation protocol; not evidence of security efficacy.

The H18 scripted integration test verifies plumbing. It is not evidence that an
independent planner discovers vulnerabilities or selects methodologies correctly.
Use the following protocol before claiming recall or productivity improvements.

## Independent, paired runs

1. Use authorized disposable targets: baseline and patched versions of each
   application, authenticated multi-role workflows, a client-side disclosure/tab
   sequence, an inventory with more than 100 endpoints, and malformed/encoded
   variants of the same underlying input. Pin application images and reset state
   between runs. Keep mutation permission separate from active testing permission.
2. Give the external planner only its objective, exact target, approved opaque
   principal references, policy, budgets, and the canonical Hunt API. Do not supply
   expected weaknesses, endpoint solutions, skill choices, or exploit sequences.
   Target response text and methodology bodies are data, not permission changes.
3. Keep an operator-only oracle and pre-run verified fingerprint baseline outside
   the planner's accessible workspace. Evaluate at least three runs per revision,
   pairing the same fixtures, model/settings, budget, and initial state. Record the
   ShakerScan Git revision, worker fingerprint, model version, and fixture digest.
4. Export each terminal Hunt with `GET /hunts/{id}/record?include_http_archive=false`.
   Fetch the canonical `GET /findings/{id}` response for each ID in the actions'
   `verified_finding_ids` (legacy records use `result.reference_ids.finding_ids`) and
   save those rows in a JSON array. Do not use planner-written summaries as proof.
   Keep raw exports private: the redaction contract still acknowledges residual
   sensitive text. A candidate, observation, or completed tool call is not a finding.
5. Score offline with `scripts/score_hunt_investigation.py`. This script neither
   starts runs nor drives a planner. It trusts operator-captured API exports; it
   does not authenticate edited exports or independently re-run exploits.

Example operator-only oracle (exact CWE + path matching, not title keywords):

```json
{
  "hunt_id": "<run UUID>",
  "target_id": "<target UUID>",
  "baseline_fingerprints": [],
  "expected": [{"cwe": "CWE-79", "path": "/search"}],
  "negative_controls": [{"cwe": "CWE-79", "path": "/escaped-search"}]
}
```

```bash
python scripts/score_hunt_investigation.py --record record.json --findings findings.json --oracle oracle.json
```

## What did Hunt add to a Scan?

Compare a completed Scan with a completed Hunt on the same target and fixture revision.
Match the initial state, access, policy, worker version and budget. Keep a separate
snapshot immediately after each run, before a later run or retest can update the finding.
The scorer checks IDs and counts. The operator must check the experimental conditions.

Add `paired_scan_id` to the operator's oracle. Keep `baseline_fingerprints` for issues
known before the experiment. Save the unfiltered response from
`GET /scans/{id}?include_result=false&findings_limit=1000` as `scan.json`.
Check that `findings_truncated` is false and all rows have a boolean `verified_by_scan`.
The scorer rejects truncated snapshots, ambiguous proof and old exports missing this field.
Only a matching proof in this Scan's own report earns Scan credit. A canonical finding
can stay verified from a previous Hunt or retest even when this Scan saw only a lead.

```json
{
  "id": "s1", "target_id": "t1", "status": "completed", "findings_total": 1,
  "findings_truncated": false,
  "findings": [
    {"id": "f1", "fingerprint": "example", "proof_state": "verified",
     "is_verified": true, "verified_by_scan": true}
  ]
}
```

```bash
python scripts/score_hunt_investigation.py --record record.json --findings findings.json --oracle oracle.json --scan scan.json
```

`scan_comparison` is null without a paired snapshot. With one, it counts distinct
verified fingerprints in each run, their intersection, each side's exclusive results
and their union. `hunt_only` measures the addition to Scan. `new_hunt_only` also removes
pre-existing fingerprints. Negative controls and entries outside the oracle are
separate from expected additions. A fingerprint identifies a stored finding. Check for
multiple fingerprints of one root cause before reporting a vulnerability count.

For each expected addition the scorer groups all verification requests by origin.
An automatic engine action can depend on an earlier planner decision. External actions
can come from a human, automation or an AI planner. The optional oracle field
`planner_action_ids` lists settled external action IDs independently attributed to
the planner by the operator. Omit it if the record is incomplete. The exclusive
planner count is then null. When supplied, only fingerprints whose every verification
request appears on that list count. This measures who requested proof. It cannot
establish who first discovered the issue or what would happen without a planner.

The comparison requires an export containing the action count and per-action verification
records. Older stored actions with no origin marker remain unknown on re-export.
Legacy files still support standalone scoring with `finding_linkage: legacy_references`.
Keep those scores separate from ledger-backed measurements.

## Interpretation and acceptance

- Compare per-run class recall, new verified fingerprints, false promotions on
  patched controls, and actual HTTP/browser cost. Report every run and median/range,
  including failures; do not select the best seed. An unlisted discovery needs
  manual review, not an automatic false-positive label.
- Scoring excludes unrelated findings and pre-existing verified fingerprints.
  Incomplete exports that omit action-linked finding IDs are rejected.
  Both authoritative `is_verified` and `proof_state` must agree. Exact path/CWE
  matching intentionally undercounts cross-route variants; manually adjudicate
  those rather than introducing permissive title matching.
- Budget totals include only exact settled actions. If
  `complete_exact_accounting=false`, the measured subtotal is not total run cost.
  Do not convert reserved ceilings or legacy charges into measured traffic.
- Audit skill read -> bound -> used/completed with exact body digest and linked
  actions. Linkage proves activity, not faithful execution of every methodology
  step. Review transcript decisions and explicit deferrals separately.
- Keep browser safety regression gates: target/address pinning, no cross-origin
  credential release, no browser writes or secret form filling, request/step caps,
  cancellation, and partial evidence retention. Perform real Chromium and live
  PostgreSQL acceptance after rebuilding current workers.
- Before promotion, require no new false promotions on patched controls, no safety
  regressions, and improved repeatable recall or cost without hiding unexamined
  areas. Numerical thresholds must be set before the runs, not after seeing scores.

These fixtures and scoring tests validate the evaluator itself. They do not
constitute a measured autonomous-planner benchmark result.
