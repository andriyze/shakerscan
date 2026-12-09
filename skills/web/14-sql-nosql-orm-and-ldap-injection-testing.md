---
id: skill.web.sql-nosql-orm-and-ldap-injection-testing
name: sql-nosql-orm-and-ldap-injection-testing
title: 14. SQL, NoSQL, ORM, and LDAP Injection Testing
description: Detect and safely validate query-language injection across SQL, NoSQL, ORM, search, LDAP,
  and structured-filter contexts using baseline-driven canaries.
version: 2.2.0
kind: specialist
phase: active_testing
risk: medium_to_high
support: supported
target_kinds:
- web
- api
capabilities:
- http.request
- sqli.verify
- request.verify
optional_capabilities:
- templates.scan
missing_capabilities: []
deferred_techniques:
- technique: Non-NoSQL ORM-specific selector mutation
  requires: planner-visible ORM-aware query mutation capability
- technique: Out-of-band confirmation
  requires: target-bound OOB allocation and observation capabilities
server_enforced:
- policy.evaluate
routing:
  triggers:
  - sql_injection
  - sqli
  - database_backed_parameter
  - filter_or_search
  - sort_or_query_expression
  - NoSQL_operator_shape
  - ORM_selector
  - LDAP_filter
  indicators:
  - syntax_error
  - boolean_differential
  - time_differential
  - OOB_callback
  - query_shape_change
  exclusions:
  - data_extraction
  - stacked_destructive_query
  - file_write_or_shell_escape
preconditions:
- compiled_scope_policy
- stable_baseline_request
- identified_parameter
techniques:
- sql-boolean-differential
- sql-error-based-minimal
- sql-time-based-interleaved
- nosql-operator-injection
- orm-filter-injection
- ldap-filter-injection
promotion_gate: core.evidence-validation:confirmed
requires_skills:
- skill.web.http-baselining-replay-and-differential-analysis
server_satisfied_prerequisites: []
source: web-security-agent-skills v2.0.0 14-sql-nosql-orm-and-ldap-injection-testing.md
---

# Query-language injection testing

Use stable controls to distinguish interpreter behavior from normal search semantics, WAF blocks,
generic errors, and latency noise. ShakerScan deterministically verifies SQL, NoSQL, and LDAP
injection through `request.verify` and full SQL verification through `sqli.verify`; non-NoSQL ORM
selector mutations and OOB confirmation remain deferred where no planner-visible capability
supports them.

## Supported SQL, NoSQL, and LDAP workflow

1. Query existing endpoints, candidates, and findings. Establish a stable baseline with
   `http.request` and identify the exact parameter and concrete route from evidence.
2. Confirm active testing is already authorized (and state-changing HTTP when testing POST/PUT/PATCH
   body parameters) and check `request.verify` / `sqli.verify` in the run manifest.
3. Choose the smallest deterministic verifier:
   - **Quick SQL differential:** invoke `request.verify` with `check=sql_injection` and `parameter`
     (non-login endpoints; runs repeated error/boolean/delay differential with negative control).
   - **Full SQL verification:** invoke `sqli.verify` for deeper sqlmap-backed verification. Never
     request table dumps, filesystem access, stacked destructive statements, or shell execution.
   - **NoSQL operator injection:** invoke `request.verify` with `check=nosql_injection` and
     `parameter` (query, form, or JSON field path).
   - **LDAP filter injection:** invoke `request.verify` with `check=ldap_injection` and `parameter`
     on a sign-in or directory POST request.
4. Compare the returned observations with baseline/control evidence. Syntax errors, a DBMS guess,
   response-length changes, and one delayed response are not automatically proof of injection.
5. Preserve server receipts, exact locus, controls, and returned proof state. Report verified only
   when a server-owned deterministic contract explicitly returns that verdict. Otherwise retain
   an evidence-backed candidate and name the missing proof.

The generic `candidate.verify` bridge is not a SQL/NoSQL/LDAP verifier. Do not route query-injection
candidates there merely because that capability exists. `sqli.request_verify` and batch capabilities
are internal worker operations, not planner-callable tools.

## Deferred techniques

Do not invent `oob.allocate`, `oob.observe`, `http.differential_replay`, or upstream schema paths.
Record non-NoSQL ORM selector clues as leads; use `request.verify` for SQL, NoSQL, and LDAP
verification whenever active testing is authorized. A missing optional technique must not prevent
the supported SQL/NoSQL/LDAP investigation.

For timing signals, require interleaved controls and repeatability; stop when confirmation would
require resource stress or extracting real data. Normal search/filter behavior is not sufficient
to establish query-structure escape.

## Skill use and handoff

Read the HTTP-baselining prerequisite when using it. Binding retains this methodology even when a technique is unavailable;
use its compatible parts and report missing or withheld work as coverage gaps; record `used` or `completed` with the actual same-Hunt action ID.
Report the unresolved interpreter/context, smallest next useful test, and coverage limitations.
