# Hunt execution guide

This is the shared execution contract for the methodology library. The running server is
responsible for capability admission, credentials, transport, accounting and proof. There is
no extra methodology-owned adapter registry, policy token or package-specific action schema.

## One capability path

1. Read `GET /hunts/contract` and the created run's context/capability schemas.
2. Query retained observations with `POST /hunts/{hunt_id}/query` before repeating discovery.
3. Invoke `POST /hunts/{hunt_id}/capabilities/{capability_name}` using the advertised semantic
   inputs and a fresh idempotency key. Reuse the key only when retrying that exact operation.
4. Inspect actual action status, evidence and usage. A queued job is not completed verification.
5. For a full investigation, follow child results with bounded checks, retain checkpoints and
   continue. For a submission-only request, return the job ID without claiming its future result.

Use the capability names in the methodology declaration as a starting point, not a new allowlist.
Other capabilities already admitted to the run remain available when useful. `withheld_capabilities`
means the saved run lacks a required capability; `missing_capabilities` names an implementation
gap. Neither list means the entire methodology must be discarded. Unfiltered catalog metadata is
not an authority grant or proof that execution will succeed on a particular target.

## Current operation boundaries

| Operation | Actual ShakerScan path | Important limit |
|---|---|---|
| HTTP request / workflow step | `http.request` | GET/HEAD/OPTIONS are baseline requests; POST/PUT/PATCH/DELETE plus JSON/form bodies require saved state-changing authority and are metered (JSON arrays are refused). `capture` + `request_bindings` handle login cookies/tokens and `withheld://hunt/<action_id>/<n>` references test leaked secrets server-side without revealing values. |
| Deterministic request verification | `request.verify` | Proves one of 22 classes on one exact request via repeat + negative control; verified results promote directly to findings. Input checks: `sql_injection`, `command_injection`, `path_traversal` (GET), `template_injection`, `xxe` (`xml_body`), `ssrf` (in-band loopback GET), `nosql_injection`, `ldap_injection`, `crlf_injection`, `open_redirect`. Request checks: `host_header_injection`, `cors`, `security_headers`, `directory_listing`, `exposure` & `unauthenticated_api` (anonymous GET), `graphql`, `jwt` (bearer principal/captured token), `csrf` (signed-in write), `rate_limit` (sign-in POST; observation only), `file_upload` (`retrieve_path` with `{filename}`), `mass_assignment` (`login_path`, `profile_path`, `allow_account_creation`). Requires active testing; writes/uploads require state-changing permission. |
| Paired object access | `authz.verify` | Read-only, evidence-backed principal comparison; not a generic diff engine |
| Login session | `auth.session.establish` | Managed opaque references; never submit secret values in planner inputs |
| Browser discovery | `browser.navigate`, `browser.interact`, `browser.workflow` | Fresh context per call; bounded read-only steps (`browser.workflow` supports authorized form submission/cleanup); no realtime sockets |
| Client artifacts | `artifact.inspect`, `javascript.analyze` | Bounded redacted/static analysis, not arbitrary code or DOM execution; discovered secrets return opaque `withheld://` refs |
| Captured traffic | `collections.inspect`, `collections.select`, `collections.replay_safe`, `collections.replay_active` | Saved IDs; writes use a bound `confirmed_active` selection and existing write authority; safe replay stays read-only |
| SQL/XSS proof | `sqli.verify`, `xss.verify` | Full sqlmap / browser XSS verifier contracts; a scanner signal alone is not proof |
| Candidate verification | `candidate.verify` | Only candidate families listed in `verification.verifiable_families` (`access_control`, `auth_bypass`, `bola`, `data_exposure`, `default_credentials`, `field_constraint`, `mass_assignment`, `workflow`) |
| Service & TLS discovery | `ports.discover`, `service.fingerprint`, `service.nse_check`, `tls.inspect` | Registered/frozen asset; `tls.inspect` includes pure-Python NIST FIPS 203 ML-KEM hybrid PQC, weak DH/CBC/no-FS, TLS 1.3, and cleartext HTTP checks; NSE observations are not vulnerability proof |
| Lead board & coverage ledger | `hypothesis.propose`, `hypothesis.claim`, `hypothesis.transition`, `POST /hunts/{id}/coverage-angles` | Track materially distinct test angles and shared leads (`seed_advisory_ids` / `seed_finding_ids` populate the lead board at startup); recording a `coverage-angle` with `hypothesis_id` moves the lead automatically |
| Saved Hunt actions | `targets.actions.read`, `targets.actions.create`, `targets.actions.update`, `targets.actions.delete` | Named reusable tool/SSH recipes per target; writes require the target's opt-in `instruction_changes` permission (off by default; otherwise filed as proposals) |
| Target metadata | `targets.create`, `targets.update` | Available by default, independently of network-testing permission; saved operator opt-outs still apply. Planner flags cannot override opt-outs or authorize sharing. Does not authorize testing or alter the frozen Hunt asset. |
| Interpretations | `knowledge.record`, `knowledge.check_experiment`, `knowledge.changes`, `knowledge.continue` | Attributed observations, hypotheses, explanations, next steps, notes and narrow negative results on this target, citing existing records. Advisory: not proof, no finding changes, no authority. Negative results name exact conditions and are never broadened; only an operator dismisses a finding. `knowledge.changes` reads what changed since a point from existing records and sends nothing; `knowledge.continue` adds what still applies, what needs re-testing and the next experiments ranked within current authority, and also sends nothing. |
| Target instructions | `targets.skill.read`, `targets.skill.create`, `targets.skill.update`, `targets.skill.delete`, `targets.skill.propose` | One document per target UUID, automatically snapshotted at Hunt startup and summarized in the Hunt `briefing`. Instruction edits need the target's separate `instruction_changes` opt-in; otherwise `targets.skill.propose` files a reviewable proposal and applies nothing. `purpose: knowledge` records advisory learning. Read the current revision first; preserve unrelated instructions. Changes apply to future Hunts and never grant network authority. |
| Reusable input management | `credentials.grant`, `collections.bind` | Operator-selected profile/collection IDs in target Hunt permissions plus receiving-target testing authority. Profile sharing consent is consumed once; collection sharing is revocable. Same-asset service bindings need no sharing grant. Changes do not alter the running Hunt's selected inputs. |
| Device tasks | `device.inspect`, `device.capabilities.inspect`, `device.service.verify`, `device.ssh.propose` | Device-only schemas; SSH proposal is not execution or approval of a changed plan |

This table is a description, not an execution schema. Read the live contract for the exact fields,
selected principal support, admitted service and resource costs. An operation may require additional
implemented transport/worker prerequisites even when its capability name is present.

`GET /hunts/contract` lists every registered planner tool call in `tool_calls`, including its
underlying binary (Nmap, Naabu, Nuclei, Dalfox, SQLmap, Subfinder, HTTPX, Katana or FFUF).
The running Hunt's manifest supplies the admitted input schemas and calls; catalog visibility
does not grant authority. Nuclei accepts typed tag/severity filters over its reviewed GET-only
pack. Tool identity is explicit metadata; the runtime owns process arguments and placement.

For “scan my home smart TV's ports with Naabu”, resolve the existing target, start the shared
Hunt with network-discovery permission, and invoke `ports.discover` with the desired port set.
ShakerScan builds the installed Naabu invocation, pins destinations, meters execution, and retains
the receipt. Never submit a command string or argv. Query `service_intelligence` before spending
new traffic; target and Connected Devices views show the same retained service evidence.

When the operator requests sharing a profile or collection from another target, use the registered
grant/binding capability with opaque IDs and explicit receiving origins. Select the saved inputs
when admitting the Hunt that will consume them; a management call does not silently add credentials
or collections to an already admitted run. Granting inputs never authorizes testing another target.

## Gaps and recovery

Keep useful hypotheses for unsupported request shapes (such as JSON-array bodies), custom GraphQL
subscriptions, realtime WebSocket/SSE messages, synchronized concurrent races, out-of-band (OOB)
callbacks, raw single-connection smuggling, or arbitrary native protocol exchanges. Do not invent
adapters or disguise the operation as a read-only request. Prefer `request.verify` whenever a
supported deterministic check covers the suspected class; otherwise use another compatible technique
or report the exact untested portion as a coverage gap.

A capability error, missing optional executor, indeterminate response or skipped method does not
by itself end a full Hunt. Distinguish admission rejection, transport failure, partial observation,
queued work and completed verification. Preserve real usage, health freezes and cancellation.

## Evidence and finish

Submit evidence-linked candidates through `POST /hunts/{hunt_id}/candidates`. Keep severity,
confidence and proof status separate. Record methodology use against real action IDs through
`POST /hunts/{hunt_id}/skills/{skill_id}/usage`. Finish with findings, unresolved leads, coverage
gaps and remaining work; do not report a skipped technique as either vulnerable or clean.
