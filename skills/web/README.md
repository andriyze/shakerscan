# Hunt investigation skill library

Testing methodology a Hunt can bind, served by `GET /hunt/skills` and delivered to the planner in
the run's context pack.

A skill is methodology plus a declaration of the capabilities it needs. It is **not** an execution
path, an authority, or a safety fence. Binding retains supported and useful partial methodology even when some
required capabilities are absent from the Hunt's saved capability set. Each bound skill reports
`withheld_capabilities` for absent run permissions and `missing_capabilities` for declared
implementation gaps, including prerequisite requirements. Skip techniques that need them,
continue compatible work, and report untested techniques as coverage gaps, never findings or clean
results. Binding does not grant, remove, narrow, widen, or resize capabilities, policy, approval,
scope, or budget. Individual actions still pass through the runtime's execution checks.

## Provenance

Skills 01–30 retain the upstream `web-security-agent-skills` v2 testing hypotheses, technique
modules, test matrices, false-positive controls and references. Their execution instructions are
adapted to the canonical Hunt API; there is no separate upstream action schema or policy compiler.
The shared [execution guide](core/02-tool-execution-safety.md) documents current operation limits.
Core guides are ShakerScan runtime guidance, not an additional approval/budget engine.

Skill 31 is the local edge/origin methodology. Skill 32 adds native service/device investigation
through the existing library and capabilities; arbitrary protocol exchanges remain an explicit gap.
The historical `skills/web` installation location now includes this native service methodology;
its declared target kinds and ID distinguish it from web-interface knowledge.

Skills 33–36 add the executable network baseline and focused smart-TV, camera and router
assessments. The baseline runs installed Naabu and Nmap through canonical Hunt capabilities;
the specialist skills reuse it and add management-interface investigation. Their deferred
techniques describe deeper native protocol, state-changing, sensor or lab work that needs
additional executors. They do not label ordinary port discovery as an implementation gap.

| Methodology | Use it for |
|---|---|
| [33. Network discovery and service assessment](33-network-discovery-and-service-assessment.md) | Hostname/IP listener discovery, fingerprints, TLS and HTTP pivots |
| [34. Smart TV assessment](34-smart-tv-network-and-application-assessment.md) | TV and media-appliance services, descriptors and management interfaces |
| [35. Camera assessment](35-camera-network-and-management-assessment.md) | IP cameras, NVRs/DVRs, management authentication and streaming-service evidence |
| [36. Router assessment](36-router-network-and-management-assessment.md) | Routers, gateways, firewalls and access-point management exposure |
| [37. Managed SSH assessment](37-managed-ssh-authentication-and-host-review.md) | Stored SSH identities, port 22/custom ports, host-key checks and optional host review |
| [38. Advisory, CVE, and finding-seeded investigation](38-advisory-and-cve-seeded-investigation.md) | Triage, confirm, or refute seeded CVEs, Zero Wire briefings, KEV signals, and findings across web, API, network, and device targets |
| [39. Modern auth, MFA, passkey, and federated identity](39-modern-auth-mfa-passkey-and-federated-identity.md) | MFA/step-up binding, WebAuthn/passkey checks, OAuth/OIDC account linking, JWT claim/key confusion, API-key scope, and challenge-token verification |
| [40. Data isolation, derived views, and lifecycle](40-data-isolation-derived-views-and-lifecycle.md) | Cross-tenant/user write-BOLA, exports, search indexes, shared caches, bulk/batch bypasses, and post-revocation/deletion persistence |
| [41. AI, LLM, and MCP agent target testing](41-ai-llm-and-mcp-agent-target-testing.md) | RAG retrieval isolation, tool/action authorization, indirect prompt injection, MCP trust boundaries, and secret/output disclosure |
| [42. Framework security defaults and parser disagreements](42-framework-security-defaults-and-parser-disagreements.md) | Framework defaults (Django, Flask, Spring Boot, Express, Rails, nginx, Caddy, Envoy, Vite, Cloudflare Workers), proxy overrides, and parser disagreements |

Skills 39–42 are live-testing Hunt methodologies adapted from attack-class catalogs in
`cloudflare/security-audit-skill` (MIT License) for authorized HTTP/API/Hunt execution. Shared
core guides in `skills/web/core/*.md` are served over the API via `GET /hunt/skills/core` and
`GET /hunt/skills/core/{guide_id}`.

Frontmatter declares real planner-visible capabilities, missing implementations and advisory
budget hints. Server-enforced labels describe responsibilities, not planner-callable operations.
The methodology never grants authority or changes the Hunt's saved resource limits.

## Support levels

| Level | Meaning |
|---|---|
| `supported` | Every required capability exists and is planner-visible. Bindable. |
| `partial` | Some techniques lack a declared executor. Bindable for existing capabilities; gaps remain explicit. |
| `reference` | Describes authority the server holds, not a procedure a planner selects. |

The `partial` level exists so a gap is visible before a run starts rather than discovered when the
planner reaches for a capability that was never there. `missing_capabilities` names the exact gap.

A `supported` skill may still carry `deferred_techniques`: parts of its methodology this runtime
cannot execute, each naming what it would need. Skill 14 supports bounded SQL verification while
explicitly deferring OOB, LDAP, and unsupported query-language mutations. Skill 31's direct-origin
work requires separately admitted direct-origin authority; binding the skill never supplies it.

## Service applicability

Web/API methodology can be read and bound for a network or device target's web interface without
changing the asset kind or granting web capabilities. Suggestions require an HTTP/application
surface signal or an explicit web-oriented objective; an asset label alone does not invent one.
A missing GraphQL, upload, or realtime executor is a technique gap, not a reason to hide all the
methodology. Capability names in `missing_capabilities` are not callable API operations.

## Two rules that do not bend

1. **Only deterministic proof contracts mark a finding verified.** A skill produces candidates.
2. **A skill never grants authority.** Active testing, credentials, mutation, network discovery and
   out-of-band interaction come from the hunt's policy and its approval receipt, never from binding
   a skill that mentions them.

## Updating

Do not overwrite the adapted execution guidance when importing upstream techniques. Update
frontmatter against the live capability registry, preserve useful investigation content, and run
`python scripts/check_hunt_methodologies.py` plus the Hunt methodology tests. The loader validates every declaration at startup: an unknown capability, a server-only
one, or a `supported` skill with a missing requirement fails closed rather than being published.
