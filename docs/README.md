# ShakerScan documentation

**Status:** maintained documentation index; reviewed 2026-12-07.

The root [README](../README.md) is intentionally a short operator quick start. This directory is
for maintained engineering, architecture, and advanced-operation references.

Runtime behavior is authoritative in code, database migrations, tests, and the live API contracts.
Point-in-time plans, release readiness notes, completed implementation diaries, and obsolete claims
belong in Git history or immutable release notes rather than the active documentation set.

## Core architecture

- [Product model](product-model.md) — canonical product names and boundaries.
- [Functionality reference](functionality-reference.md) — exhaustive generated/current product map.
- [Hunt architecture](hunt-architecture.md) — adaptive investigation model.
- [DAST and ASM architecture](dast-asm-architecture.md) — deterministic Scan and attack-surface model.
- [Session capabilities](session-capabilities.md) — what the UI asks to hide controls a person cannot use; a gateway answers it by role.
- [UI extensions](ui-extensions.md) — how a managed deployment places its own pages, panels and account block inside the UI.
- [UI guidelines](ui-guidelines.md) — motion and interaction rules for `ui/src`: easing and duration tokens, what may animate, touch and reduced motion.
- [Service intelligence](service-intelligence.md) — service observations and investigation handoff.
- [Target liveness](target-liveness.md) — DNS, reachability and live state per target: checks, limits and display.
- [Tenant isolation](tenant-isolation.md) — PostgreSQL 18 Row-Level Security multi-tenancy isolation and per-tenant target uniqueness.
- [Multi-node architecture](multi-node-architecture.md) — distributed execution design.

## Hunt and authenticated testing

- [Hunt authorization behavior](hunt-authorization-behavior.md)
- [Hunt authorization workflow](hunt-authorization-workflow.md)
- [Hunt investigation evaluation](hunt-investigation-evaluation.md)
- [Hunt HTTP writes](hunt-http-writes.md) — authorized state-changing HTTP workflow execution.
- [Operator-complete Hunt implementation](hunt-operator-workflows.md)
- [Hunt recording and budgets](hunt-recording-and-budgets.md) — finding locations and recording, finish proposals, budget profiles.
- [Hunt authorization proof completion](hunt-proof-completion.md)
- [Hunt review integrity](hunt-review-integrity.md)
- [Hunt boundary context](hunt-boundary-context.md) — read-only candidate/evidence inspection.
- [Authenticated assurance](authenticated-assurance.md)
- [Browser login QA](browser-login-qa.md)
- [Browser session integrity](browser-session-integrity.md)
- [Hunt instruction trust and scoped planner access](hunt-aisvs-boundaries.md) — learning, delegated changes, and boundary tests.
- [Hunt context integrity](hunt-context-integrity.md) — workspace upgrades, customer restrictions, signed kit identity, and archived skill records.
- [Direct SSH in Hunt](hunt-ssh.md) — delegated commands, reusable connections, live output and verification.

## Devices and AI security

- [Connected-device security](connected-device-security.md)
- [AI test workflows](AI_TEST_WORKFLOWS.md)
- [AI Boundary regression handoff](ai-boundary-regression-handoff.md) — versioned artifact and offline legitimate-control comparison.
- [Model Intake (standalone repository)](https://github.com/andriyze/shakerscan-model-intake) — model-artifact review pipeline extracted from core ShakerScan in v2.18.0.

## Design notes and proposals

These describe direction and design rationale. They are not release claims; the live API
contracts and release notes describe what ships.

- [AI-native architecture](ai-native-architecture-rfc.md) — Scan/Hunt architecture direction.
- [Agent authorization direction](agent-authorization-workflow-direction.md) — proposed AI Gate/Hunt direction.
- [Agent boundary discovery](agent-boundary-discovery.md) — evidence-driven topology and hypothesis phase.
- [Hunt parallel sub-planners](hunt-parallel-planners-rfc.md) — proposed planner slots inside one Hunt, plus other lessons from agentic attack harnesses.
- [Hunt permission requests](hunt-permission-requests.md) — live permission requests, pre-authorization and terminal approval (`shakerscan approve|deny`).
- [Hunt saved logins](hunt-saved-logins.md) — sign in by reference with a login a person attached (`login.use`); the agent never sees the values.

## Operations

- [Client](client.md)
- [Browser capture (`shakerscan record`)](browser-capture.md)
- [LAN access](lan-access.md)
- [Clean reinstall](clean-reinstall.md)
- [Upgrade and rollback](upgrade-and-rollback.md)
- [Traffic attribution and adaptive pacing](traffic-attribution-and-pacing.md) — how a target's security team recognises ShakerScan traffic (`X-ShakerScan-Run`), `GET /targets/{id}/traffic`, and how a Scan slows down for a degrading target.
- [Release process](release-process.md)
- [Release notes](releases/README.md)
- [SBOM](sbom.md)
- [MCP](mcp.md)
- [Connect your agent to ShakerScan MCP](agent-mcp-setup.md) — permanent setup for OpenCode, Claude Code, Codex, Cursor and VS Code.
- [Multi-node guide](multi-node-guide.md)
- [Data lifecycle](data-lifecycle-retention-and-portability-plan.md)

## Engineering references

- [End-to-end test plan](E2E_TEST_PLAN.md)
- [API image boundary](api-image-boundary.md)
- [Compatibility](compatibility.md)
- [Hosted connector](hosted-connector.md)
- [OWASP coverage matrix](owasp-coverage-matrix.md)
- [Decisions](decisions/)
- [Integrity ledgers](ledgers/)
- [Generated contracts and inventories](generated/)

Historical release plans and superseded operating documents are intentionally not maintained here.
Use Git history or immutable release notes when investigating an older release.
