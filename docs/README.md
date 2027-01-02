# ShakerScan documentation

**Status:** maintained documentation index; reviewed 2026-12-30.

The root [README](../README.md) is intentionally a short operator quick start. This directory is
for maintained engineering, architecture, and advanced-operation references.

Runtime behavior is authoritative in code, database migrations, tests, and the live API contracts.
Point-in-time plans, release readiness notes, completed implementation diaries, and obsolete claims
belong in Git history or immutable release notes rather than the active documentation set.

## Core architecture

- [Product model](product-model.md) — canonical product names and boundaries.
- [Functionality reference](functionality-reference.md) — exhaustive generated/current product map.
- [Hunt architecture](hunt-architecture.md) — adaptive investigation model, 42 methodologies + 7 core guides, and full-Hunt capabilities.
- [DAST and ASM architecture](dast-asm-architecture.md) — deterministic Scan, SARIF 2.1.0 & CI/CD release gates, and Continuous ASM.
- [Session capabilities](session-capabilities.md) — what the UI asks to hide controls a person cannot use; a gateway answers it by role.
- [UI extensions](ui-extensions.md) — how a managed deployment places its own pages, panels and account block inside the UI.
- [UI guidelines](ui-guidelines.md) — motion and interaction rules for `ui/src`: easing and duration tokens, what may animate, touch and reduced motion.
- [Service intelligence](service-intelligence.md) — service observations, CISA KEV, EPSS, Zero Wire briefings, signed offline intel bundles, and Hunt handoff.
- [Target liveness](target-liveness.md) — DNS, reachability and live state per target: checks, limits and display.
- [Tenant isolation](tenant-isolation.md) — PostgreSQL 18 Row-Level Security multi-tenancy isolation and per-tenant target uniqueness.
- [Multi-node architecture](multi-node-architecture.md) — distributed execution design.

## Hunt and authenticated testing

- [Hunt permission requests](hunt-permission-requests.md) — live permission requests, pre-authorization, standing authorization, and terminal approval (`shakerscan approve|deny`).
- [Hunt recording and budgets](hunt-recording-and-budgets.md) — finding locations and recording, finish proposals, Saved Hunt actions, and budget profiles.
- [Hunt HTTP writes](hunt-http-writes.md) — authorized state-changing HTTP workflow execution and pairing.
- [Hunt saved logins](hunt-saved-logins.md) — sign in by reference with a login a person attached (`login.use`); the agent never sees the values.
- [Hunt boundary context](hunt-boundary-context.md) — read-only candidate/evidence inspection.
- [Hunt instruction trust and scoped planner access](hunt-aisvs-boundaries.md) — learning, delegated changes, and boundary tests.
- [Hunt context integrity](hunt-context-integrity.md) — workspace upgrades, customer restrictions, signed kit identity, and archived skill records.
- [Hunt investigation evaluation](hunt-investigation-evaluation.md) — evaluation protocol and scoring rules.
- [Investigations and Inbox](investigations.md) — review target history, compare evidence and export assessment reports.
- [Direct SSH in Hunt](hunt-ssh.md) — delegated commands, reusable connections, live output and verification.
- [Browser login QA](browser-login-qa.md) — operator-authored browser login verification (`browser.login_check`).

## Devices and AI security

- [Connected-device security](connected-device-security.md) — isolated device plane, discovery, policies, safety circuit breakers, and child web scans.
- [AI test workflows](AI_TEST_WORKFLOWS.md) — AI Gate chat, RAG, agent, widget, and MCP testing workflows and exports (Promptfoo, PyRIT, Garak).
- [AI Boundary regression handoff](ai-boundary-regression-handoff.md) — versioned artifact and offline legitimate-control comparison.
- [Model Intake (standalone repository)](https://github.com/andriyze/shakerscan-model-intake) — model-artifact review pipeline extracted from core ShakerScan in v2.18.0.

## Operations

- [Client](client.md) — remote CLI (`shakerscan`), `scan sarif`, `scan gate`, agent launchers, and terminal approvals.
- [MCP](mcp.md) — 44-tool MCP adapter, trust boundaries, SEP-3415 resumable event streaming, and `2026-07-28` negotiation.
- [Connect your agent to ShakerScan MCP](agent-mcp-setup.md) — permanent MCP setup for OpenCode, Claude Code, Codex, Cursor, VS Code, Pi, and OMP.
- [Browser capture (`shakerscan record`)](browser-capture.md) — capture real browser sessions via CDP without a proxy or root CA.
- [LAN access](lan-access.md) — control an OSS engine from another host on a trusted network.
- [Clean reinstall](clean-reinstall.md) — reset and clean local installations safely.
- [Upgrade and rollback](upgrade-and-rollback.md) — backup, upgrade verification, failure handling, and rollback procedures.
- [Traffic attribution and adaptive pacing](traffic-attribution-and-pacing.md) — `X-ShakerScan-Run` identification, `GET /targets/{id}/traffic`, and adaptive pacing.
- [Multi-node guide](multi-node-guide.md) — Fleet broker enrollment, placement, lifecycle, and security boundaries.
- [Data lifecycle](data-lifecycle-retention-and-portability-plan.md) — retention, deletion holds, and export contracts.
- [Release process](release-process.md) — immutable-candidate publication and promotion process.
- [Release notes](releases/README.md) — immutable per-release changelogs.
- [SBOM](sbom.md) — release SBOMs, signatures, and verification.

## Engineering references

- [End-to-end test plan](E2E_TEST_PLAN.md)
- [API image boundary](api-image-boundary.md)
- [Compatibility](compatibility.md)
- [OWASP coverage matrix](owasp-coverage-matrix.md)
- [Decisions](decisions/)
- [Integrity ledgers](ledgers/)
- [Generated contracts and inventories](generated/)

Historical release plans, point-in-time PR diaries, and superseded operating documents are
intentionally not maintained here. Use Git history or immutable release notes when investigating an
older release.
