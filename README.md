# ShakerScan

[![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-blue)](LICENSE)
[![Latest release](https://img.shields.io/github/v/release/andriyze/shakerscan?filter=v*&label=release)](https://github.com/andriyze/shakerscan/releases)
[![Python suite](https://github.com/andriyze/shakerscan/actions/workflows/python-suite.yml/badge.svg?branch=main)](https://github.com/andriyze/shakerscan/actions/workflows/python-suite.yml)
[![CodeQL](https://github.com/andriyze/shakerscan/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/andriyze/shakerscan/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/andriyze/shakerscan/badge)](https://scorecard.dev/viewer/?uri=github.com/andriyze/shakerscan)

Open-source security testing for web applications, APIs, AI systems, and network-connected devices.

ShakerScan runs locally in Docker and provides a web UI, REST API, CLI, one deterministic **Scan**,
and an agent-driven **Hunt**. Every network action is bound to an authorized target, metered
against a budget, and recorded as evidence; only deterministic proof marks a finding verified.

> **Responsible use.** Test only systems you own or are explicitly authorized to assess.
> Unauthorized scanning may be illegal and can disrupt services. Provided without warranty (see [LICENSE](LICENSE)).

## Quick start

Requires Linux or macOS with Docker and Docker Compose v2 (at least 8 GB RAM for the full engine).

```bash
curl -fsSL https://install.shakerscan.com | sh
```

The installer verifies every file against the signed release manifest and pulls digest-pinned images
(`shakerscan-scanner`, `shakerscan-api`, `shakerscan-ui`). Open UI at `http://localhost:3000` and
API at `http://localhost:8080`.

```bash
shakerscan status
shakerscan scan https://app.example.test

# Authorized active testing
shakerscan scan https://app.example.test --budget-profile thorough --active-testing --confirm-active

# Set SCAN_ID to the ID of a finished Scan before exporting or checking the release gate.
shakerscan scan sarif "$SCAN_ID" -o shakerscan.sarif
shakerscan scan gate "$SCAN_ID"
```

## Use an AI agent

ShakerScan ships `AGENTS.md` and task skills for **Codex**, **Claude Code**, **OpenCode**, **Pi**,
**OMP**, and **Antigravity (`agy`)**. Launch through ShakerScan so runtime URLs, planner identity,
and agent-specific integration are applied automatically:

```bash
shakerscan agent             # auto-detects codex, claude, opencode, pi, omp, then agy
shakerscan opencode          # shorthand for `shakerscan agent opencode`
shakerscan claude            # or: codex, pi, omp, agy
```

Both `shakerscan <agent>` and `shakerscan agent <agent>` are supported. For permanent MCP
registration, use the [ShakerScan client](https://github.com/andriyze/shakerscan/blob/main/docs/agent-mcp-setup.md)
and run `shakerscan mcp install <client>`. The MCP server supports SEP-3415 resumable event streaming.
Agents drive Hunt, inspect findings, and reuse saved credentials and request collections under the same
server-side authorization, scope, budget, evidence, and proof controls as the UI and CLI.

## Capabilities

- **[Investigations and Inbox](https://github.com/andriyze/shakerscan/blob/main/docs/investigations.md)** — review a target's history, save evidence
  versions, compare Scan and Hunt proof, and request an independent opinion on structured observations.

- **Scan** — reproducible web/API assessment (`fast`, `balanced`, `thorough`, `deep` ceilings),
  passive DNS/HTTP/TLS posture (including post-quantum ML-KEM checks), opt-in active testing,
  separate Risk and Assurance scoring, **SARIF 2.1.0** export (`GET /scans/{id}/sarif`,
  `shakerscan scan sarif`, UI download), and fail-closed **CI/CD release gates**
  (`GET /scans/{id}/deployment-decision`, `shakerscan scan gate`).
- **Hunt** — adaptive investigation of an authorized web, API, network, or device target guided by
  **42 testing methodologies** (40 bindable + 2 reference-only) and **7 core guides**, optionally
  seeded from a CVE/advisory (`--seed-advisory`) or finding (`--seed-finding`), with concurrent
  `http.batch`, multi-step HTTP/browser workflows, standing target authorization, saved target
  instructions, learned knowledge, **Saved Hunt actions**, and **Live SSH** streaming.
- **Exposure & Coverage** — service and listener inventory with CVE candidates, CISA KEV, EPSS,
  opt-in Cloudflare Zero Wire briefings, Gungnir CT monitoring, and Continuous ASM coverage.
  To install a daily signed intelligence bundle, enable external bundle updates under **Settings →
  Threat intelligence**, then run `shakerscan intel install <archive, directory or HTTPS URL>` on the engine host.
- **Connected Devices** — isolated device plane for host/device targets with all-port discovery,
  service policies, health circuit breakers, and dedicated scanning capacity (`shakerscan devices stop|start`).
- **AI Gate (Preview)** — probe packs for chat, RAG, agent, browser widget, and MCP surfaces with
  multi-principal tests and exports to Promptfoo, PyRIT, and Garak.

## Architecture

```text
 Browser UI / CLI / MCP client / coding agent (codex, claude, opencode, pi, omp, agy)
                  |
                  v
        API (FastAPI, loopback by default)
        - target binding, scope, authorization, budgets, evidence, proof contracts
                  |
       +----------+-----------+
       |                      |
  PostgreSQL + Redis     Scan / Hunt workers
  (loopback, generated   - bounded capabilities from one registry
   passwords)            - nuclei, httpx, katana, sqlmap, testssl.sh, Nmap NSE, ...
```

The coding agent plans Hunt; ShakerScan enforces target binding, scope, policy, approvals, budgets,
execution, evidence, and proof server-side. See the
[documentation index](https://github.com/andriyze/shakerscan/blob/main/docs/README.md).

## Remote client & LAN server

Run the engine on one trusted machine and control it from another (or connect to ShakerScan Enterprise):

```bash
# engine host
shakerscan start --lan

# laptop / client
pipx install shakerscan
shakerscan connect http://192.168.1.50:8080
shakerscan opencode
```

LAN mode adds no authentication or encryption; fresh OSS installs remain localhost-only. See the
[LAN access guide](https://github.com/andriyze/shakerscan/blob/main/docs/lan-access.md) and
[client guide](https://github.com/andriyze/shakerscan/blob/main/docs/client.md).

## Security & data

- The open-source API has **no login** and binds to `127.0.0.1` by default — keep it on loopback or
  a trusted network. Active testing, remote SSH, and raw sensitive exports require explicit
  server-enforced authorization.
- Stored credentials and archived HTTP headers/bodies are encrypted at rest (`results/.credential_enc.key`).
  Back up with `shakerscan backup` (keep the encryption key safely elsewhere; `--include-key` is opt-in).
- Release images are digest-pinned, scanned, and published with SBOMs and attestations. See
  [SECURITY.md](SECURITY.md) for trust boundaries and vulnerability reporting.

## Troubleshooting & docs

```bash
shakerscan status                          # engine and worker health
shakerscan doctor                          # connectivity and configuration checks
./scanner.sh logs -f                       # follow service logs (from ~/.shakerscan)
shakerscan api GET /scan/contracts         # live Scan contract (also /hunts/contract, /openapi.json)
```

- Docs: [docs/](https://github.com/andriyze/shakerscan/tree/main/docs) · Agent guide: [AGENTS.md](AGENTS.md) · Releases: [CHANGELOG.md](CHANGELOG.md)
- Issues & bug reports: [GitHub Issues](https://github.com/andriyze/shakerscan/issues/new/choose) (outside code PRs are not accepted; see [CONTRIBUTING.md](CONTRIBUTING.md)).

## Acknowledgements & License

Built on open-source security tools including nuclei, httpx, katana, subfinder, naabu, tlsx, sqlmap,
Nmap, testssl.sh, dalfox, ffuf, meg, gungnir, SecLists, Retire.js, Playwright, and others — see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Copyright (C) 2026 Andriy ([@andriyze](https://github.com/andriyze)). Licensed under
[AGPL-3.0-only](LICENSE). See [NOTICE](NOTICE) and [TRADEMARKS.md](TRADEMARKS.md).
