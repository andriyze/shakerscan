# ShakerScan walkthrough

This guide follows the current first-run flow through an AI coding agent and the web UI. It uses
text and live routes so it does not drift with historical screenshots.

## 1. Install and open ShakerScan

```bash
curl -fsSL https://install.shakerscan.com | sh
```

The installer starts the Docker stack on local interfaces. Open:

- UI: [http://localhost:3000](http://localhost:3000)
- API health: [http://localhost:8080/health](http://localhost:8080/health)

For remote access over Tailscale, use:

```bash
shakerscan start --remote
shakerscan status
```

Use the browser URLs printed by `status`; API commands running on the ShakerScan host still use
`http://localhost:8080`.

## 2. Start an agent in the runtime

```bash
shakerscan agent codex
# or: shakerscan agent claude
# or: shakerscan agent opencode
# or: shakerscan agent pi
# or: shakerscan agent omp
# or: shakerscan agent agy
```

Starting inside `~/.shakerscan` lets the agent load `AGENTS.md` and the task-specific skills.
Try:

```text
Check whether ShakerScan is healthy.
Run a fast passive Scan on https://app.example.test.
Show active critical and high findings.
```

The agent checks health, submits work through ShakerScan, reports the returned ID and UI link, and
stops instead of waiting for a long-running scan.

## 3. Run a first scan in the UI

1. Open **New Scan**.
2. Enter a target you own or are explicitly authorized to test.
3. Keep the default **Balanced** coverage budget.
4. Leave active testing off for the first run.
5. Submit and open the returned Scan Detail page.

Scan Detail shows progress, current phase, logs, partial-result warnings, coverage, separate Risk
and Assurance scores, findings, proof state, deployment decision, **Download SARIF** / JSON / PDF
exports, and the final report. Set `SCAN_ID` to the finished Scan's ID in your terminal or CI
environment to export SARIF 2.1.0 and evaluate the
[release gate](docs/client.md#scan-reports-and-release-gates).

```bash
shakerscan scan sarif "$SCAN_ID" -o shakerscan.sarif
shakerscan scan gate "$SCAN_ID"   # Only exit 0 passes the gate.
```

The **Thorough** budget increases ceilings but does not grant active authority. Confirm authorization
with the agent before enabling **Active testing**, and follow the warnings in the UI. Do not use
active probes on third-party systems without explicit permission.

## 4. Review and verify findings

Open **Findings** to filter by source, severity, status, target, verification mode, or last-seen
window. Finding Detail separates the reported issue from its evidence and verification history.

Use:

- **Retest** to queue deterministic verification with optional AI escalation;
- **Evidence** to inspect durable evidence objects and content-free exports;
- status actions for resolved, false-positive, or accepted-risk triage;
- **Verify finding** for a bounded deterministic proof attempt on an authorized, target-linked web finding.

A title, HTTP 200, reflection, or model opinion is not proof. Look for the server-derived proof state,
deterministic replay, principal/control comparison, and linked evidence.

## 5. Choose the next workflow

| Goal | UI area |
|---|---|
| Maintain endpoint inventory and close coverage gaps | **Coverage** (Continuous ASM) |
| Review observed listeners, software, CVE candidates, KEV, and Zero Wire briefings | **Exposure** |
| Test chat, RAG, agent, widget, or MCP endpoints | **AI Gate** (preview) |
| Review evidence cleanup or exports | **Settings → Evidence & retention** (`/evidence`) |
| Follow scans, scheduled work, investigations, and exports | **Dashboard → Recent activity** (`/timeline`) |
| Start an AI-driven investigation with bounded active testing | **Hunt** |

Model artifact scanning was extracted in v2.18.0 to the standalone
[shakerscan-model-intake](https://github.com/andriyze/shakerscan-model-intake) repository.

The **Campaigns** page is a read-only mission-action ledger. Start an investigation from **Hunt**,
then continue its keyless turn loop from the coding-agent session. The UI shows the current
transcript, evidence-backed suspected findings, and deterministic verification results. Gated
execution is enabled in standard installs, so no extra server setting or stored LLM key is needed;
the target's standing authorization and any pending permission requests still apply.

## 6. Useful agent requests

```text
Show ShakerScan status and use the correct remote UI URL.
Run a balanced passive Scan on my authorized staging application.
Explain the proof and coverage gaps for scan <id>.
Show active Hunt findings for this target.
What should Continuous ASM test next?
Run Hunt on this authorized registered target.
Seed a Hunt from CVE-2024-6387 on this authorized target.
```

See the [README](README.md) for installation, workflow selection, CLI, and troubleshooting. The
[Functionality Reference](docs/functionality-reference.md#16-ui-cli-skills-and-agent-surfaces)
contains the exhaustive UI/API/CLI/skill map.
