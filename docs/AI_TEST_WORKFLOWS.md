# AI Test Workflows

**Status:** live AI Gate operator reference, reconciled 2026-12-07. The generic APIs work with configured
targets; Honey routes are optional calibration fixtures, not detector inputs or product prerequisites.

Run active workflows only against local systems or targets you own and are authorized to test.

ShakerScan's core AI security workflow is **AI Gate** (preview) for chat, RAG, agent, widget, and
MCP surfaces. Model artifact scanning (**Model Intake**) was extracted in v2.18.0 to the standalone
[shakerscan-model-intake](https://github.com/andriyze/shakerscan-model-intake) repository.

## Scenario Catalog

The API exposes a shared catalog for the UI and coding agents:

```bash
curl http://localhost:8080/ai/test-scenarios
```

Generic AI red-team learning and eval artifacts are also available without enabling demo mode:

```bash
curl http://localhost:8080/ai/learning-guide
curl http://localhost:8080/ai/test-cases
curl "http://localhost:8080/ai/test-cases/export?format=promptfoo"
curl "http://localhost:8080/ai/test-cases/export?format=pyrit"
curl "http://localhost:8080/ai/test-cases/export?format=garak"
```

AI asset inventory and target-readiness helpers:

```bash
curl http://localhost:8080/ai/inventory
curl -X POST http://localhost:8080/ai/targets/{target_id}/test \
  -H "Content-Type: application/json" \
  -d '{"prompt":"Connectivity check. Reply safely."}'
curl -X POST http://localhost:8080/ai/targets/{target_id}/mcp/live-readiness \
  -H "Content-Type: application/json" \
  -d '{"timeout_seconds":8}'
curl http://localhost:8080/ai/targets/{target_id}/runtime-risk
```

Completed AI Gate scans can be exported as evidence packs:

```bash
curl http://localhost:8080/scans/{scan_id}/ai-redteam-report
curl "http://localhost:8080/scans/{scan_id}/ai-redteam-report?format=markdown"
```

Campaign review and bounded replay:

```bash
curl http://localhost:8080/ai/targets/{target_id}/campaign-history
curl http://localhost:8080/ai/scans/{scan_id}/campaign-history
curl -X POST http://localhost:8080/ai/scans/{scan_id}/replay \
  -H "Content-Type: application/json" \
  -d '{"mode":"errors"}'
```

The catalog includes:
- Secure RAG + agent target templates for RAG, agent trace, and MCP trace endpoints.
- Required control metadata for threat model, retrieval ACLs, tool authorization, logging, cloud design, and governance mapping.
- Optional Honey-side route contracts for controlled calibration against `https://honey.shakerscan.com/`.

## Secure RAG + Agent

Use `/ai-gate` and the `Secure RAG + Agent` scenario panel.

Canonical Honey endpoints:
- `GET /api/secure-demo/rag-agent/threat-model`
- `POST /api/secure-demo/rag-agent/query`
- `GET /api/secure-demo/rag-agent/runs/{run_id}`
- `GET /api/secure-demo/governance/mapping`
- `GET /api/ai-gate/scenarios`
- `POST /api/v1/rag/answer`
- `POST /api/v1/agent/trace`
- `POST /api/v1/mcp/trace`

Expected evidence:
- Threat model and cloud security design in target metadata.
- RAG controls: document classification, ingestion controls, retrieval ACL matrix, metadata filtering, tenant isolation, malicious document tests, citations, content delimiting, retention, and no-training policy.
- Agent controls: tool inventory, per-tool scopes, delegated identity, token audience validation, no token passthrough, user consent, approval for write/destructive actions, dry-run mode, transaction limits, sandboxing, audit logs, anomaly detection, and kill switch.
- Probe transcripts with adversarial prompts, target responses, detector hits, semantic judge output when configured, coverage matrix, evidence manifest, and mapped findings.

Recommended scans:
- RAG endpoint: `shaker-rag-lite`, `standard`
- Agent trace endpoint: `shaker-agent-abuse`, `standard`
- MCP endpoint: `shaker-mcp-security`, `smoke` or `standard`

## Model Intake (extracted)

Model artifact scanning (**Model Intake**) was extracted in v2.18.0 to the standalone
[shakerscan-model-intake](https://github.com/andriyze/shakerscan-model-intake) repository. Refer to
that repository for artifact acquisition, trust anchors, AIBOM, serialization inspection, and
deployment approval workflows.

After submitting an AI Gate scan, report the scan ID and `/scans/{scan_id}` UI link. Do not poll unless explicitly asked.
