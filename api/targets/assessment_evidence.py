"""Freeze only structured observations, evidence references and run-local proof.
The answer belongs to the operator. Never change a finding or start any work.
"""
from __future__ import annotations

from hashlib import sha256
import json
import re

from fastapi import HTTPException

try:
    from finding_routes.router import finding_proof_fields
    from finding_service_identity import finding_provenance_key
    from redaction import redact_text
    from retest_contract import SUPPORTED_RETEST_VERDICTS
    from scan.deployment_evidence import execution_complete
    from scan.detail_bounds import read_detail_findings
    from scan.finding_identity import finding_identity_keys
except ModuleNotFoundError:
    from ..finding_routes.router import finding_proof_fields
    from scanner.finding_service_identity import finding_provenance_key
    from scanner.redaction import redact_text
    from ..retest_contract import SUPPORTED_RETEST_VERDICTS
    from ..scan.deployment_evidence import execution_complete
    from ..scan.detail_bounds import read_detail_findings
    from ..scan.finding_identity import finding_identity_keys

ROW_LIMIT = 2000
PUBLIC_SCAN = """status='completed' AND COALESCE(run_kind,'web_dast')='web_dast'
                 AND COALESCE(scan_role,'standalone') IN ('standalone','parent')"""


def digest(obj):
    return sha256(json.dumps(obj, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def _map(value):
    if isinstance(value, str):
        value = json.loads(value)
    return value if isinstance(value, dict) else {}


def _number(value, minimum=0, maximum=999999999):
    if type(value) is int and minimum <= value <= maximum:
        return value
    return None


def _choice(value, options):
    return value if isinstance(value, str) and value in options.split() else None


def masked_finding(row):
    """No HTTP content, locations, reproduction steps, credentials or AI-generated narrative."""
    ev = _map(row["evidence"])
    facts = {}
    for name in ("status_code", "response_status", "baseline_status", "control_status", "http_status"):
        value = _number(ev.get(name), 100, 599)
        if value:
            facts[name] = value
    for name in ("payload_executed", "browser_verified", "authenticated", "matched", "control_matched",
                 "reproduced", "truncated", "partial", "timed_out", "blocked"):
        if type(ev.get(name)) is bool:
            facts[name] = ev[name]
    method = _choice(ev.get("method"), "GET HEAD POST PUT PATCH DELETE OPTIONS")
    if method:
        facts["method"] = method
    cwe = str(row["cwe"] or "").upper()
    if re.fullmatch(r"CWE-[0-9]{1,5}", cwe):
        facts["cwe"] = cwe
    title = re.sub(r"(?i)https?://\S+", "[location]", redact_text(row["title"] or ""))[:200]
    return dict(id=str(row["id"]), fingerprint=digest(row["fingerprint"]), title=title,
                severity=_choice(row["severity"], "critical high medium low info") or "other",
                status=_choice(row["status"], "active resolved accepted_risk false_positive") or "unknown",
                proof=finding_proof_fields(dict(row))["proof_state"],
                retest=_choice(row["last_verification_status"],
                               "queued running completed still_vulnerable likely_fixed inconclusive error"),
                retest_verdict=_choice(row.get("latest_retest_verdict"), " ".join(SUPPORTED_RETEST_VERDICTS)),
                checked=row["last_verified_at"].isoformat() if row["last_verified_at"] else None,
                observations=facts, evidence_digest=digest(ev), references=[], sources=[])


# This is a snapshot of the target's current state. A paired contribution breakdown
# separately limits credit to this Scan's own proof and this Hunt's verification ledger.
_FINDINGS = """
SELECT f.id, f.fingerprint, f.title, f.severity, f.status, f.cwe, f.evidence, f.url,
       f.last_verification_status, f.last_verification_verdict,
       COALESCE(v.verdict, f.last_verification_verdict) AS latest_retest_verdict,
       f.last_verified_at,
       CASE WHEN v.verdict IS NOT NULL THEN v.verification_mode END AS latest_retest_mode
FROM findings f LEFT JOIN LATERAL (
    SELECT verdict,verification_mode FROM finding_verifications
    WHERE finding_id=f.id ORDER BY created_at DESC,id DESC LIMIT 1
) v ON TRUE WHERE f.target_id=$1 ORDER BY f.id LIMIT $2
"""


async def capture(conn, target_id, pair):
    records = await conn.fetch(_FINDINGS, target_id, ROW_LIMIT + 1)
    if len(records) > ROW_LIMIT:
        raise HTTPException(409, "Too many findings to freeze without truncating this assessment.")
    rows = {r["id"]: masked_finding(r) for r in records}
    refs = await conn.fetch("""
        SELECT id,finding_id,content_sha256 FROM evidence_objects
        WHERE finding_id=ANY($1::uuid[]) AND retention_delete_pending_at IS NULL
        ORDER BY finding_id,id LIMIT 5001""", list(rows))
    if len(refs) > 5000:
        raise HTTPException(409, "Too many evidence references to create a complete assessment.")
    for ref in refs:
        value = str(ref["content_sha256"] or "")
        rows[ref["finding_id"]]["references"].append({
            "id": str(ref["id"]), "digest": value if re.fullmatch("[a-fA-F0-9]{64}", value) else None,
        })
    comparison = None
    if pair.scan_id:
        comparison = await compare_runs(conn, target_id, pair, rows, records)
    return {"schema": 1, "target_id": str(target_id), "findings": list(rows.values()),
            "comparison": comparison}


def contributions(rows, scanned_ids, hunted_ids, comparable):
    """An overlap of run-local proofs never establishes who discovered an issue."""
    verified = {}
    for label, ids in (("scan", scanned_ids), ("hunt", hunted_ids)):
        if not ids <= rows.keys():
            raise HTTPException(409, "A run contains a finding outside the captured target.")
        verified[label] = {rows[key]["fingerprint"] for key in ids}
        for key in ids:
            rows[key]["sources"].append(label)
    scan, hunt = verified["scan"], verified["hunt"]
    result = dict(scan=len(scan), hunt=len(hunt), comparable=comparable)
    if comparable:
        result.update(shared=len(scan & hunt), scan_only=len(scan - hunt),
                      hunt_only=len(hunt - scan), combined=len(scan | hunt),
                      increase_percent=round(100 * len(hunt - scan) / len(scan), 1) if scan else None)
    return result


async def compare_runs(conn, target_id, pair, rows, records):
    scan = await conn.fetchrow(f"""
        SELECT duration_seconds,coverage_status,status,current_phase,
               jsonb_build_object('findings',result->'findings','degraded',result->'degraded',
                 'error',result->'error','technical_outcome',result->'technical_outcome',
                 'status',result->'status','scan_metadata',result->'scan_metadata',
                 'coverage',jsonb_build_object('status',result->'coverage'->'status'),
                 'result',jsonb_build_object('grade_reliable',result->'result'->'grade_reliable')) AS report
        FROM scans WHERE id=$1 AND target_id=$2 AND {PUBLIC_SCAN}
    """, pair.scan_id, target_id)
    hunt = await conn.fetchrow("""
        SELECT EXTRACT(EPOCH FROM (completed_at-created_at))::int AS duration_seconds,
               verification_history_incomplete
        FROM hunt_runs WHERE id=$1 AND target_id=$2 AND status='completed' AND completed_at IS NOT NULL
    """, pair.hunt_id, target_id)
    if not scan or not hunt:
        raise HTTPException(409, "Select completed runs on this target.")
    if hunt["verification_history_incomplete"]:
        raise HTTPException(409, "Hunt verification history was removed. Freeze without comparing these runs.")
    report = _map(scan["report"])
    findings = report.get("findings")
    if not isinstance(findings, list) or not all(isinstance(f, dict) for f in findings):
        raise HTTPException(409, "The original Scan report is unavailable.")
    degraded = bool(report.get("degraded")) or not execution_complete(scan, report, "dast")
    detail, total, truncated = await read_detail_findings(
        conn, pair.scan_id, {"findings": findings}, limit=ROW_LIMIT, verified_only=False,
        project=finding_proof_fields, identities=finding_identity_keys,
    )
    if truncated or total != len(detail) or any(type(f.get("verified_by_scan")) is not bool for f in detail):
        raise HTTPException(409, "Incomplete Scan proof. Freeze without comparing these runs.")
    if any(f["id"] not in rows for f in detail):
        raise HTTPException(409, "Some Scan records are outside this target.")
    ledger = await conn.fetch("""
        SELECT DISTINCT v.finding_id, a.status FROM finding_hunt_verifications v
        JOIN hunt_actions a ON a.id=v.action_id AND a.hunt_run_id=v.hunt_run_id
        WHERE v.hunt_run_id=$1
    """, pair.hunt_id)
    hunted = {r["finding_id"] for r in ledger}
    if any(r["status"] not in ("completed", "partial") for r in ledger):
        raise HTTPException(409, "Incomplete Hunt proof. Freeze without comparing these runs.")
    unledgered = await conn.fetch("""
        SELECT f.id, f.target_id, f.severity, f.evidence, f.last_verification_verdict,
               CASE WHEN v.verdict IS NOT NULL THEN v.verification_mode END AS latest_retest_mode
        FROM findings f LEFT JOIN LATERAL (
            SELECT verdict,verification_mode FROM finding_verifications
            WHERE finding_id=f.id ORDER BY created_at DESC,id DESC LIMIT 1
        ) v ON TRUE
        WHERE f.hunt_run_id=$1 AND NOT (f.id=ANY($2::uuid[]))
    """, pair.hunt_id, list(hunted))
    if any(r["target_id"] != target_id or finding_proof_fields(dict(r))["is_verified"] for r in unledgered):
        raise HTTPException(409, "Incomplete Hunt proof. Freeze without comparing these runs.")
    scanned = {f["id"] for f in detail if f["verified_by_scan"]}
    # Observation counts can agree even when historical observations were lost.
    # Check in both directions using the same service and route as the proof projection.
    proven = {(r["fingerprint"], finding_provenance_key(r)) for r in records if r["id"] in scanned}
    for finding in findings:
        if finding.get("is_verified"):
            origin = finding_provenance_key(finding)
            if not any((key, origin) in proven for key in finding_identity_keys(finding)):
                raise HTTPException(409, "Missing Scan observations. Freeze without comparing these runs.")
    result = contributions(rows, scanned, hunted, pair.comparable and not degraded)
    result.update(scan_id=str(pair.scan_id), hunt_id=str(pair.hunt_id),
                  scan_seconds=scan["duration_seconds"], hunt_seconds=hunt["duration_seconds"],
                  degraded=degraded, attested=pair.comparable)
    return result
