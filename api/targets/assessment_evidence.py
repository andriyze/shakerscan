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
    from redaction import redact_text
    from scan.detail_bounds import read_detail_findings
    from scan.finding_identity import finding_identity_keys
except ModuleNotFoundError:
    from ..finding_routes.router import finding_proof_fields
    from scanner.redaction import redact_text
    from ..scan.detail_bounds import read_detail_findings
    from ..scan.finding_identity import finding_identity_keys

ROW_LIMIT = 2000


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
                               "queued running still_vulnerable likely_fixed inconclusive error"),
                checked=row["last_verified_at"].isoformat() if row["last_verified_at"] else None,
                observations=facts, evidence_digest=digest(ev), references=[], sources=[])


# This is a snapshot of the target's current state. A paired contribution breakdown
# separately limits credit to this Scan's own proof and this Hunt's verification ledger.
_FINDINGS = """
SELECT f.id, f.fingerprint, f.title, f.severity, f.status, f.cwe, f.evidence,
       f.last_verification_status, f.last_verification_verdict, f.last_verified_at,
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
        comparison = await compare_runs(conn, target_id, pair, rows)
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


async def compare_runs(conn, target_id, pair, rows):
    scan = await conn.fetchrow("""
        SELECT duration_seconds,coverage_status,result->'findings' AS findings,
               result->'degraded' AS degraded, result->'scan_metadata'->'degraded' AS meta_degraded
        FROM scans WHERE id=$1 AND target_id=$2 AND status='completed' AND run_kind='web_dast'
    """, pair.scan_id, target_id)
    hunt = await conn.fetchrow("""
        SELECT EXTRACT(EPOCH FROM (completed_at-created_at))::int AS duration_seconds
        FROM hunt_runs WHERE id=$1 AND target_id=$2 AND status='completed' AND completed_at IS NOT NULL
    """, pair.hunt_id, target_id)
    if not scan or not hunt:
        raise HTTPException(409, "Select completed runs on this target.")
    findings = scan["findings"]
    if isinstance(findings, str):
        findings = json.loads(findings)
    if not isinstance(findings, list):
        raise HTTPException(409, "The original Scan report is unavailable.")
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
    if (any(r["status"] not in ("completed", "partial") for r in ledger)
            or await conn.fetchval("""SELECT EXISTS(
                SELECT 1 FROM findings WHERE hunt_run_id=$1 AND NOT (id=ANY($2::uuid[]))
            )""", pair.hunt_id, list(hunted))):
        raise HTTPException(409, "Incomplete Hunt proof. Freeze without comparing these runs.")
    scanned = {f["id"] for f in detail if f["verified_by_scan"]}
    degraded = (scan["coverage_status"] in ("partial", "degraded", "incomplete", "failed")
                or any(str(scan[k]).lower() == "true" for k in ("degraded", "meta_degraded")))
    result = contributions(rows, scanned, hunted, pair.comparable and not degraded)
    result.update(scan_id=str(pair.scan_id), hunt_id=str(pair.hunt_id),
                  scan_seconds=scan["duration_seconds"], hunt_seconds=hunt["duration_seconds"],
                  degraded=degraded, attested=pair.comparable)
    return result
