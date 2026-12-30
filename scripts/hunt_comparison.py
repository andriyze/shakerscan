"""Compare two completed, operator-paired snapshots offline. Never infer discovery from a verdict."""
from __future__ import annotations

from collections import defaultdict


def distinct_ids(values, name):
    if not isinstance(values, list) or any(not isinstance(v, str) or not v.strip() for v in values):
        raise ValueError(f"Invalid {name}")
    if len(set(values)) != len(values):
        raise ValueError(f"Duplicate {name}")
    return set(values)


def _verified(rows, target, *, scan_id=None, scan_detail=False):
    """Return finding ID -> canonical fingerprint, rejecting partial or ambiguous input."""
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise ValueError("Expected a finding array")
    distinct_ids([row.get("id") for row in rows], "finding IDs")
    verified = {}
    for row in rows:
        # Nested GET /scans/{id} rows inherit scope from the observation query.
        if (row.get("target_id", target if scan_detail else None) != target
                or (scan_id and row.get("scan_id", scan_id if scan_detail else None) != scan_id)):
            raise ValueError("Finding outside the paired target or Scan")
        state = row.get("proof_state")
        if state not in ("verified", "suspected", "unverified") or row.get("is_verified") is not (state == "verified"):
            raise ValueError("Missing or inconsistent canonical proof fields")
        if scan_id:
            run_proof = row.get("verified_by_scan")
            if type(run_proof) is not bool:
                raise ValueError("Missing run-specific proof. Re-export the complete Scan detail")
            if run_proof and state != "verified":
                raise ValueError("Scan proof conflicts with canonical verdict")
        if state == "verified":
            key = row.get("fingerprint")
            if not isinstance(key, str) or not key.strip() or row.get("is_candidate"):
                raise ValueError("Invalid verified finding")
            if not scan_id or row["verified_by_scan"]:
                verified[row["id"]] = key
    return verified


def compare_scan(record, findings, oracle, scan, *, controls, unlisted):
    """Report distinct proofs and who requested them, separately from any causal claim."""
    hunt = record["hunt"]
    target = hunt["target_id"]
    scan_id = oracle.get("paired_scan_id")
    if not isinstance(scan_id, str) or not scan_id.strip() or not target or not isinstance(scan, dict):
        raise ValueError("A paired Scan ID, target and snapshot are required")
    detail = "scan_id" not in scan and "findings_total" in scan
    if scan.get("id" if detail else "scan_id") != scan_id or scan.get("target_id") != target:
        raise ValueError("Paired Scan scope differs")
    if hunt["status"] != "completed" or scan.get("status") != "completed":
        raise ValueError("Compare only completed runs")
    rows = scan.get("findings")
    total = scan.get("findings_total" if detail else "total")
    if (not isinstance(rows, list) or type(total) is not int or total != len(rows)
            or scan.get("findings_truncated") or scan.get("has_more") or scan.get("next_cursor")):
        raise ValueError("Incomplete paired Scan snapshot")
    scanned = set(_verified(rows, target, scan_id=scan_id, scan_detail=detail).values())
    verified = _verified(findings, target)
    actions = record["decision_trace"]
    if "decision_trace_count" not in record:
        raise ValueError("Re-export the Hunt with its complete verification trace")
    distinct_ids([a.get("action_id") for a in actions], "action IDs")
    external = set()
    sources = defaultdict(set)
    for action in actions:
        proof_ids = action["verified_finding_ids"]
        if action.get("status") not in ("completed", "partial"):
            if proof_ids:
                raise ValueError("Verification on an unsettled action")
            continue
        origin = action.get("decision", {}).get("origin", "unknown")
        if origin == "external":
            external.add(action["action_id"])
        for finding_id in proof_ids:
            if finding_id in verified:
                sources[verified[finding_id]].add((origin, action["action_id"]))

    # API and human requests share the external origin. Only an independent operator
    # record can distinguish planner requests. It can never add a proof.
    planner = oracle.get("planner_action_ids")
    if planner is not None:
        planner = distinct_ids(planner, "planner action IDs")
        if not planner <= external:
            raise ValueError("Planner attribution requires a settled external action in this Hunt")

    hunted = set(sources)
    added = hunted - scanned
    # Preserve the raw set comparison, but never give a planner credit for
    # known negative controls or unlisted records awaiting adjudication.
    new = added - set(oracle["baseline_fingerprints"])
    expected = new - controls - unlisted
    counts = {"engine_only": 0, "external_only": 0, "both": 0, "unknown": 0}
    planner_only = 0
    for key in expected:
        origins = {origin for origin, _ in sources[key]}
        if origins == {"external"}:
            counts["external_only"] += 1
            if planner is not None and all(action in planner for _, action in sources[key]):
                planner_only += 1
        elif origins == {"engine"}:
            counts["engine_only"] += 1
        elif origins == {"engine", "external"}:
            counts["both"] += 1
        else:
            counts["unknown"] += 1
    return {
        "scan_id": scan_id,
        "unit": "verified_fingerprint",
        "scan": len(scanned), "hunt": len(hunted), "shared": len(scanned & hunted),
        "scan_only": len(scanned - hunted), "hunt_only": len(added),
        "combined": len(scanned | hunted), "new_hunt_only": len(new),
        "new_hunt_only_negative_controls": len(new & controls),
        "new_hunt_only_needing_review": len(new & unlisted),
        "new_hunt_only_expected": len(expected),
        "expected_additions_by_verification_request": counts,
        "expected_additions_exclusively_planner_requested": planner_only if planner is not None else None,
    }
