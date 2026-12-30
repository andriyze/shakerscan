"""An installation from before the identity change keeps its triage across it."""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import hashlib
import uuid

import pytest

from scanner.findings import pre_service_templated_finding_identity
from api.scan.finding_identity import canonical_finding_fingerprint
from api.scan.finding_reconciliation import legacy_finding_fingerprint, reconcile_legacy_finding_row

TARGET = uuid.UUID("00000000-0000-4000-8000-000000000777")


def _finding(header="X-Frame-Options"):
    return {
        "url": "http://crapi-web/", "tool": "nuclei", "cwe": None,
        "title": f"Missing HTTP response header: {header}",
        "evidence": {"template_id": "http-missing-security-headers", "matcher_name": header.lower()},
    }


class _Conn:
    def __init__(self, rows):
        self.rows = rows
        self.queries = []

    async def fetchrow(self, query, target_id, fingerprint):
        self.queries.append(("fetchrow", fingerprint))
        return self.rows.get(fingerprint)

    @asynccontextmanager
    async def transaction(self):
        yield

    async def execute(self, query, *args):
        self.queries.append(("execute", query.strip().splitlines()[0], args))
        fingerprint, row_id = args
        old = next(key for key, row in self.rows.items() if row["id"] == row_id)
        self.rows[fingerprint] = self.rows.pop(old)
        return "UPDATE 1"


def _legacy_fp():
    return "t:" + hashlib.sha256(b"nuclei|GET|/|").hexdigest()[:16]


def test_a_legacy_row_with_the_same_title_moves_to_the_new_key():
    legacy = {"id": uuid.uuid4(), "status": "accepted_risk", "resurfaced_count": 0,
              "title": "Missing HTTP response header: X-Frame-Options", "tool": "nuclei", "cwe": None,
              "url": "http://crapi-web/", "evidence": None}
    conn = _Conn({_legacy_fp(): legacy})
    row = asyncio.run(reconcile_legacy_finding_row(
        conn, target_uuid=TARGET, fingerprint="t:new0000000000000", finding=_finding(),
    ))
    assert row is legacy
    assert conn.queries[-1][0] == "execute"
    assert conn.queries[-1][2] == ("t:new0000000000000", legacy["id"])


def test_a_legacy_row_for_a_different_check_is_left_alone():
    """The collapsed row carried the title of whichever header was written last; it is
    the same finding only when the title agrees. One disposition never spreads to every split."""
    legacy = {"id": uuid.uuid4(), "status": "false_positive", "resurfaced_count": 0,
              "title": "Missing HTTP response header: Content-Security-Policy", "tool": "nuclei", "cwe": None, "evidence": None}
    conn = _Conn({_legacy_fp(): legacy})
    row = asyncio.run(reconcile_legacy_finding_row(
        conn, target_uuid=TARGET, fingerprint="t:new0000000000000", finding=_finding("X-Frame-Options"),
    ))
    assert row is None
    assert all(item[0] != "execute" for item in conn.queries)


def test_a_finding_without_a_check_still_looks_for_its_pre_service_key():
    # Its key predates service provenance even though neither check change applied.
    conn = _Conn({})
    row = asyncio.run(reconcile_legacy_finding_row(
        conn, target_uuid=TARGET, fingerprint="t:x", finding={**_finding(), "cwe": "CWE-693", "evidence": {}},
    ))
    assert row is None and len(conn.queries) == 1
    assert legacy_finding_fingerprint(None, "t:x") is None
    assert legacy_finding_fingerprint("nuclei|GET|/|", _legacy_fp()) is None


def _pre_service_fingerprint(finding):
    identity = pre_service_templated_finding_identity(finding)
    return "t:" + hashlib.sha256(identity.encode()).hexdigest()[:16]


@pytest.mark.parametrize("old_url", [
    "http://crapi-web:8080/", "https://crapi-web/", "http://other-host/", None,
])
def test_legacy_triage_and_proof_do_not_move_without_the_same_proven_service(old_url):
    finding = _finding()
    legacy = {
        **finding, "url": old_url, "id": uuid.uuid4(), "status": "false_positive",
        "last_verification_verdict": "exploited", "verification_count": 2,
    }
    fingerprint = _pre_service_fingerprint(finding)
    conn = _Conn({fingerprint: legacy})
    assert asyncio.run(reconcile_legacy_finding_row(
        conn, target_uuid=TARGET, fingerprint=canonical_finding_fingerprint(finding),
        finding=finding,
    )) is None
    assert conn.rows == {fingerprint: legacy}
    assert all(item[0] != "execute" for item in conn.queries)


def test_pre_service_reconciliation_preserves_row_id_triage_and_history():
    finding = _finding()
    canonical = canonical_finding_fingerprint(finding)
    legacy = {
        **finding, "url": "http://CRAPI-WEB:80/", "id": uuid.uuid4(),
        "status": "accepted_risk", "resurfaced_count": 3, "verification_count": 5,
        "last_verification_verdict": "exploited", "first_seen_at": "2024-01-01",
    }
    old_fingerprint = _pre_service_fingerprint(finding)
    conn = _Conn({old_fingerprint: legacy})
    assert asyncio.run(reconcile_legacy_finding_row(
        conn, target_uuid=TARGET, fingerprint=canonical, finding=finding,
    )) is legacy
    assert conn.rows == {canonical: legacy}
    assert legacy["status"] == "accepted_risk" and legacy["verification_count"] == 5
    assert legacy["resurfaced_count"] == 3 and legacy["first_seen_at"] == "2024-01-01"


def test_existing_canonical_row_prevents_legacy_unique_conflict_or_history_overwrite():
    finding = _finding()
    canonical = canonical_finding_fingerprint(finding)
    legacy = {**finding, "id": uuid.uuid4(), "status": "accepted_risk"}
    current = {**finding, "id": uuid.uuid4(), "status": "resolved"}
    rows = {_pre_service_fingerprint(finding): legacy, canonical: current}
    conn = _Conn(rows.copy())
    assert asyncio.run(reconcile_legacy_finding_row(
        conn, target_uuid=TARGET, fingerprint=canonical, finding=finding,
    )) is None
    assert conn.rows == rows
    assert all(item[0] != "execute" for item in conn.queries)


@pytest.mark.parametrize("old_route", ["/profile?q=", "/search?name=", None])
def test_old_collapsed_dom_row_cannot_move_triage_or_proof_to_another_client_route(old_route):
    finding = {
        "url": "https://app.example.test/", "tool": "dalfox", "cwe": "CWE-79",
        "title": "Verified cross-site scripting",
        "evidence": {"method": "GET", "param": "q", "client_route": "/search?q="},
    }
    legacy = {
        **finding, "id": uuid.uuid4(), "status": "false_positive",
        "last_verification_verdict": "exploited", "verification_count": 4,
        "evidence": {**finding["evidence"], "client_route": old_route},
    }
    old_key = _pre_service_fingerprint(finding)
    conn = _Conn({old_key: legacy})
    assert asyncio.run(reconcile_legacy_finding_row(
        conn, target_uuid=TARGET, fingerprint=canonical_finding_fingerprint(finding), finding=finding,
    )) is None
    assert conn.rows == {old_key: legacy}
    assert all(item[0] != "execute" for item in conn.queries)


def test_same_templated_dom_route_retains_legacy_triage_across_ids_and_payloads():
    finding = {
        "url": "https://app.example.test/", "tool": "dalfox", "cwe": "CWE-79",
        "title": "Verified cross-site scripting",
        "evidence": {"method": "GET", "param": "q", "client_route": "/orders/46?q=new"},
    }
    legacy = {
        **finding, "url": "https://app.example.test:443/", "id": uuid.uuid4(), "status": "accepted_risk",
        "evidence": {**finding["evidence"], "client_route": "/orders/7?q=previous"},
    }
    conn = _Conn({_pre_service_fingerprint(finding): legacy})
    canonical = canonical_finding_fingerprint(finding)
    assert asyncio.run(reconcile_legacy_finding_row(
        conn, target_uuid=TARGET, fingerprint=canonical, finding=finding,
    )) is legacy
    assert conn.rows == {canonical: legacy} and legacy["status"] == "accepted_risk"


def test_unverified_scan_lead_preserves_active_verified_hunt_finding():
    """Live E2E regression: a Scan's sqlmap likely_vulnerable lead must not overwrite an
    active deterministically verified Hunt finding's title, severity, proof or verdict."""
    import json
    from api.scan.finding_reconciliation import (
        merge_preserved_evidence,
        preserve_cross_tool_severity,
        preserve_verified_existing_finding,
    )
    from api.scan_verification_state import scan_time_verification_fields

    verified_hunt_row = {
        "id": uuid.uuid4(),
        "status": "active",
        "resurfaced_count": 0,
        "title": "Verified SQL injection",
        "severity": "critical",
        "cvss_score": 9.8,
        "tool": "shakerscan_request_verify",
        "cwe": "CWE-89",
        "last_verification_verdict": "exploited",
        "latest_retest_mode": "deterministic",
        "evidence": json.dumps({
            "proof_state": "verified",
            "proof_contract": "sqli_error_differential/v1",
            "hunt_corroboration": [{"hypothesis_id": "hyp-1"}],
        }),
    }
    assert preserve_verified_existing_finding(
        verified_hunt_row,
        incoming_verified=False,
        scan_time_verifier=scan_time_verification_fields,
    ) is True
    # Resolved findings must still resurface on a new Scan observation.
    assert preserve_verified_existing_finding(
        {**verified_hunt_row, "status": "resolved"},
        incoming_verified=False,
        scan_time_verifier=scan_time_verification_fields,
    ) is False
    # Incoming verified findings are allowed to update, while preserving corroboration & higher cross-tool severity.
    assert preserve_verified_existing_finding(
        verified_hunt_row,
        incoming_verified=True,
        scan_time_verifier=scan_time_verification_fields,
    ) is False

    merged = merge_preserved_evidence(
        verified_hunt_row["evidence"],
        {"proof_state": "verified", "proof_contract": "metrics_endpoint_exposure/v1"},
    )
    assert merged["hunt_corroboration"] == [{"hypothesis_id": "hyp-1"}]

    sev, cvss = preserve_cross_tool_severity(
        {**verified_hunt_row, "severity": "high", "cvss_score": 7.5},
        {"tool": "shakerscan_exposure_probe", "severity": "medium", "cvss_score": 5.3},
        existing_verified=True,
        incoming_verified=True,
    )
    assert sev == "high" and cvss == 7.5

    # Same tool updating its own severity is permitted.
    sev_same, cvss_same = preserve_cross_tool_severity(
        {**verified_hunt_row, "severity": "high", "cvss_score": 7.5, "tool": "shakerscan_exposure_probe"},
        {"tool": "shakerscan_exposure_probe", "severity": "medium", "cvss_score": 5.3},
        existing_verified=True,
        incoming_verified=True,
    )
    assert sev_same == "medium" and cvss_same == 5.3


@pytest.mark.parametrize("mode, evidence, verified", [
    ("deterministic", {}, True),
    ("ai_driven", {"proof_state": "verified"}, False),
    (None, {"proof_state": "verified"}, False),
    (None, {"proof_of_exploitation": True}, True),
    ("DETERMINISTIC", {}, True),
])
def test_preservation_agrees_with_finding_projection(mode, evidence, verified):
    from api.finding_routes.router import finding_proof_fields
    from api.scan.finding_reconciliation import preserve_verified_existing_finding
    from api.scan_verification_state import scan_time_verification_fields

    row = {"status": "active", "severity": "medium", "last_verification_verdict": "exploited",
           "latest_retest_mode": mode, "evidence": evidence}
    assert finding_proof_fields(row)["is_verified"] is verified
    assert preserve_verified_existing_finding(
        row, incoming_verified=False, scan_time_verifier=scan_time_verification_fields,
    ) is verified


@pytest.mark.parametrize("retest_only", [False, True])
def test_save_findings_from_partial_preserves_verified_finding_against_unverified_lead(monkeypatch, retest_only):
    import json
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    monkeypatch.syspath_prepend(str(root / "scanner"))
    monkeypatch.syspath_prepend(str(root / "api"))
    import api.api as api_module

    finding = {
        "title": "Potential SQL injection",
        "tool": "sqlmap",
        "cwe": "CWE-89",
        "severity": "high",
        "url": "http://juice-shop:3000/rest/products/search?q=apple",
        "evidence": {"proof_state": "likely_vulnerable", "sqlmap_message": "GET parameter 'q' is vulnerable."},
    }
    verified_row = {
        "id": uuid.uuid4(),
        "status": "active",
        "resurfaced_count": 0,
        "title": "Verified SQL injection",
        "tool": "shakerscan_request_verify",
        "severity": "critical",
        "cvss_score": 9.8,
        "last_verification_verdict": "exploited",
        "evidence": json.dumps({
            "proof_state": "verified",
            "proof_contract": "sqli_error_differential/v1",
        }),
    }
    executed = []

    class _PartialConn:
        locked = False

        @asynccontextmanager
        async def transaction(self):
            try:
                yield
            finally:
                self.locked = False

        async def fetchrow(self, query, *args):
            self.locked = "FOR UPDATE" in query
            if retest_only:
                return {**verified_row, "evidence": "{}", "severity": "medium"}
            return verified_row

        async def fetchval(self, query, finding_id):
            assert self.locked and finding_id == verified_row["id"]
            return "deterministic"

        async def execute(self, query, *args):
            assert self.locked, "Partial recovery released the finding before the write"
            executed.append((query.strip(), args))

    async def _noop_scrub(*_a, **_k):
        return None

    monkeypatch.setattr("scan.finding_secrets.scrub_findings", _noop_scrub)
    saved = asyncio.run(api_module.save_findings_from_partial(_PartialConn(), uuid.uuid4(), TARGET, [finding]))
    assert saved == 1
    assert len(executed) == 1
    sql = executed[0][0]
    assert "SET last_seen_at = NOW(), scan_id = $1, updated_at = NOW()" in sql
    assert "title =" not in sql and "evidence =" not in sql and "severity =" not in sql


@pytest.mark.parametrize("retest_only", [False, True])
def test_worker_save_findings_preserves_verified_finding_against_unverified_lead(monkeypatch, retest_only):
    import json
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    monkeypatch.syspath_prepend(str(root / "scanner"))
    monkeypatch.syspath_prepend(str(root / "api"))
    import worker as worker_module

    finding = {
        "title": "Potential SQL injection",
        "tool": "sqlmap",
        "cwe": "CWE-89",
        "severity": "high",
        "url": "http://juice-shop:3000/rest/products/search?q=apple",
        "evidence": {"proof_state": "likely_vulnerable", "sqlmap_message": "GET parameter 'q' is vulnerable."},
    }
    verified_row = {
        "id": uuid.uuid4(),
        "status": "active",
        "resurfaced_count": 0,
        "title": "Verified SQL injection",
        "tool": "shakerscan_request_verify",
        "severity": "critical",
        "cvss_score": 9.8,
        "cwe": "CWE-89",
        "last_verification_verdict": "exploited",
        "evidence": json.dumps({
            "proof_state": "verified",
            "proof_contract": "sqli_error_differential/v1",
        }),
    }
    executed = []

    class _WorkerConn:
        @asynccontextmanager
        async def transaction(self):
            yield

        async def fetchrow(self, query, *args):
            if retest_only:
                return {**verified_row, "evidence": "{}", "severity": "medium"}
            return verified_row

        async def fetchval(self, query, finding_id):
            assert finding_id == verified_row["id"]
            return "deterministic"

        async def execute(self, query, *args):
            executed.append((query.strip(), args))

    class _Pool:
        @asynccontextmanager
        async def acquire(self):
            yield _WorkerConn()

    async def _noop(*_a, **_k):
        return None

    monkeypatch.setattr(worker_module, "db_pool", _Pool())
    monkeypatch.setattr(worker_module, "scrub_findings", _noop)
    monkeypatch.setattr(worker_module, "_persist_evidence_object", _noop)
    monkeypatch.setattr(worker_module, "_refresh_target_active_finding_count", _noop)
    saved = asyncio.run(worker_module.save_findings(str(uuid.uuid4()), str(TARGET), [finding]))
    assert saved == 1
    assert len(executed) == 1
    sql = executed[0][0]
    assert "SET last_seen_at = NOW(), scan_id = $1, updated_at = NOW()" in sql
    assert "title =" not in sql and "evidence =" not in sql and "severity =" not in sql


