"""Tests for SARIF 2.1.0 export (converter, API endpoint, secret scrubbing) and CLI sarif/gate commands."""

from __future__ import annotations

import asyncio
import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import uuid

from fastapi import HTTPException
import pytest

from api.scan import read_router
from scanner.scanner_tools.sarif_output import (
    SARIF_SCHEMA,
    SARIF_VERSION,
    TOOL_NAME,
    TOOL_VERSION,
    convert_to_sarif,
    quality_gate_check,
)


ROOT = Path(__file__).resolve().parents[1]
SCAN_ID = "11111111-2222-3333-4444-555555555555"


def _load_scan_cli():
    spec = importlib.util.spec_from_file_location("scan_cli_sarif_gate_test", ROOT / "scripts" / "scan_cli.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_convert_to_sarif_handles_v2_report_and_metadata():
    finding_uuid = str(uuid.uuid4())
    report = {
        "scan_id": SCAN_ID,
        "target_url": "http://app.local:8888",
        "status": "completed",
        "completed_at": "2026-12-30T10:00:00+00:00",
        "scan_metadata": {
            "scan_id": SCAN_ID,
            "completed_at": "2026-12-30T10:00:00+00:00",
        },
        "result": {
            "risk_score": 68,
            "risk_grade": "D",
            "assurance_score": 82,
            "assurance_band": "High",
            "score": 68,
            "grade": "D",
        },
        "findings": [
            {
                "id": finding_uuid,
                "tool": "bola_differential",
                "severity": "high",
                "title": "Broken Object Level Authorization on Vehicle Location",
                "description": "Principal B read Principal A's vehicle GPS coordinates.",
                "url": "http://app.local:8888/identity/api/v2/vehicle/123/location",
                "remediation": "Enforce object ownership checks server-side.",
                "cwe": "CWE-639",
                "owasp": "API1:2023",
                "cvss_score": 8.1,
                "verified": True,
                "confidence": "high",
                "fingerprint": "fp-bola-vehicle-location",
                "evidence": {"url": "http://app.local:8888/identity/api/v2/vehicle/123/location"},
            }
        ],
    }

    sarif = convert_to_sarif(report)
    assert sarif["$schema"] == SARIF_SCHEMA
    assert sarif["version"] == SARIF_VERSION
    assert len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == TOOL_NAME == "ShakerScan"
    assert driver["version"] == TOOL_VERSION == (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    assert run["originalUriBaseIds"]["ROOTPATH"]["uri"] == "http://app.local:8888/"
    assert run["properties"]["risk_score"] == 68
    assert run["properties"]["risk_grade"] == "D"
    assert run["properties"]["assurance_score"] == 82
    assert run["properties"]["assurance_band"] == "High"

    assert len(run["results"]) == 1
    result = run["results"][0]
    assert result["ruleId"] != finding_uuid
    assert result["ruleId"] == "bola_differential/broken-object-level-authorization-on-vehicle-location"
    assert result["level"] == "error"
    assert result["partialFingerprints"]["primaryLocationLineHash"] == (
        __import__("hashlib").sha256(b"fp-bola-vehicle-location").hexdigest()[:16]
    )
    assert result["properties"]["verified"] is True
    assert result["properties"]["confidence"] == "high"
    assert result["properties"]["cwe"] == "CWE-639"
    loc = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert loc == "http://app.local:8888/identity/api/v2/vehicle/123/location"


class _FakeConn:
    def __init__(self, scan_row: dict[str, Any] | None, finding_rows: list[dict[str, Any]]):
        self._scan_row = scan_row
        self._finding_rows = finding_rows

    async def fetchrow(self, _sql: str, *_args: Any):
        return self._scan_row

    async def fetch(self, _sql: str, *_args: Any):
        return self._finding_rows


class _FakeAcquire:
    def __init__(self, conn: _FakeConn):
        self._conn = conn

    async def __aenter__(self):
        return self._conn

    async def __aexit__(self, *_exc: Any):
        return False


class _FakePool:
    def __init__(self, conn: _FakeConn):
        self._conn = conn

    def acquire(self):
        return _FakeAcquire(self._conn)


@pytest.mark.parametrize("verdict", ["exploited", "confirmed"])
def test_get_scan_sarif_endpoint_returns_sarif_and_scrubs_secrets(monkeypatch, verdict):
    raw_secret = "AKIAIOSFODNN7EXAMPLE"
    fake_scan = {
        "id": uuid.UUID(SCAN_ID),
        "target_url": "https://example.test",
        "status": "completed",
        "completed_at": datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc),
        "score": 55,
        "grade": "D",
        "assurance_score": 90,
        "result": json.dumps({
            "scan_metadata": {"scan_id": SCAN_ID},
            "result": {"risk_score": 55, "risk_grade": "D", "assurance_score": 90, "assurance_band": "High"},
        }),
    }
    fake_findings = [
        {
            "id": uuid.uuid4(),
            "tool": "secret_scanner",
            "severity": "critical",
            "title": "Exposed AWS Access Key",
            "description": f"Found exposed credential {raw_secret} in JS bundle.",
            "url": "https://example.test/static/app.js",
            "cwe": "CWE-798",
            "owasp": "A02:2021",
            "cvss_score": 9.1,
            "evidence": json.dumps({"url": "https://example.test/static/app.js", "snippet": f"key={raw_secret}"}),
            "fingerprint": "fp-aws-key",
            "last_verification_verdict": verdict,
            "last_verification_confidence": 0.95,
        }
    ]
    monkeypatch.setattr(read_router, "_pool", lambda: _FakePool(_FakeConn(fake_scan, fake_findings)))

    response = asyncio.run(read_router.get_scan_sarif(SCAN_ID))
    assert response.status_code == 200
    assert response.media_type == "application/sarif+json"
    assert response.headers["content-disposition"] == f'attachment; filename="shakerscan-{SCAN_ID}.sarif"'

    body_text = response.body.decode("utf-8")
    assert raw_secret not in body_text, "Raw secrets must be redacted before SARIF serialization"

    payload = json.loads(body_text)
    assert payload["version"] == "2.1.0"
    assert payload["runs"][0]["tool"]["driver"]["name"] == "ShakerScan"
    assert len(payload["runs"][0]["results"]) == 1
    assert payload["runs"][0]["results"][0]["properties"]["cwe"] == "CWE-798"
    assert payload["runs"][0]["results"][0]["properties"]["verified"] is True


def _export(monkeypatch, report, *, rows=(), **fields):
    scan = {
        "target_url": "https://example.test", "status": "completed", "completed_at": None,
        "score": None, "grade": None, "assurance_score": None, "result": report, **fields,
    }
    monkeypatch.setattr(read_router, "_pool", lambda: _FakePool(_FakeConn(scan, list(rows))))
    return json.loads(asyncio.run(read_router.get_scan_sarif(SCAN_ID)).body)


@pytest.mark.parametrize("status", ["pending", "running", "cancelling"])
def test_sarif_waits_for_a_terminal_scan(monkeypatch, status):
    with pytest.raises(HTTPException) as exc:
        _export(monkeypatch, None, status=status)
    assert exc.value.status_code == 409
    exported = convert_to_sarif({"status": status, "findings": []})
    assert exported["runs"][0]["invocations"] == [{"executionSuccessful": False}]


@pytest.mark.parametrize("fields", [
    {"status": "cancelled"}, {"status": "failed"}, {"coverage_status": "partial"},
    {"current_phase": "auth_missing"},
])
def test_sarif_keeps_incomplete_evidence_without_certifying_success(monkeypatch, fields):
    exported = _export(monkeypatch, {"findings": [{"title": "Saved evidence", "severity": "info"}]}, **fields)
    run = exported["runs"][0]
    assert run["results"][0]["message"]["text"] == "Saved evidence"
    assert run["invocations"] == [{"executionSuccessful": False}]
    assert not quality_gate_check(exported)["passed"]


def test_sarif_marks_interrupted_ai_gate_unsuccessful(monkeypatch):
    exported = _export(monkeypatch, {
        "ai_gate": {"decision": {"decision": "allow"}, "usage": {"stopped_by_cancellation": True}},
        "findings": [],
    }, run_kind="ai_api")
    assert not exported["runs"][0]["invocations"][0]["executionSuccessful"]


def test_sarif_distinguishes_empty_snapshot_from_missing_or_truncated_history(monkeypatch):
    rows = [{"title": "Later change", "severity": "medium"}]
    run = _export(monkeypatch, {"findings": []}, rows=rows)["runs"][0]
    assert run["results"] == []
    assert run["invocations"] == [{"executionSuccessful": True}]
    for historical in ([], rows):
        run = _export(monkeypatch, None, rows=historical, findings_count=2)["runs"][0]
        assert len(run["results"]) == len(historical)
        assert run["properties"]["findings_complete"] is False
        assert run["invocations"] == [{"executionSuccessful": False}]


def test_sarif_withholds_historical_cookie_values_in_all_export_paths(monkeypatch):
    finding = {
        "tool": "cookies_analyzer", "title": "Cookie without Secure flag", "severity": "medium",
        "evidence": {"raw_sample": "JSESSIONID=private-canary-62f5; Path=/", "cookie_secure": False},
    }
    snapshot = {"findings": [finding]}
    for exported in (convert_to_sarif(snapshot), _export(monkeypatch, snapshot),
                     _export(monkeypatch, None, rows=[finding])):
        assert "private-canary-62f5" not in json.dumps(exported)
        assert "cookie_secure" in exported["runs"][0]["results"][0]["message"]["text"]
    assert "raw_sample" in finding["evidence"]  # exporting never edits retained evidence


def test_cookie_posture_findings_keep_only_the_cookie_identity_and_flags():
    from scanner.reporting import emit_config_findings

    report = {
        "input": {"normalized_host": "localhost"}, "findings": [],
        "http": {"cookies": {"details": [{"raw": "JSESSIONID=private-canary-62f5; Path=/"}]}},
    }
    emit_config_findings(report)
    cookies = [f for f in report["findings"] if f["tool"] == "cookies_analyzer"]
    assert len(cookies) == 3
    assert all(f["evidence"]["cookie_name"] == "JSESSIONID" for f in cookies)
    assert "private-canary-62f5" not in json.dumps(cookies)


def test_sarif_distinguishes_header_checks_and_counts_each_result_in_either_order():
    headers = [
        {"tool": "http_headers", "id": "http_headers:0123456789abcdef",
         "title": "HSTS header missing", "cwe": "CWE-693", "severity": "medium"},
        {"tool": "http_headers", "id": "http_headers:abcdef0123456789",
         "title": "Referrer-Policy missing", "cwe": "CWE-200", "severity": "low"},
    ]
    for findings in (headers, headers[::-1]):
        exported = convert_to_sarif({"findings": findings})
        rules = exported["runs"][0]["tool"]["driver"]["rules"]
        assert {r["properties"]["cwe"] for r in rules} == {"CWE-693", "CWE-200"}
        gate = quality_gate_check(exported, max_medium=0)
        assert not gate["passed"]
        assert gate["counts"]["medium"] == gate["counts"]["low"] == 1


def test_sarif_shared_rule_uses_strongest_default_and_per_result_severity():
    for order in (["critical", "low"], ["low", "critical"]):
        exported = convert_to_sarif({"findings": [
            {"rule_id": "same:rule", "severity": severity} for severity in order
        ]})
        rules = exported["runs"][0]["tool"]["driver"]["rules"]
        assert len(rules) == 1 and rules[0]["properties"]["security-severity"] == "9.0"
        gate = quality_gate_check(exported)
        assert not gate["passed"]
        assert gate["counts"]["critical"] == gate["counts"]["low"] == 1


def test_get_scan_sarif_endpoint_404_on_invalid_or_missing(monkeypatch):
    monkeypatch.setattr(read_router, "_pool", lambda: _FakePool(_FakeConn(None, [])))
    with pytest.raises(HTTPException) as exc_invalid:
        asyncio.run(read_router.get_scan_sarif("not-a-uuid"))
    assert exc_invalid.value.status_code == 404

    with pytest.raises(HTTPException) as exc_missing:
        asyncio.run(read_router.get_scan_sarif(SCAN_ID))
    assert exc_missing.value.status_code == 404


def test_scan_cli_sarif_stdout_and_file_output(monkeypatch, capsys, tmp_path):
    scan_cli = _load_scan_cli()
    assert scan_cli._is_scan_result_url(f"http://127.0.0.1:8080/scans/{SCAN_ID}/sarif") is True

    sarif_doc = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "ShakerScan"}}, "results": [{"ruleId": "SHAKER-XSS"}]}],
    }
    seen_urls: list[str] = []

    def fake_request_json(url, *, payload=None, idempotency_key=None, _person_proof=None):
        seen_urls.append(url)
        return sarif_doc

    monkeypatch.setattr(scan_cli, "_request_json", fake_request_json)
    base = ["--api-url", "http://127.0.0.1:8080", "--ui-url", "http://127.0.0.1:3000"]

    assert scan_cli.main([*base, "sarif", SCAN_ID]) == 0
    stdout_doc = json.loads(capsys.readouterr().out)
    assert stdout_doc["version"] == "2.1.0"

    out_file = tmp_path / "scan.sarif"
    assert scan_cli.main([*base, "sarif", SCAN_ID, "-o", str(out_file)]) == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "1 result(s)" in captured.err
    assert json.loads(out_file.read_text(encoding="utf-8")) == sarif_doc
    assert seen_urls == [
        f"http://127.0.0.1:8080/scans/{SCAN_ID}/sarif",
        f"http://127.0.0.1:8080/scans/{SCAN_ID}/sarif",
    ]


@pytest.mark.parametrize(
    ("decision", "extra_flags", "expected_code"),
    [
        ("allow", [], 0),
        ("block", [], 1),
        ("block", ["--allow-review"], 1),
        ("needs_review", [], 2),
        ("needs_approval", [], 2),
        ("needs_review", ["--allow-review"], 0),
        ("needs_approval", ["--allow-review"], 0),
        ("unknown_state", [], 2),
    ],
)
def test_scan_cli_gate_exit_codes(monkeypatch, capsys, decision, extra_flags, expected_code):
    scan_cli = _load_scan_cli()
    seen_urls: list[str] = []

    def fake_request_json(url, *, payload=None, idempotency_key=None, _person_proof=None):
        seen_urls.append(url)
        return {
            "scan_id": SCAN_ID,
            "status": "completed",
            "decision": decision,
            "policy_name": "dast-default-v1",
            "policy_profile": "production",
            "blocking_count": 2 if decision == "block" else 0,
            "rationale": f"Test rationale for {decision}",
            "required_evidence_missing": ["active_crawl"] if decision == "needs_review" else [],
        }

    monkeypatch.setattr(scan_cli, "_request_json", fake_request_json)
    base = ["--api-url", "http://127.0.0.1:8080", "--ui-url", "http://127.0.0.1:3000"]

    rc = scan_cli.main([*base, "gate", SCAN_ID, *extra_flags])
    assert rc == expected_code
    out = capsys.readouterr().out
    assert f"Decision: {decision}" in out
    assert seen_urls == [f"http://127.0.0.1:8080/scans/{SCAN_ID}/deployment-decision"]

    rc_json = scan_cli.main([*base, "gate", SCAN_ID, "--json", *extra_flags])
    assert rc_json == expected_code
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["decision"] == decision
