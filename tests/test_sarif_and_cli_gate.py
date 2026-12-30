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


def test_get_scan_sarif_endpoint_returns_sarif_and_scrubs_secrets(monkeypatch):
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
            "last_verification_verdict": "confirmed",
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
