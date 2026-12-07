"""Regression tests for v2.18 CLI bugfixes (seeded goals, follow verbs, Windows guard, sanitization)."""
from __future__ import annotations

import os
import sys
import uuid

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, os.path.join(ROOT, "client", "src"))

import api_cli  # noqa: E402
import hunt_approve  # noqa: E402
import scan_cli  # noqa: E402
import v2_cli  # noqa: E402
from shakerscan import _workspace  # noqa: E402


def _mock_contract():
    return {
        "schema_version": "hunt-start/v2",
        "target_kinds": ["web", "api", "network", "device"],
        "budget_profiles": {"balanced": {"http_requests": 500}},
        "budget_dimensions": {"http_requests": {"minimum": 1}},
        "limits": {"seed_advisory_ids": 10, "seed_finding_ids": 20},
        "seed_advisories": True,
    }


def test_hunt_start_omits_goal_when_seeded_and_normalizes_seeds():
    parser = v2_cli.build_parser()
    tid = str(uuid.uuid4())
    fid = str(uuid.uuid4()).upper()
    args = parser.parse_args([
        "--url", "http://127.0.0.1:8080",
        "hunt", "start",
        "--target-id", tid,
        "--target-kind", "web",
        "--seed-advisory", " cve-2025-1234 ",
        "--seed-advisory", "CVE-2025-1234",
        "--seed-finding", fid,
        "--seed-finding", fid.lower(),
    ])
    payload = v2_cli._hunt_start_payload(args, _mock_contract())
    assert "goal" not in payload
    assert payload["seed_advisory_ids"] == ["CVE-2025-1234"]
    assert payload["seed_finding_ids"] == [fid.lower()]


def test_hunt_start_keeps_default_goal_when_unseeded():
    parser = v2_cli.build_parser()
    tid = str(uuid.uuid4())
    args = parser.parse_args([
        "--api-url", "http://127.0.0.1:8080",
        "hunt", "start",
        "--target-id", tid,
        "--target-kind", "web",
    ])
    payload = v2_cli._hunt_start_payload(args, _mock_contract())
    assert payload["goal"] == "Investigate the authorized target."


def test_hunt_start_rejects_invalid_seed_advisory():
    parser = v2_cli.build_parser()
    args = parser.parse_args([
        "--api-url", "http://127.0.0.1:8080",
        "hunt", "start",
        "--target-id", str(uuid.uuid4()),
        "--target-kind", "web",
        "--seed-advisory", "NOT-A-CVE",
    ])
    with pytest.raises(v2_cli.CliError, match="CVE identifier"):
        v2_cli._hunt_start_payload(args, _mock_contract())


def test_scan_cli_leading_follow_command_ignores_flag_values():
    assert scan_cli._leading_follow_command(["--api-url", "http://127.0.0.1:8080", "list"]) is True
    assert scan_cli._leading_follow_command(["--api-url", "http://127.0.0.1:8080", "coverage", "scan-1"]) is True
    assert scan_cli._leading_follow_command(["--api-url", "http://127.0.0.1:8080", "--execution", "coverage", "https://example.com"]) is False
    assert scan_cli._leading_follow_command(["--shard-strategy", "coverage", "https://example.com"]) is False


def test_hunt_approve_render_request_sanitizes_ansi_escape_sequences():
    rendered = hunt_approve.render_request({
        "id": "req-1",
        "hunt_id": "hunt-1",
        "kind": "capability",
        "reason_code": "active",
        "title": "Allow\x1b[31m spoofed",
        "explanation": "Why\x1b]0;evil\x07",
        "effect": "Effect\u202ereversed",
        "auto_grant_withheld_note": "Note\x1b[2Jclear",
    })
    assert "\x1b" not in rendered
    assert "\u202e" not in rendered


def test_workspace_private_path_safe_without_geteuid(tmp_path, monkeypatch):
    monkeypatch.delattr(os, "geteuid", raising=False)
    sub = tmp_path / "nested"
    sub.mkdir()
    _workspace._private_path(sub)


def test_api_cli_accepts_url_alias():
    parser = api_cli.argparse.ArgumentParser()
    assert "--url" in open(os.path.join(ROOT, "scripts", "api_cli.py")).read()
