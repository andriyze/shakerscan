"""Regression tests for v2.18 CLI bugfixes (seeded goals, follow verbs, Windows guard, sanitization)."""
from __future__ import annotations

import email.message
import io
import json
import os
import signal
import subprocess
import sys
import urllib.error
import uuid
from pathlib import Path

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, os.path.join(ROOT, "client", "src"))

import api_cli  # noqa: E402
import hunt_approve  # noqa: E402
import scan_cli  # noqa: E402
import v2_cli  # noqa: E402
from shakerscan import _workspace, cli  # noqa: E402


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




# --- unit fixtures below: no network, no engine; fakes stand in for the API and the OS ---


@pytest.fixture
def clean_environ(monkeypatch, tmp_path):
    """`cli.main` writes the connection into os.environ; keep tests independent."""
    saved = dict(os.environ)
    for key in (cli.ENV_URL, cli.ENV_TOKEN, cli.ENV_TOKEN_FILE, cli.ENV_ALLOW_REMOTE, cli.ENV_TIMEOUT):
        os.environ.pop(key, None)
    monkeypatch.setenv(cli.ENV_CONFIG_DIR, str(tmp_path / "cfg"))
    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(saved)


def test_api_cli_accepts_url_alias_and_timeout(monkeypatch, capsys):
    seen = {}

    def fake_send(request, api_url, token, *, timeout, workspace=None):
        seen.update(url=request.full_url, api_url=api_url, timeout=timeout, workspace=workspace)
        return 200, '{"ok": true}'

    monkeypatch.delenv("SHAKERSCAN_API_TOKEN", raising=False)
    monkeypatch.setattr(api_cli, "with_person_decision", fake_send)
    assert api_cli.main(["--url", "https://scanner.example.com", "--timeout", "7",
                         "--workspace", "alpha", "GET", "/health"]) == 0
    assert seen["url"] == "https://scanner.example.com/health"
    assert seen["workspace"] == "alpha"
    assert seen["timeout"] == 7.0
    assert '"ok"' in capsys.readouterr().out


# Finding: Windows agent launch (npm .cmd shims, Ctrl+C belongs to the agent).

def test_windows_agent_launch_runs_the_resolved_shim_and_ignores_ctrl_c_meanwhile(monkeypatch, tmp_path):
    seen = {}
    before = signal.getsignal(signal.SIGINT)

    def fake_run(argv, **kwargs):
        seen.update(argv=argv, cwd=kwargs.get("cwd"), env=kwargs.get("env"),
                    sigint=signal.getsignal(signal.SIGINT))
        return subprocess.CompletedProcess(argv, 3)

    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    code = cli.launch_agent_windows(r"C:\npm\codex.CMD", ["codex", "--flag"], {"A": "1"}, tmp_path)
    assert code == 3
    assert seen["argv"] == [r"C:\npm\codex.CMD", "--flag"]
    assert seen["cwd"] == tmp_path and seen["env"] == {"A": "1"}
    assert seen["sigint"] == signal.SIG_IGN
    assert signal.getsignal(signal.SIGINT) == before


def test_windows_agent_launch_restores_ctrl_c_and_explains_a_missing_executable(monkeypatch, tmp_path):
    before = signal.getsignal(signal.SIGINT)

    def missing(argv, **kwargs):
        raise FileNotFoundError(2, "No such file", argv[0])

    monkeypatch.setattr(cli.subprocess, "run", missing)
    with pytest.raises(cli.ClientError, match="could not be started"):
        cli.launch_agent_windows(r"C:\npm\opencode.cmd", ["opencode"], {}, tmp_path)
    assert signal.getsignal(signal.SIGINT) == before


class _WindowsSys:
    platform = "win32"

    def __getattr__(self, name):
        return getattr(sys, name)


def test_agent_command_on_windows_launches_through_the_which_path(monkeypatch, tmp_path, capsys, clean_environ):
    cli.save_profile("https://scanner.example.com", "secret-token-value")
    workspace = tmp_path / "ws"
    launched = {}
    monkeypatch.setattr(cli.shutil, "which",
                        lambda name: r"C:\Users\me\AppData\Roaming\npm\opencode.cmd" if name == "opencode" else None)
    monkeypatch.setattr(cli.os, "execvpe", lambda *a: pytest.fail("no exec on Windows"))
    monkeypatch.setattr(cli.os, "chdir", lambda *a: pytest.fail("the child gets cwd, the parent stays"))

    def fake_run(argv, **kwargs):
        launched.update(argv=argv, cwd=kwargs.get("cwd"), sigint=signal.getsignal(signal.SIGINT))
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    # Only the client sees Windows: patching the real sys.platform would break ssl and others.
    monkeypatch.setattr(cli, "sys", _WindowsSys())
    assert cli.main(["agent", "opencode", "--workspace", str(workspace)]) == 0
    assert launched["argv"] == [r"C:\Users\me\AppData\Roaming\npm\opencode.cmd"]
    assert launched["cwd"] == workspace and launched["sigint"] == signal.SIG_IGN

    def missing(argv, **kwargs):
        raise FileNotFoundError(2, "No such file", argv[0])

    monkeypatch.setattr(cli.subprocess, "run", missing)
    assert cli.main(["agent", "opencode", "--workspace", str(workspace)]) != 0
    err = capsys.readouterr().err
    assert "opencode could not be started" in err and "Traceback" not in err


@pytest.mark.parametrize("value", ["0", "-5", "nan", "inf", "abc"])
def test_client_timeout_must_be_a_positive_number(value, capsys, clean_environ):
    with pytest.raises(SystemExit) as exc:
        cli.main(["scan", "--url", "https://scanner.example.com", "--timeout", value, "list"])
    assert exc.value.code == 2
    assert "--timeout" in capsys.readouterr().err


def test_client_timeout_is_forwarded_to_api_and_evidence(monkeypatch, clean_environ):
    seen = {}

    class Fake:
        def __init__(self, name):
            self.name = name

        def main(self, argv):
            seen[self.name] = list(argv)
            return 0

    monkeypatch.setattr(cli, "load", lambda name: Fake(name))
    assert cli.main(["api", "--url", "https://scanner.example.com", "--timeout", "45", "GET", "/health"]) == 0
    assert seen["_api_cli"] == ["--api-url", "https://scanner.example.com", "--timeout", "45.0", "GET", "/health"]
    assert cli.main(["evidence", "--url", "https://scanner.example.com", "--timeout", "12", "list"]) == 0
    assert seen["_v2_cli"] == ["--api-url", "https://scanner.example.com", "--timeout", "12.0", "evidence", "list"]
    assert cli.main(["api", "--url", "https://scanner.example.com", "GET", "/health"]) == 0
    assert seen["_api_cli"] == ["--api-url", "https://scanner.example.com", "GET", "/health"]


# Finding: SHAKERSCAN_MCP_TIMEOUT_SECONDS.

class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


class _Opener:
    def __init__(self, body=b"{}", error=None):
        self.body, self.error, self.calls = body, error, []

    def open(self, request, timeout=None):
        self.calls.append((request.full_url, timeout))
        if self.error is not None:
            raise self.error
        return _Response(self.body)


@pytest.mark.parametrize("value", ["abc", "nan", "-5", "0", "inf", "-inf"])
def test_scan_timeout_env_falls_back_to_30_with_a_warning(value, monkeypatch, capsys):
    monkeypatch.setattr(scan_cli, "_WARNED_TIMEOUTS", set())
    monkeypatch.setenv("SHAKERSCAN_MCP_TIMEOUT_SECONDS", value)
    opener = _Opener()
    monkeypatch.setattr(scan_cli, "_opener", lambda: opener)
    assert scan_cli._request_json("http://127.0.0.1:9/scans") == {}
    assert scan_cli._request_json("http://127.0.0.1:9/scans") == {}
    assert [timeout for _, timeout in opener.calls] == [30.0, 30.0]
    err = capsys.readouterr().err
    assert err.count("Warning: ignoring SHAKERSCAN_MCP_TIMEOUT_SECONDS") == 1


def test_scan_timeout_env_is_used_when_positive(monkeypatch, capsys):
    monkeypatch.setenv("SHAKERSCAN_MCP_TIMEOUT_SECONDS", "12.5")
    opener = _Opener()
    monkeypatch.setattr(scan_cli, "_opener", lambda: opener)
    scan_cli._request_json("http://127.0.0.1:9/scans")
    assert opener.calls[0][1] == 12.5
    assert capsys.readouterr().err == ""
    monkeypatch.delenv("SHAKERSCAN_MCP_TIMEOUT_SECONDS")
    assert scan_cli._request_timeout() == 30.0


def test_scan_cli_422_names_the_field(monkeypatch):
    detail = {"detail": [{"loc": ["body", "policy", "active_testing"], "msg": "field required"},
                         {"loc": [], "msg": "bad"}]}
    error = urllib.error.HTTPError("http://127.0.0.1:9/scans", 422, "Unprocessable", email.message.Message(),
                                   io.BytesIO(json.dumps(detail).encode()))
    monkeypatch.setattr(scan_cli, "_opener", lambda: _Opener(error=error))
    with pytest.raises(scan_cli.ScanCliError) as exc:
        scan_cli._request_json("http://127.0.0.1:9/scans", payload={})
    assert "HTTP 422" in str(exc.value)
    assert "policy.active_testing: field required; bad" in str(exc.value)


# Finding: the response cap must not break `scan result` on a large Scan.

def test_scan_result_has_no_response_cap_and_other_reads_point_to_shakerscan_api(monkeypatch, capsys):
    big = json.dumps({"findings": ["x" * (9 * 1024 * 1024)]}).encode()
    monkeypatch.setattr(scan_cli, "_opener", lambda: _Opener(big))
    base = ["--api-url", "http://127.0.0.1:9", "--ui-url", "http://127.0.0.1:9"]
    assert scan_cli.main(["result", "scan-1", "--json", *base]) == 0
    assert len(capsys.readouterr().out) > 9 * 1024 * 1024
    assert scan_cli.main(["status", "scan-1", *base]) == 1
    err = capsys.readouterr().err
    assert "exceeded" in err and "shakerscan api GET /scans/scan-1" in err


# Finding: `scan --json list` / `scan --json status ID` follow, `--execution coverage URL` starts.

def test_scan_json_before_a_follow_verb_still_follows(monkeypatch, capsys):
    urls = []

    def fake(url, **kwargs):
        urls.append(url)
        return {"scans": [], "id": "scan-1", "status": "running"}

    monkeypatch.setattr(scan_cli, "_request_json", fake)
    base = ["--api-url", "http://127.0.0.1:9", "--ui-url", "http://127.0.0.1:9"]
    assert scan_cli.main(["--json", "list", *base]) == 0
    assert scan_cli.main([*base, "--json", "status", "scan-1"]) == 0
    assert urls == ["http://127.0.0.1:9/scans?limit=20", "http://127.0.0.1:9/scans/scan-1"]
    lines = capsys.readouterr().out.splitlines()
    assert json.loads(lines[0]) == {"id": "scan-1", "scans": [], "status": "running"}


def test_scan_flag_value_named_like_a_verb_still_starts_a_scan(monkeypatch, capsys):
    urls = []

    def fake(url, **kwargs):
        urls.append(url)
        raise scan_cli.ScanCliError("stop here")

    monkeypatch.setattr(scan_cli, "_follow", lambda *a: pytest.fail("not a follow command"))
    monkeypatch.setattr(scan_cli, "_request_json", fake)
    base = ["--api-url", "http://127.0.0.1:9", "--ui-url", "http://127.0.0.1:9"]
    assert scan_cli.main(["--json", "--execution", "coverage", "https://example.com", *base]) == 1
    assert urls == ["http://127.0.0.1:9/scan/contracts"]
    captured = capsys.readouterr()
    assert json.loads((captured.out or captured.err).strip())["schema_version"] == scan_cli.ERROR_SCHEMA


def test_scan_list_forwards_updated_after(monkeypatch):
    urls = []
    monkeypatch.setattr(scan_cli, "_request_json", lambda url, **kw: urls.append(url) or {"scans": []})
    base = ["--api-url", "http://127.0.0.1:9", "--ui-url", "http://127.0.0.1:9"]
    assert scan_cli.main(["list", "--updated-after", "2026-12-01T00:00:00Z", *base]) == 0
    assert urls == ["http://127.0.0.1:9/scans?updated_after=2026-12-01T00%3A00%3A00Z&limit=20"]


# Findings: hunt get --no-actions, hunt list --updated-after, seed advisory support detection.

class _FakeHuntClient:
    def __init__(self):
        self.paths = []

    def get(self, path):
        self.paths.append(path)
        return {}


def test_hunt_get_no_actions_and_list_updated_after():
    parser = v2_cli.build_parser()
    client = _FakeHuntClient()
    v2_cli._run_hunt(parser.parse_args(["--api-url", "http://x", "hunt", "get", "h-1", "--no-actions"]), client)
    v2_cli._run_hunt(parser.parse_args(["--api-url", "http://x", "hunt", "get", "h-1"]), client)
    v2_cli._run_hunt(parser.parse_args(
        ["--api-url", "http://x", "hunt", "list", "--updated-after", "2026-12-01T00:00:00Z"]), client)
    assert client.paths == [
        "/hunts/h-1?include_actions=false",
        "/hunts/h-1",
        "/hunts?limit=50&updated_after=2026-12-01T00%3A00%3A00Z",
    ]


def test_updated_after_help_names_the_engine_version(capsys):
    with pytest.raises(SystemExit):
        v2_cli.build_parser().parse_args(["--api-url", "http://x", "hunt", "list", "--help"])
    assert "engine 2.18 or later" in " ".join(capsys.readouterr().out.split())
    with pytest.raises(SystemExit):
        scan_cli._follow_parser(None).parse_args(["--help"])
    assert "engine 2.18 or later" in " ".join(capsys.readouterr().out.split())


def test_seed_advisory_refused_by_an_engine_without_the_section():
    """A 2.17 contract publishes seed_findings but not seed_advisories."""
    args = v2_cli.build_parser().parse_args([
        "--api-url", "http://127.0.0.1:8080", "hunt", "start",
        "--target-id", str(uuid.uuid4()), "--target-kind", "web",
        "--seed-advisory", "CVE-2025-1234",
    ])
    older = {key: value for key, value in _mock_contract().items() if key != "seed_advisories"}
    older["seed_findings"] = {"field": "seed_finding_ids"}
    with pytest.raises(v2_cli.CliError, match="does not support --seed-advisory"):
        v2_cli._hunt_start_payload(args, older)
    current = {**older, "seed_advisories": {"field": "seed_advisory_ids"}}
    assert v2_cli._hunt_start_payload(args, current)["seed_advisory_ids"] == ["CVE-2025-1234"]


# Finding: `scanner.sh model-intake --help` is help, not a failure.

def test_model_intake_help_exits_zero(tmp_path):
    (tmp_path / "scripts").mkdir()
    for name in ("scanner.sh", "scripts/upgrade_safety.sh"):
        (tmp_path / name).write_bytes((Path(ROOT) / name).read_bytes())
    (tmp_path / "VERSION").write_text("9.8.7\n", encoding="utf-8")
    run = lambda *a: subprocess.run(["bash", str(tmp_path / "scanner.sh"), *a], cwd=tmp_path,  # noqa: E731
                                    env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)},
                                    capture_output=True, text=True, timeout=60)
    helped = run("model-intake", "--help")
    assert helped.returncode == 0, helped.stdout + helped.stderr
    assert "standalone product" in helped.stdout + helped.stderr
    assert run("model-intake", "status").returncode == 1
