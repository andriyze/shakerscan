"""The `shakerscan` client: fixes from the live OpenCode Hunt runs, and `agent --allow`.

* D15: a client installed from ``git+…@<commit>`` reported only the last released version; it
  now carries the version bump and names its source commit.
* D16: ``connect`` saved a token the instance refused, and dropped a token given for http://.
* D18: ``agent --no-launch`` named codex as the launch command when no agent was installed.
* ``agent --allow``: one step-up before any agent process exists (Enterprise); the bounds and the
  gateway's pre-authorization id reach the agent's Hunts; without the gateway's routes, an exact
  error and no agent.

Unit fixtures: the instance is a fake ``ArsenalClient`` or the stub instance; no network.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CLIENT = ROOT / "client"
sys.path.insert(0, str(CLIENT / "src"))
sys.path.insert(0, str(CLIENT))

import hatch_build  # noqa: E402
from shakerscan import __version__, cli  # noqa: E402
from shakerscan._vendored import load  # noqa: E402

SECRET = "secret-token-value"


@pytest.fixture
def clean_environ():
    saved = dict(os.environ)
    for key in (cli.ENV_URL, cli.ENV_TOKEN, cli.ENV_TOKEN_FILE, cli.ENV_ALLOW_REMOTE, cli.ENV_TIMEOUT,
                "SHAKERSCAN_HUNT_ALLOW", "SHAKERSCAN_PREAUTHORIZATION_ID"):
        os.environ.pop(key, None)
    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(saved)


def test_the_client_version_is_bumped_past_the_release_that_lacked_terminal_approval():
    major, minor, _patch = (int(part) for part in __version__.split("."))
    assert (major, minor) >= (0, 8), "0.7.5 had no approve/deny/--allow; D15 asked for a visible bump"


def _git_head(path: Path) -> str | None:
    result = subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"], capture_output=True, text=True, check=False)
    return result.stdout.strip() if result.returncode == 0 and result.stdout.strip() else None


def test_a_built_client_names_the_commit_it_was_built_from(tmp_path, monkeypatch, capsys):
    """D15: `git+…@cec4cadd` and `@732b9c15` both said 0.7.5."""
    head = _git_head(ROOT)
    if head is None:
        # The release candidate runs the suite in the image, whose /src has no .git; the
        # no-checkout behaviour is covered by the next test.
        pytest.skip("needs a git checkout to compare the stamped commit with HEAD")
    plan = hatch_build.plan_build_info("wheel", CLIENT, tmp_path)
    source, target = next(iter(plan.items()))
    assert target == "shakerscan/_build.json"
    commit = json.loads(Path(source).read_text(encoding="utf-8"))["source_commit"]
    assert commit == head
    assert hatch_build.plan_build_info("sdist", CLIENT, tmp_path)[str(tmp_path / "_build.json")] == "src/shakerscan/_build.json"
    # The packaged client reads it back.
    package = tmp_path / "site" / "shakerscan"
    shutil.copytree(CLIENT / "src" / "shakerscan", package, ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copyfile(source, package / "_build.json")
    result = subprocess.run(
        [sys.executable, "-c", "from shakerscan import cli; print(cli.client_version())"],
        env={**os.environ, "PYTHONPATH": str(tmp_path / "site")}, capture_output=True, text=True, timeout=60,
    )
    assert result.stdout.strip() == f"{__version__} (source {commit[:12]})", result.stderr
    # A checkout (no stamp) keeps the plain version.
    assert cli.client_version() == __version__


def test_a_client_built_from_a_source_tree_without_git_carries_no_stamp(tmp_path):
    """A repository tree with no .git (an exported source, the candidate image's /src) stamps
    nothing rather than failing the build or inventing a commit."""
    repo = tmp_path / "repo"
    (repo / "client").mkdir(parents=True)
    (repo / "scripts").mkdir()
    for marker in hatch_build.REPOSITORY_MARKERS:
        (repo / marker).parent.mkdir(parents=True, exist_ok=True)
        (repo / marker).write_text("", encoding="utf-8")
    assert hatch_build.repository_scripts(repo / "client") == repo / "scripts"
    assert _git_head(repo) is None
    out = tmp_path / "out"
    out.mkdir()
    assert hatch_build.plan_build_info("wheel", repo / "client", out) == {}
    assert hatch_build.plan_build_info("sdist", repo / "client", out) == {}
    assert not (out / "_build.json").exists()


def _instance(monkeypatch, tmp_path, *, health):
    monkeypatch.setenv(cli.ENV_CONFIG_DIR, str(tmp_path / "cfg"))
    mcp = load("_mcp")

    class Instance:
        def __init__(self, base_url, *, timeout_seconds, api_token):
            self.api_token = api_token

        def request_json(self, method, path, payload=None):
            return health(self.api_token)

        def list_tools(self):
            return [{"name": "shakerscan_hunt_start"}]

    monkeypatch.setattr(mcp, "ArsenalClient", Instance)
    return mcp


def test_connect_with_a_refused_token_saves_nothing(monkeypatch, tmp_path, capsys, clean_environ):
    """D16: the profile and the 0600 token used to be saved, then every command failed."""
    mcp = load("_mcp")

    def health(token):
        raise mcp.MCPError(-32002, "ShakerScan API returned HTTP 401: sign in", '{"detail":"sign in"}', http_status=401)

    _instance(monkeypatch, tmp_path, health=health)
    monkeypatch.setattr(cli.sys, "stdin", io.StringIO("wrong-token\n"))
    assert cli.main(["connect", "https://scanner.example.com", "--token-stdin"]) == 2
    err = capsys.readouterr().err
    assert "refused this token (HTTP 401)" in err and "Nothing was saved" in err
    assert not (tmp_path / "cfg" / "config.json").exists() and not (tmp_path / "cfg" / "token").exists()


def test_connect_saves_a_token_the_instance_accepts(monkeypatch, tmp_path, capsys, clean_environ):
    _instance(monkeypatch, tmp_path, health=lambda token: {"status": "ok", "token_seen": token == SECRET})
    monkeypatch.setattr(cli.sys, "stdin", io.StringIO(SECRET + "\n"))
    assert cli.main(["connect", "https://scanner.example.com", "--token-stdin"]) == 0
    assert (tmp_path / "cfg" / "token").read_text(encoding="utf-8").strip() == SECRET


def test_connect_refuses_a_token_for_a_plain_http_address(monkeypatch, tmp_path, capsys, clean_environ):
    """D16: `connect http://… --token-stdin` saved a tokenless profile without a word."""
    monkeypatch.setenv(cli.ENV_CONFIG_DIR, str(tmp_path / "cfg"))
    monkeypatch.setattr(cli.sys, "stdin", io.StringIO(SECRET + "\n"))
    assert cli.main(["connect", "http://scanner.example.com", "--token-stdin"]) == 2
    err = capsys.readouterr().err
    assert "never sent over plain http" in err and "shakerscan connect https://scanner.example.com" in err
    assert not (tmp_path / "cfg" / "config.json").exists()
    assert SECRET not in err


def test_agent_no_launch_does_not_suggest_an_agent_that_is_not_installed(monkeypatch, tmp_path, capsys, clean_environ):
    """D18: with nothing on the PATH it printed `launch: cd … && codex`."""
    monkeypatch.setenv(cli.ENV_CONFIG_DIR, str(tmp_path / "cfg"))
    cli.save_profile("https://scanner.example.com", SECRET)
    monkeypatch.setattr(cli.shutil, "which", lambda name: None)
    assert cli.main(["agent", "--workspace", str(tmp_path / "ws"), "--no-launch"]) == 0
    out = capsys.readouterr().out
    assert "&& codex" not in out
    assert "no supported agent is on this PATH" in out and "Codex, Claude Code, OpenCode, Pi, OMP or Antigravity (agy)" in out
    # Naming one that is missing still prepares it, with a note.
    assert cli.main(["agent", "opencode", "--workspace", str(tmp_path / "ws"), "--no-launch"]) == 0
    out = capsys.readouterr().out
    assert "&& opencode" in out and "opencode is not on this PATH yet" in out


def test_opencode_workspaces_load_the_bootstrap_router(monkeypatch, tmp_path, capsys, clean_environ):
    monkeypatch.setenv(cli.ENV_CONFIG_DIR, str(tmp_path / "cfg"))
    cli.save_profile("https://scanner.example.com", SECRET)
    assert cli.main(["agent", "opencode", "--workspace", str(tmp_path / "ws"), "--no-launch"]) == 0
    config = json.loads((tmp_path / "ws" / "opencode.json").read_text(encoding="utf-8"))
    assert config["instructions"] == ["skills/opencode-bootstrap.md", "skills/hunt/SKILL.md"]
    assert (tmp_path / "ws" / "skills" / "opencode-bootstrap.md").is_file()
    assert (tmp_path / "ws" / "skills" / "hunt" / "SKILL.md").is_file()
    env = config["mcp"]["shakerscan"].get("environment") or {}
    assert not env.get("SHAKERSCAN_HUNT_ALLOW") and not env.get("SHAKERSCAN_PREAUTHORIZATION_ID"), (
        "no launch bounds without --allow"
    )
    assert env.get("SHAKERSCAN_MCP_EXPLICIT_START") == "1"


class _Terminal:
    """The person's terminal, answered by the test (a labelled double for the pty)."""

    def __init__(self, *lines):
        self.lines = list(lines)
        self.said = []

    def require(self, what="it", *, person_runs=None, **_):
        return None

    def say(self, text=""):
        self.said.append(text)

    def line(self, prompt):
        return self.lines.pop(0)

    def secret(self, prompt):
        self.said.append(prompt)
        return self.lines.pop(0)


def _launch(monkeypatch, tmp_path, *, gateway, terminal=True):
    from tests.hunt_permission_stub import TOTP

    monkeypatch.setenv(cli.ENV_CONFIG_DIR, str(tmp_path / "cfg"))
    cli.save_profile("https://scanner.example.com", SECRET)
    v2 = load("_v2_cli")
    approval = v2._approval()
    sent = []

    def send(method, path, payload=None, headers=None):
        sent.append((method, path, payload))
        if method == "GET" and path == approval.ME_PATH:
            # How every Enterprise gateway describes itself to a token; one with the terminal
            # approval that names the approver reports person_decision_proof.
            return 200, ({"user": {"auth": "token"}} if gateway == "pre-g1"
                         else {"person_decision_proof": gateway == "g1-switch"})
        if gateway == "pre-g1":
            return 403, "operator tokens cannot use POST /_enterprise/approvals/begin"
        if path.endswith("/begin"):
            # No account named: the person the connection's token acts for (a gateway that names the person).
            account = payload["account"] or "alice"
            document = approval.set_document(payload["purpose"], account, payload["origin"], payload)
            return 200, {"schema_version": "shakerscan-approval-challenge/v1", "approval_id": "apv_1",
                         "set_digest": approval.set_digest(document), "methods": ["totp"], "account": account}
        assert payload["proof"] == {"method": "totp", "code": TOTP}
        return 200, {"schema_version": "shakerscan-approval-result/v1", "decided_by": "alice",
                     "preauthorization": {"id": "pre_0042", "allow": ["budget.raise:2x"], "expires_at": "later"}}

    monkeypatch.setattr(v2, "_approval_send", lambda client: send)
    if terminal:
        monkeypatch.setattr(approval, "Terminal", lambda *a, **k: _Terminal(TOTP))
    launched = {}
    monkeypatch.setattr(cli.shutil, "which", lambda name: f"/usr/bin/{name}" if name == "opencode" else None)
    monkeypatch.setattr(cli.os, "chdir", lambda path: None)
    monkeypatch.setattr(cli.os, "execvpe", lambda file, argv, env: launched.update(file=file, env=env))
    return sent, launched


def test_agent_allow_steps_up_once_before_the_agent_starts(monkeypatch, tmp_path, capsys, clean_environ):
    sent, launched = _launch(monkeypatch, tmp_path, gateway="g1")
    workspace = tmp_path / "ws"
    assert cli.main(["agent", "opencode", "--workspace", str(workspace), "--allow", "budget.raise:2x"]) == 0
    assert [path for method, path, _ in sent if method == "POST"] == [
        "/_enterprise/approvals/begin", "/_enterprise/approvals/finish"
    ]
    begin = next(payload for method, path, payload in sent if path == "/_enterprise/approvals/begin")
    assert begin["purpose"] == "preauthorization"
    assert begin["preauthorization"] == {"allow": ["budget.raise:2x"], "use": "agent_launch"}
    env = launched["env"]
    assert json.loads(env["SHAKERSCAN_HUNT_ALLOW"]) == ["budget.raise:2x"]
    assert env["SHAKERSCAN_PREAUTHORIZATION_ID"] == "pre_0042"
    registration = json.loads((workspace / "opencode.json").read_text(encoding="utf-8"))["mcp"]["shakerscan"]
    assert registration["environment"]["SHAKERSCAN_PREAUTHORIZATION_ID"] == "pre_0042"
    assert "pre-authorization pre_0042" in capsys.readouterr().out


def test_agent_allow_against_a_gateway_without_g1_starts_no_agent(monkeypatch, tmp_path, capsys, clean_environ):
    sent, launched = _launch(monkeypatch, tmp_path, gateway="pre-g1")
    assert cli.main(["agent", "opencode", "--workspace", str(tmp_path / "ws"), "--allow", "budget.raise:2x"]) == 2
    err = capsys.readouterr().err
    assert "has no terminal approval yet" in err and "No agent was started" in err
    assert launched == {}


def test_agent_allow_without_a_terminal_to_ask_on_exits_3_and_asks_nothing(monkeypatch, tmp_path, capsys,
                                                                          clean_environ):
    """`agent --allow` asks the person as approve does. Without a terminal for its input (an
    agent's tool call): refused with exit 3 before the gateway is asked anything, and no agent is
    started."""
    import types

    sent, launched = _launch(monkeypatch, tmp_path, gateway="g1", terminal=False)
    monkeypatch.delenv("SHAKERSCAN_AGENT_NAME", raising=False)
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(isatty=lambda: False, readline=lambda: ""))
    captured = io.StringIO()
    monkeypatch.setattr(sys, "stdout", captured)
    code = cli.main(["agent", "opencode", "--workspace", str(tmp_path / "ws"), "--allow", "budget.raise:2x"])
    assert code == 3
    assert sent == [] and launched == {}
    assert "interactive terminal" in capsys.readouterr().err
    assert captured.getvalue() == "", "no prompt went to the captured output"


def test_agent_allow_with_its_output_captured_under_the_switch_asks_no_touch(monkeypatch, tmp_path, capsys,
                                                                            clean_environ):
    """A terminal for input only (a harness that captures the command's output): where the
    gateway's administrator requires a touch, refused with exit 3 once the gateway's description
    is read, nothing begun, no key asked, no agent started. With the switch off it is asked as
    client 0.11.1 asked (the process tests run that)."""
    import types

    sent, launched = _launch(monkeypatch, tmp_path, gateway="g1-switch", terminal=False)
    monkeypatch.delenv("SHAKERSCAN_AGENT_NAME", raising=False)
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(isatty=lambda: True, readline=lambda: ""))
    captured = io.StringIO()
    monkeypatch.setattr(sys, "stdout", captured)
    code = cli.main(["agent", "opencode", "--workspace", str(tmp_path / "ws"), "--allow", "budget.raise:2x"])
    assert code == 3
    assert [(method, path) for method, path, _ in sent] == [("GET", "/_enterprise/me")] and launched == {}
    err = capsys.readouterr().err
    assert "only when the command's output is your terminal too" in err and "No agent was started" in err
    assert captured.getvalue() == "", "no prompt went to the captured output"


def test_agent_allow_on_an_open_source_engine_needs_no_step_up(monkeypatch, tmp_path, capsys, clean_environ):
    monkeypatch.setenv(cli.ENV_CONFIG_DIR, str(tmp_path / "cfg"))
    assert cli.main(["agent", "opencode", "--url", "http://192.168.1.50:8080", "--workspace", str(tmp_path / "ws"),
                     "--no-launch", "--allow", "capability:state-changing"]) == 0
    out = capsys.readouterr().out
    assert "SHAKERSCAN_HUNT_ALLOW='[\"capability:state-changing\"]'" in out
    assert cli.main(["agent", "opencode", "--url", "http://192.168.1.50:8080", "--no-launch", "--allow", "nonsense"]) == 2
    assert "--allow takes <kind>:<value>" in capsys.readouterr().err


def test_approve_and_deny_are_client_commands_forwarded_with_the_connection(monkeypatch, tmp_path, clean_environ):
    monkeypatch.setenv(cli.ENV_CONFIG_DIR, str(tmp_path / "cfg"))
    cli.save_profile("https://scanner.example.com", SECRET)
    seen = {}
    v2 = load("_v2_cli")
    monkeypatch.setattr(v2, "main", lambda argv: seen.setdefault("argv", argv) and 0)
    assert "approve" in cli.CLIENT_COMMANDS and "deny" in cli.CLIENT_COMMANDS
    assert cli.main(["approve", "req-1", "--hunt", "h-1", "--timeout", "30"]) == 0
    assert seen["argv"] == ["--api-url", "https://scanner.example.com", "--timeout", "30.0", "approve", "req-1", "--hunt", "h-1"]


def test_agent_shortcuts_omp_agy_and_launch_bound_cleanup(monkeypatch, tmp_path, capsys, clean_environ):
    monkeypatch.setenv(cli.ENV_CONFIG_DIR, str(tmp_path / "cfg"))
    cli.save_profile("https://scanner.example.com", SECRET)
    ws = tmp_path / "ws"
    # Direct shortcut `shakerscan opencode` works identically to `shakerscan agent opencode`.
    assert cli.main(["opencode", "--workspace", str(ws), "--no-launch"]) == 0
    assert "&& opencode" in capsys.readouterr().out
    # `shakerscan omp` writes native .omp/mcp.json (highest OMP precedence) and passes canonical skills via --skill.
    (ws / ".omp").mkdir(parents=True, exist_ok=True)
    (ws / ".omp" / "mcp.json").write_text('{"mcpServers": {"other": {"command": "other-mcp"}}}\n', encoding="utf-8")
    assert cli.main(["omp", "--workspace", str(ws), "--no-launch"]) == 0
    omp_out = capsys.readouterr().out
    assert "&& omp " in omp_out and "--skill skills/hunt" in omp_out and ".omp/mcp.json" in omp_out
    omp_cfg = json.loads((ws / ".omp" / "mcp.json").read_text(encoding="utf-8"))
    assert omp_cfg["mcpServers"]["other"] == {"command": "other-mcp"}
    assert omp_cfg["mcpServers"]["shakerscan"]["type"] == "stdio"
    assert omp_cfg["mcpServers"]["shakerscan"]["args"] == ["mcp"]
    assert omp_cfg["mcpServers"]["shakerscan"]["env"]["SHAKERSCAN_MCP_EXPLICIT_START"] == "1"
    # `shakerscan agy` preserves pre-existing user-owned skills under .agents/skills/.
    custom = ws / ".agents" / "skills" / "hunt" / "SKILL.md"
    custom.parent.mkdir(parents=True, exist_ok=True)
    custom.write_text("# My custom hunt skill\n", encoding="utf-8")
    assert cli.main(["agy", "--workspace", str(ws), "--no-launch"]) == 0
    agy_out = capsys.readouterr().out
    assert "&& agy" in agy_out and "preserved" in agy_out
    assert custom.read_text(encoding="utf-8") == "# My custom hunt skill\n"
    assert (ws / ".agents" / "skills" / "shakerscan" / "SKILL.md").is_file()
    # Inherited Hunt launch bounds are stripped unless granted by the current launch.
    env = cli.agent_environment(
        "https://scanner.example.com",
        str(tmp_path / "cfg" / "token"),
        "opencode",
        environ={
            "HOME": "/h",
            cli.ENV_HUNT_ALLOW: '["budget.raise:2x"]',
            cli.ENV_PREAUTH: "pre_stale",
        },
    )
    assert cli.ENV_HUNT_ALLOW not in env and cli.ENV_PREAUTH not in env
