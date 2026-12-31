"""Native OMP workspace configuration stays private and isolated from unrelated agents."""

import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client" / "src"))

from shakerscan import _workspace, cli  # noqa: E402


def _prepare(workspace, *, omp=True):
    notes = []
    cli.prepare_workspace(
        workspace, "http://127.0.0.1:8080", "operator", "shakerscan", authenticated=False,
        state_directory=workspace.parent / "records", notes=notes, omp_mcp=omp,
    )
    return "\n".join(notes)


@pytest.mark.parametrize("custom_profile", [False, True])
def test_omp_daemon_uses_current_grants_and_clears_them_after_agent_switch(tmp_path, monkeypatch, custom_profile):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.delenv(cli.ENV_CONFIG_DIR, raising=False)
    if custom_profile:
        monkeypatch.setenv(cli.ENV_CONFIG_DIR, str(tmp_path / "cfg"))
    origin = "https://gateway.example.test"
    cli.save_profile(origin, "fixture-current")
    workspace = tmp_path / "workspace"
    launch = {cli.ENV_WORKSPACE: "blue", cli.ENV_HUNT_ALLOW: '["budget.raise:2x"]', cli.ENV_PREAUTH: "pre_fixture"}
    cli.prepare_workspace(
        workspace, origin, "operator", "shakerscan", authenticated=True,
        state_directory=tmp_path / "records", omp_mcp=True, mcp_env=launch,
        remote_servers={"shakerscan-enterprise": origin + "/mcp"},
    )
    path = workspace / ".omp/mcp.json"
    assert "fixture-current" not in path.read_text()
    # A previous daemon can be connected to the same gateway as another user.
    daemon = {**os.environ, **dict.fromkeys((*cli.OSS_MCP_ENV, *cli.LAUNCH_BOUND_ENV), "stale"),
              cli.ENV_URL: "https://old.example.test", cli.ENV_CONFIG_DIR: str(tmp_path / "other")}
    cli.save_profile(origin, "fixture-other", daemon)

    def run_adapter():
        entry = json.loads(path.read_text())["mcpServers"]["shakerscan"]
        # Native OMP drops empty overrides before overlaying a running daemon.
        env = {**daemon, **{k: v for k, v in entry["env"].items() if v}}
        with monkeypatch.context() as patch:
            patch.setattr(os, "environ", env)
            patch.setattr(cli, "load", lambda name: SimpleNamespace(main=lambda: 0))
            assert cli.main(entry["args"]) == 0
        return env

    active = run_adapter()
    assert active[cli.ENV_URL] == origin and active[cli.ENV_TOKEN] == "fixture-current"
    assert all(active[key] == value for key, value in launch.items())
    assert cli.ENV_TENANT not in active
    _prepare(workspace, omp=False)
    assert "shakerscan-enterprise" not in path.read_text() and "pre_fixture" not in path.read_text()
    switched = run_adapter()
    assert switched[cli.ENV_URL] == "http://127.0.0.1:8080"
    assert set(switched).isdisjoint(set(cli.OSS_MCP_ENV) | set(cli.LAUNCH_BOUND_ENV))


@pytest.mark.skipif(os.name == "nt", reason="printed POSIX launch command")
@pytest.mark.parametrize("agent", ["pi", "omp"])
def test_manual_launch_uses_selected_origin_and_discards_stale_ambient_values(tmp_path, monkeypatch, capsys, agent):
    monkeypatch.setattr(os, "environ", dict(os.environ))
    for key in (cli.ENV_WORKSPACE, cli.ENV_TENANT):
        os.environ.pop(key, None)
    monkeypatch.setenv(cli.ENV_CONFIG_DIR, str(tmp_path / "cfg"))
    origin = "https://chosen.example.test"
    cli.save_profile(origin, "fixture-secret", workspace="blue")
    monkeypatch.setattr(cli, "deployment_servers", lambda *args: {})
    executable = tmp_path / agent
    executable.write_text('#!/bin/sh\nprintenv | grep "^SHAKERSCAN_"\n')
    executable.chmod(0o700)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    assert cli.main([agent, "--workspace", str(tmp_path / "a workspace"), "--no-launch"]) == 0
    command = capsys.readouterr().out.split("launch:    ")[-1].strip()
    assert "fixture-secret" not in command
    env = {**os.environ, cli.ENV_URL: "https://old.example.test", cli.ENV_CONFIG_DIR: str(tmp_path / "stale"),
           **dict.fromkeys((*cli.OSS_MCP_ENV, *cli.LAUNCH_BOUND_ENV, cli.ENV_OMP_SESSION), "stale")}
    output = subprocess.check_output(["sh", "-c", command], env=env, text=True)
    assert f"{cli.ENV_URL}={origin}" in output and f"{cli.ENV_WORKSPACE}=blue" in output
    assert f"{cli.ENV_CONFIG_DIR}={tmp_path / 'cfg'}" in output
    assert "stale" not in output and "fixture-secret" not in output


def test_omp_changes_are_detected_without_recording_or_printing_credentials(tmp_path):
    workspace = tmp_path / "workspace"
    _prepare(workspace)
    path = workspace / ".omp" / "mcp.json"
    state = _workspace.state_path(tmp_path / "records", workspace)
    config = json.loads(path.read_text(encoding="utf-8"))
    servers = config["mcpServers"]
    for marker, action in (("fixture-first", "added"), ("fixture-second", "changed")):
        servers["local"] = {"command": "helper", "args": ["--token", marker], "env": {"CUSTOM": marker}}
        servers["remote"] = {"url": f"https://example.test/path?value={marker}", "headers": {"X-Auth": marker}}
        path.write_text(json.dumps(config), encoding="utf-8")
        notes = _prepare(workspace)
        for field in ("local.args[1]", "local.env.CUSTOM", "remote.url", "remote.headers.X-Auth"):
            assert f"{action} .omp/mcp.json.mcpServers.{field}" in notes
        assert marker not in notes
        assert marker not in state.read_text(encoding="utf-8")
        refreshed = json.loads(path.read_text(encoding="utf-8"))["mcpServers"]
        assert all(refreshed[name] == servers[name] for name in ("local", "remote"))
        assert "changed:" not in _prepare(workspace)


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
@pytest.mark.parametrize("safe_calls", [False, True])
def test_omp_config_stays_private_on_creation_and_refresh(tmp_path, monkeypatch, safe_calls):
    monkeypatch.setattr(_workspace, "SAFE_CALLS", safe_calls and _workspace.SAFE_CALLS)
    workspace = tmp_path / "workspace"
    path = workspace / ".omp" / "mcp.json"
    _prepare(workspace)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    path.chmod(0o600)
    _prepare(workspace)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


@pytest.mark.skipif(os.name == "nt", reason="symlinks require extra privileges on Windows")
@pytest.mark.parametrize("link", ["directory", "file", "hardlink"])
def test_unrelated_omp_links_do_not_block_other_launchers(tmp_path, link):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    other = tmp_path / "other"
    other.mkdir()
    outside = other / "mcp.json"
    data = '{"mcpServers":{"unrelated":{"command":"helper"}}}'
    outside.write_text(data, encoding="utf-8")
    native = workspace / ".omp"
    if link == "directory":
        native.symlink_to(other, target_is_directory=True)
    else:
        native.mkdir()
        if link == "file":
            (native / "mcp.json").symlink_to(outside)
        else:
            os.link(outside, native / "mcp.json")
    _prepare(workspace, omp=False)
    record = _workspace.state_path(tmp_path / "records", workspace)
    assert ".omp/mcp.json" not in record.read_text(encoding="utf-8")
    with pytest.raises(cli.ClientError, match="link"):
        _prepare(workspace)
    assert outside.read_text(encoding="utf-8") == data
