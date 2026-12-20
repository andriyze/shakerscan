"""Tests for Enterprise workspace (multi-tenancy) support across CLI, MCP, and client config,
plus ironclad verification that OSS workflows never send X-ShakerScan-Tenant."""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLIENT_SRC = ROOT / "client" / "src"
if str(CLIENT_SRC) not in sys.path:
    sys.path.insert(0, str(CLIENT_SRC))

from scripts import api_cli, shakerscan_mcp, v2_cli  # noqa: E402
from shakerscan import cli as client_cli  # noqa: E402


def test_oss_never_sends_tenant_header_even_if_env_var_is_set(monkeypatch):
    monkeypatch.setenv("SHAKERSCAN_WORKSPACE", "acme")
    # 1. api_cli without token (OSS)
    req = api_cli.build_request("GET", "/health", None, api_url="http://127.0.0.1:8080", token=None)
    assert req.get_header("X-shakerscan-tenant") is None
    # 2. v2_cli without token (OSS)
    v2c = v2_cli.ApiClient("http://127.0.0.1:8080", api_token=None)
    assert v2c.workspace is None
    assert "X-ShakerScan-Tenant" not in v2c._auth_headers()
    # 3. MCP ArsenalClient without token (OSS)
    mc = shakerscan_mcp.ArsenalClient("http://127.0.0.1:8080", api_token=None)
    assert mc.workspace is None
    # 4. client connection_environment against OSS strips workspace
    env = client_cli.connection_environment("http://127.0.0.1:8080", None, None, environ={"SHAKERSCAN_WORKSPACE": "acme"})
    assert client_cli.ENV_WORKSPACE not in env
    # 5. agent_environment without token_file (OSS) pops SHAKERSCAN_WORKSPACE
    aenv = client_cli.agent_environment("http://127.0.0.1:8080", None, "opencode", environ={"SHAKERSCAN_WORKSPACE": "acme"})
    assert client_cli.ENV_WORKSPACE not in aenv


def test_enterprise_sends_tenant_header_only_when_workspace_selected(monkeypatch):
    monkeypatch.delenv("SHAKERSCAN_WORKSPACE", raising=False)
    monkeypatch.delenv("SHAKERSCAN_TENANT", raising=False)

    # Default Enterprise (no workspace chosen): NO header sent -> lands in default gateway behavior.
    req_default = api_cli.build_request("GET", "/targets", None, api_url="https://ent.example", token="sse_tok")
    assert req_default.get_header("X-shakerscan-tenant") is None

    # Explicit workspace flag on api_cli
    req_ws = api_cli.build_request(
        "GET", "/targets", None, api_url="https://ent.example", token="sse_tok", workspace="acme-corp"
    )
    assert req_ws.get_header("X-shakerscan-tenant") == "acme-corp"

    # SHAKERSCAN_WORKSPACE env var on v2_cli and ArsenalClient
    monkeypatch.setenv("SHAKERSCAN_WORKSPACE", "acme-corp")
    v2c = v2_cli.ApiClient("https://ent.example", api_token="sse_tok")
    assert v2c._auth_headers()["X-ShakerScan-Tenant"] == "acme-corp"
    mc = shakerscan_mcp.ArsenalClient("https://ent.example", api_token="sse_tok")
    assert mc.workspace == "acme-corp"

    # agent_environment forwards SHAKERSCAN_WORKSPACE when authenticated
    aenv = client_cli.agent_environment("https://ent.example", "/tmp/tok", "opencode", tenant="acme-corp")
    assert aenv[client_cli.ENV_WORKSPACE] == "acme-corp"


def test_save_profile_and_connection_environment_workspace_roundtrip(tmp_path, monkeypatch):
    cfg = tmp_path / "cfg"
    monkeypatch.setenv("SHAKERSCAN_CONFIG_DIR", str(cfg))
    for key in (
        client_cli.ENV_URL,
        client_cli.ENV_TOKEN,
        client_cli.ENV_TOKEN_FILE,
        client_cli.ENV_WORKSPACE,
        client_cli.ENV_TENANT,
    ):
        monkeypatch.delenv(key, raising=False)

    # Saving Enterprise profile with pinned workspace writes workspace into config.json
    client_cli.save_profile("https://ent.example", "sse_secret", workspace="acme")
    saved = client_cli.profile()
    assert saved["url"] == "https://ent.example"
    assert saved["workspace"] == "acme"

    # Same origin inherits saved workspace; explicit --workspace overrides it
    env_saved = client_cli.connection_environment(None, None, None)
    assert env_saved[client_cli.ENV_WORKSPACE] == "acme"
    env_over = client_cli.connection_environment(None, None, None, workspace="globex")
    assert env_over[client_cli.ENV_WORKSPACE] == "globex"

    # Switching --url to local OSS never leaks the saved Enterprise workspace or token
    env_oss = client_cli.connection_environment("http://127.0.0.1:8080", None, None)
    assert client_cli.ENV_TOKEN not in env_oss
    assert client_cli.ENV_WORKSPACE not in env_oss

    # Clearing workspace removes it from config.json
    client_cli.save_profile_workspace(None)
    assert "workspace" not in client_cli.profile()

    # Saving OSS profile (token=None) never writes workspace
    client_cli.save_profile("http://127.0.0.1:8080", None, workspace="acme")
    assert "workspace" not in client_cli.profile()


def test_workspaces_cli_list_use_clear_and_oss_fallback(tmp_path, monkeypatch, capsys):
    cfg = tmp_path / "cfg"
    monkeypatch.setenv("SHAKERSCAN_CONFIG_DIR", str(cfg))
    for key in (
        client_cli.ENV_URL,
        client_cli.ENV_TOKEN,
        client_cli.ENV_TOKEN_FILE,
        client_cli.ENV_WORKSPACE,
        client_cli.ENV_TENANT,
    ):
        monkeypatch.delenv(key, raising=False)

    # 1. OSS mode (no token) prints clean message and returns 0
    try:
        client_cli.save_profile("http://127.0.0.1:8080", None)
        rc = client_cli.main(["workspaces"])
        assert rc == 0
        assert "Open-source engine" in capsys.readouterr().out

        # 2. Enterprise mode: mock ArsenalClient.request_json for /_enterprise/tenants
        os.environ.pop("SHAKERSCAN_API_URL", None)
        os.environ.pop("SHAKERSCAN_API_TOKEN", None)
        client_cli.save_profile("https://ent.example", "sse_tok")

        class FakeClient:
            def __init__(self, base_url, *, timeout_seconds=20.0, api_token=None, workspace=None):
                self.workspace = workspace or ""

            def request_json(self, method, path, payload=None):
                assert path == "/_enterprise/tenants"
                return {
                    "active_tenant": {"id": "default", "slug": "default", "name": "Default Workspace", "role": "admin"},
                    "tenants": [
                        {"id": "default", "slug": "default", "name": "Default Workspace", "role": "admin"},
                        {"id": "tnt_1111111111111111", "slug": "acme", "name": "Acme Corp", "role": "operator"},
                    ],
                }

        mcp_mod = client_cli.load("_mcp")
        monkeypatch.setattr(mcp_mod, "ArsenalClient", FakeClient)

        assert client_cli.main(["workspaces", "list"]) == 0
        out = capsys.readouterr().out
        assert "acme" in out and "Acme Corp" in out

        assert client_cli.main(["workspaces", "use", "acme"]) == 0
        assert client_cli.profile()["workspace"] == "acme"
        assert "Acme Corp" in capsys.readouterr().out

        # Refuses unknown workspace
        assert client_cli.main(["workspaces", "use", "nope"]) != 0
        assert "not accessible" in capsys.readouterr().err

        # Clear removes workspace cleanly
        assert client_cli.main(["workspaces", "clear"]) == 0
        assert "workspace" not in client_cli.profile()
        capsys.readouterr()

        # Forwarding commands split --workspace cleanly before subcommand args
        own, fwd = client_cli.split_connection_options(["--workspace", "acme", "GET", "/targets"])
        assert own == ["--workspace", "acme"] and fwd == ["GET", "/targets"]
    finally:
        for k in ("SHAKERSCAN_API_URL", "SHAKERSCAN_API_TOKEN", "SHAKERSCAN_WORKSPACE", "SHAKERSCAN_TENANT", "SHAKERSCAN_MCP_ALLOW_REMOTE_API"):
            os.environ.pop(k, None)
