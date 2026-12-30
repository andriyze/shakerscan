"""Regression tests for the v2.24.4..main audit fixes."""
from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
CLIENT_SRC = str(REPO_ROOT / "client" / "src")
if CLIENT_SRC not in sys.path:
    sys.path.insert(0, CLIENT_SRC)


def test_bulk_archive_confirm_ignores_mismatched_stale_preview():
    from scripts import mcp_agent_tools as tools

    t1 = str(uuid.uuid4())
    t2 = str(uuid.uuid4())

    class FakeClient:
        api_token = None
        base_url = "http://127.0.0.1:8080"

        def __init__(self) -> None:
            self.calls: list[tuple[str, str, Any]] = []

        def request_json(self, method: str, path: str, body: Any = None) -> dict[str, Any]:
            self.calls.append((method, path, body))
            if path == "/targets/archive/bulk/preview":
                ids = body.get("target_ids") or ([t1] if body.get("root_domain") == "old.example" else [t2])
                return {"would_archive_count": len(ids), "affected_target_ids": ids, "targets": [{"id": i} for i in ids]}
            if path == "/targets/archive/bulk":
                return {"archived": body["target_ids"]}
            raise AssertionError(f"Unexpected call: {method} {path}")

    client = FakeClient()
    # 1. Preview old.example (declined by operator).
    preview1 = tools._target_archive_bulk(client, {"root_domain": "old.example"})
    assert preview1["status"] == "person_decision_required"
    assert preview1["affected_target_ids"] == [t1]

    # 2. Confirm a DIFFERENT selector -> must NOT pop t1; must return a fresh preview for t2.
    mismatched = tools._target_archive_bulk(client, {"target_ids": [t2], "confirm": True})
    assert mismatched["status"] == "person_decision_required"
    assert mismatched["affected_target_ids"] == [t2]
    assert not any(path == "/targets/archive/bulk" for _, path, _ in client.calls)

    # 3. Confirm with matching selector -> executes on t2 only.
    executed = tools._target_archive_bulk(client, {"target_ids": [t2], "confirm": True})
    assert executed == {"archived": [t2]}


def test_finding_triage_does_not_fallback_to_patch_on_409():
    from scripts import mcp_agent_tools as tools, shakerscan_mcp as mcp

    fid = str(uuid.uuid4())
    tid = str(uuid.uuid4())

    class FakeClient(mcp.ArsenalClient):
        def __init__(self) -> None:
            super().__init__("http://127.0.0.1:8080")
            self.calls: list[tuple[str, str]] = []

        def request_json(self, method: str, path: str, body: Any = None) -> dict[str, Any]:
            self.calls.append((method, path))
            if method == "GET" and path == f"/findings/{fid}":
                return {"id": fid, "target_id": tid, "status": "false_positive"}
            if method == "POST" and path.endswith("/dismiss"):
                raise mcp.MCPError(-32002, "already dismissed", http_status=409)
            raise AssertionError(f"Unexpected fallback call: {method} {path}")

    client = FakeClient()
    with pytest.raises(mcp.MCPError) as exc_info:
        tools._finding_triage(client, {"finding_id": fid, "verdict": "false_positive"})
    assert exc_info.value.http_status == 409
    assert not any(method == "PATCH" for method, _ in client.calls)


def test_delete_target_authorization_not_exempt_under_automatic_target_auth(monkeypatch):
    from scripts import api_cli

    api_cli._SERVER_POLICY_CACHE.clear()
    monkeypatch.setattr(
        api_cli,
        "call",
        lambda req, timeout=5.0, headers_out=None: (
            200,
            json.dumps({"agent_guardrail_mode": "balanced", "target_authorization": "automatic"}),
        ),
    )
    tid = str(uuid.uuid4())
    grant_req = api_cli.build_request(
        "POST", f"/targets/{tid}/authorization", '{"approved_by":"ops"}',
        api_url="https://ent.example", token="tok",
    )
    revoke_req = api_cli.build_request(
        "DELETE", f"/targets/{tid}/authorization", None,
        api_url="https://ent.example", token="tok",
    )
    env = {"SHAKERSCAN_AGENT_NAME": "codex"}
    assert api_cli.agent_refusal(grant_req, f"/targets/{tid}/authorization", "https://ent.example", environ=env, token="tok") is None
    assert api_cli.agent_refusal(revoke_req, f"/targets/{tid}/authorization", "https://ent.example", environ=env, token="tok") is not None


def test_api_cli_guardrail_policy_isolated_per_workspace(monkeypatch):
    from scripts import api_cli

    api_cli._SERVER_POLICY_CACHE.clear()
    seen_workspaces: list[str | None] = []

    def fake_call(req, timeout=5.0, headers_out=None):
        ws = dict(req.header_items()).get("X-shakerscan-tenant")
        seen_workspaces.append(ws)
        if ws == "prod":
            return 200, json.dumps({"person_decision_proof": True, "target_authorization": "automatic"})
        return 200, json.dumps({"agent_guardrail_mode": "unrestricted", "target_authorization": "automatic"})

    monkeypatch.setattr(api_cli, "call", fake_call)
    tid = str(uuid.uuid4())
    dev_req = api_cli.build_request("POST", f"/targets/{tid}/authorization", '{"approved_by":"a"}',
                                    api_url="https://ent.example", token="tok", workspace="dev")
    prod_req = api_cli.build_request("POST", f"/targets/{tid}/authorization", '{"approved_by":"a"}',
                                     api_url="https://ent.example", token="tok", workspace="prod")
    env = {"SHAKERSCAN_AGENT_NAME": "codex"}
    assert api_cli.agent_refusal(dev_req, f"/targets/{tid}/authorization", "https://ent.example", environ=env, token="tok", workspace="dev") is None
    # prod has person_decision_proof=True -> forces strict + manual target authorization.
    assert api_cli.agent_refusal(prod_req, f"/targets/{tid}/authorization", "https://ent.example", environ=env, token="tok", workspace="prod") is not None
    assert seen_workspaces == ["dev", "prod"]


def test_scan_cli_sends_workspace_header_and_validates(monkeypatch):
    from scripts import scan_cli

    captured: list[dict[str, str]] = []

    class FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, n=None):
            return b'{"ok":true}'

    class FakeOpener:
        def open(self, req, timeout=None):
            captured.append(dict(req.header_items()))
            return FakeResp()

    monkeypatch.setenv("SHAKERSCAN_API_TOKEN", "secret-token")
    monkeypatch.setenv("SHAKERSCAN_WORKSPACE", "acme-prod")
    monkeypatch.setattr(scan_cli, "_opener", lambda: FakeOpener())
    out = scan_cli._request_json("https://ent.example/scans")
    assert out == {"ok": True}
    assert captured[0].get("X-shakerscan-tenant") == "acme-prod"

    monkeypatch.setenv("SHAKERSCAN_WORKSPACE", "bad\r\nheader")
    with pytest.raises(scan_cli.ScanCliError):
        scan_cli._request_json("https://ent.example/scans")


def test_mcp_install_clears_enterprise_env_for_saved_https_oss(tmp_path):
    from shakerscan import _mcp_install, cli

    env = {"SHAKERSCAN_CONFIG_DIR": str(tmp_path / "cfg")}
    cli.save_profile("https://oss.internal.local", None, environ=env)
    server = _mcp_install.Server(
        command="shakerscan",
        args=("mcp", "--url", "https://oss.internal.local"),
    )
    target = _mcp_install.Target(
        client="opencode", scope="user", form="opencode",
        path=tmp_path / "opencode.json",
    )
    plan = _mcp_install.plan_install(target, server, environ=env)
    wanted_env = plan.wanted["environment"]
    for key in cli.OSS_MCP_ENV:
        assert wanted_env.get(key) == ""


def test_mcp_events_early_cancel_before_stream_start_and_terminal_sweep_without_discovery():
    from scripts import mcp_events, shakerscan_mcp as mcp

    hunt_id = str(uuid.uuid4())
    calls: list[str] = []

    class FakeClient:
        def request_json(self, method: str, path: str, body: Any = None) -> dict[str, Any]:
            calls.append(path)
            if path.endswith("/coverage"):
                return {"pairs_open": 0}
            return {"id": hunt_id, "status": "cancelled", "target_kind": "web", "in_flight_actions": []}

    mgr = mcp_events.EventManager(FakeClient(), error_type=mcp.MCPError, poll_interval_seconds=0.05)
    # 1. Start-vs-cancel race: prepare_stream -> cancel -> stream returns None with zero upstream calls.
    mgr.prepare_stream("race-1")
    assert mgr.cancel("race-1") is True
    sent: list[dict[str, Any]] = []
    assert mgr.stream("race-1", {"name": "hunt.sweep_completed", "arguments": {"hunt_id": hunt_id}}, sent.append) is None
    assert sent == [] and calls == []

    # 2. Terminal Hunt without discovery in /coverage settles instead of hanging.
    batch = mgr._collect_sweep_completed(hunt_id)
    assert batch.done is True and len(batch.events) == 1
    assert batch.events[0][1]["status"] == "cancelled"


def test_nmap_os_cpe_not_cross_matched_and_version_span_stays_unknown():
    from api.capabilities.network import ServiceFingerprintAdapter
    from api.exposure import service_components, service_intel, service_inventory
    from scanner.scanner_tools import device_advisories

    xml = """<?xml version="1.0"?>
    <nmaprun>
      <host><address addr="10.0.0.5" addrtype="ipv4"/>
        <ports><port protocol="tcp" portid="22">
          <state state="open" reason="syn-ack"/>
          <service name="ssh" product="OpenSSH" version="7.4" method="probed" conf="10">
            <cpe>cpe:/a:openbsd:openssh:7.4</cpe>
            <cpe>cpe:/o:fortinet:fortios</cpe>
          </service>
        </port></ports>
      </host>
      <runstats><finished exit="success"/></runstats>
    </nmaprun>"""
    parsed = ServiceFingerprintAdapter().parse(xml)
    svc_obs = [o for o in parsed.observations if o["kind"] == "service"][0]
    assert svc_obs["cpe"] == ["cpe:/a:openbsd:openssh:7.4"]

    # Historical row carrying both CPEs also drops the OS CPE in service_components.
    comp = service_components.network_component({
        "product": "OpenSSH", "version": "7.4",
        "cpe": ["cpe:/a:openbsd:openssh:7.4", "cpe:/o:fortinet:fortios"],
    })
    assert comp is not None and comp["cpes"] == ["cpe:/a:openbsd:openssh:7.4"]

    # Version span in match_advisories does not refill version from CPE.
    pg_records = [{
        "advisory_id": "CVE-2017-7548",
        "cpe": "cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*",
        "product": "postgresql",
        "version_start_including": "9.2.0",
        "version_end_excluding": "9.6.4",
        "severity": "high",
    }]
    span_matches = device_advisories.match_advisories(
        pg_records,
        cpe="cpe:/a:postgresql:postgresql:9.6.0",
        product="PostgreSQL DB",
        version="9.6.0 or later",
    )
    assert span_matches and span_matches[0]["version_evaluation"] == "unknown"
    assert span_matches[0]["match_type"] == "exact_cpe_version_unknown"

    # MariaDB -MariaDB suffix matches boundary version_end_including cleanly.
    maria_records = [{
        "advisory_id": "CVE-2026-3494",
        "cpe": "cpe:2.3:a:mariadb:mariadb:*:*:*:*:*:*:*:*",
        "product": "mariadb",
        "version_end_including": "10.6.24",
        "severity": "high",
    }]
    maria_matches = device_advisories.match_advisories(
        maria_records,
        cpe="cpe:2.3:a:mariadb:mariadb:10.6.24:*:*:*:*:*:*:*",
        product="MariaDB",
        version="10.6.24-MariaDB",
    )
    assert maria_matches and maria_matches[0]["version_evaluation"] == "affected"

    # Retired Nmap CPE expands directly in device_advisories.match_advisories.
    redis_records = [{
        "advisory_id": "CVE-2022-24735",
        "cpe": "cpe:2.3:a:redis:redis:*:*:*:*:*:*:*:*",
        "product": "redis",
        "version_end_excluding": "6.2.7",
        "severity": "high",
    }]
    redis_matches = device_advisories.match_advisories(
        redis_records,
        cpe="cpe:/a:redislabs:redis:6.2.6",
        product="Redis key-value store",
        version="6.2.6",
    )
    assert redis_matches and redis_matches[0]["match_type"] == "exact_cpe_version_range"

    # PostgreSQL DB vs PostgreSQL is not a product conflict.
    assert service_inventory._product_name("PostgreSQL DB") == service_inventory._product_name("PostgreSQL")
    assert service_inventory._product_name("Microsoft ftpd") == service_inventory._product_name("Microsoft FTP Service")

    # Pre-release order: dev < alpha < beta < pre < rc < release.
    assert device_advisories.compare_versions("1.0.0-dev1", "1.0.0-alpha1") < 0
    assert device_advisories.compare_versions("1.0.0-alpha1", "1.0.0-beta1") < 0
    assert device_advisories.compare_versions("1.0.0-rc1", "1.0.0") < 0

    # Native protocol adapter on method="table" port is preserved (not wiped to port_hint).
    obs = service_inventory.normalized_observation({
        "kind": "device_service",
        "address": "10.0.0.5",
        "transport": "tcp",
        "port": 6379,
        "state": "open",
        "detection_method": "table",
        "identity_basis": "protocol_adapter",
        "service_name": "redis",
        "product": "Redis",
        "version": "7.0.11",
        "field_sources": {"state": "nmap", "service_name": "native_protocol_adapters", "product": "native_protocol_adapters", "version": "native_protocol_adapters"},
    })
    assert obs is not None
    assert obs["identity_basis"] == "network_fingerprint"
    assert obs["product"] == "Redis" and obs["version"] == "7.0.11"
    assert len(obs["components"]) == 1


def test_hunt_activity_action_id_scopes_feeds_and_cursor():
    from api.hunt import activity

    now = datetime.now(timezone.utc)
    aid1 = uuid.uuid4()
    aid2 = uuid.uuid4()
    scoped_cursor = activity.encode_cursor(now, [], action_id=aid1)

    # Matching action_id succeeds.
    assert activity.parse_filters({"after": scoped_cursor, "action_id": str(aid1)})[2] == aid1
    # Reusing scoped cursor without action_id or with a different action_id fails with ActivityQueryError.
    with pytest.raises(activity.ActivityQueryError):
        activity.parse_filters({"after": scoped_cursor})
    with pytest.raises(activity.ActivityQueryError):
        activity.parse_filters({"after": scoped_cursor, "action_id": str(aid2)})

    # Unfiltered baseline cursor is accepted by action_id queries.
    base_cursor = activity.encode_cursor(now, [])
    assert activity.parse_filters({"after": base_cursor, "action_id": str(aid1)})[2] == aid1

    # action_id query skips permissions & hypotheses queries entirely.
    queries: list[str] = []

    class FakeConn:
        async def fetchval(self, sql, *args):
            if "clock_timestamp" in sql:
                return now
            return 0

        async def fetch(self, sql, *args):
            queries.append(sql)
            return []

    res = asyncio.run(activity.activity_since(FakeConn(), {"id": str(uuid.uuid4()), "target_id": str(uuid.uuid4())},
                                              base_cursor, action_id=aid1))
    assert res["actions"] == [] and res["permission_requests"] == [] and res["leads"] == []
    assert len(queries) == 1 and "FROM hunt_actions" in queries[0]


def test_dotenv_port_and_read_dotenv_value_edge_cases(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_bytes(
        b"\xef\xbb\xbf"
        b"WIN='C:\\dir\\'\r\n"
        b"EMPTY= # inline comment\r\n"
        b"PORT=14001\r\n"
        b"SHAKERSCAN_UI_PORT=${EMPTY:-13001}\r\n"
        b"SHAKERSCAN_API_PORT=${PORT:?missing { port}\r\n"
        b"export SHAKERSCAN_PUBLIC_API_URL=http://127.0.0.1:18080 # ssh tunnel\r\n"
    )
    script = f"""
    set -eu
    SCRIPT_DIR={json.dumps(str(tmp_path))}
    eval "$(sed -n '/^read_dotenv_value()/,/^load_access_env()/p' {json.dumps(str(REPO_ROOT / 'scanner.sh'))} | sed '$d')"
    printf 'UI=%s\\n' "$(dotenv_port "$SCRIPT_DIR/.env" SHAKERSCAN_UI_PORT)"
    printf 'API=%s\\n' "$(dotenv_port "$SCRIPT_DIR/.env" SHAKERSCAN_API_PORT)"
    printf 'PUB=%s\\n' "$(read_dotenv_value SHAKERSCAN_PUBLIC_API_URL)"
    """
    proc = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True)
    lines = dict(line.split("=", 1) for line in proc.stdout.strip().splitlines())
    assert lines["UI"] == "13001"
    assert lines["API"] == "14001"
    assert lines["PUB"] == "http://127.0.0.1:18080"


def test_scan_contract_preview_accepts_page_path():
    from api.scan.read_router import ScanFamilyPreviewRequest, preview_scan_contract

    req = ScanFamilyPreviewRequest(page_path="/login", include_families=["recon"], execution_topology="parallel")
    res = asyncio.run(preview_scan_contract(req))
    assert res["resolved_families"] == ["recon"]
    assert res["derived_prerequisites"] == ["http.request"]
    assert res["execution_topology"] == "single_worker"


def test_mariadb_with_mysql_cpe_never_matches_oracle_mysql_cves():
    from scanner.scanner_tools import device_advisories

    mysql_records = [{
        "advisory_id": "CVE-2024-21000",
        "cpe": "cpe:2.3:a:oracle:mysql:*:*:*:*:*:*:*:*",
        "product": "mysql",
        "version_end_including": "10.6.24",
        "severity": "high",
    }]
    matches = device_advisories.match_advisories(
        mysql_records,
        cpe="cpe:/a:mysql:mysql:5.5.5-10.6.24-mariadb",
        product="MariaDB",
        version="5.5.5-10.6.24-MariaDB",
    )
    assert matches == []

    # nginx alias parity with Exposure (a:f5:nginx_open_source).
    nginx_records = [{
        "advisory_id": "CVE-2024-7347",
        "cpe": "cpe:2.3:a:f5:nginx_open_source:*:*:*:*:*:*:*:*",
        "product": "nginx_open_source",
        "version_end_excluding": "1.27.1",
        "severity": "medium",
    }]
    nginx_matches = device_advisories.match_advisories(
        nginx_records,
        cpe="cpe:/a:igor_sysoev:nginx:1.24.0",
        product="nginx",
        version="1.24.0",
    )
    assert nginx_matches and nginx_matches[0]["match_type"] == "exact_cpe_version_range"


def test_incomplete_nmap_runstats_with_host_is_partial():
    from api.capabilities.network import ServiceFingerprintAdapter

    xml = """<?xml version="1.0"?>
    <nmaprun>
      <host><address addr="10.0.0.5" addrtype="ipv4"/>
        <ports><port protocol="tcp" portid="80"><state state="open"/><service name="http" method="probed"/></port></ports>
      </host>
      <runstats><finished exit="error"/></runstats>
    </nmaprun>"""
    parsed = ServiceFingerprintAdapter().parse(xml)
    assert parsed.status == "partial" and "nmap_incomplete_run" in parsed.errors


def test_remote_mcp_workspace_synced_when_discovery_fails(tmp_path):
    from shakerscan import cli

    ws = tmp_path / "agent-ws"
    state_dir = tmp_path / "state"
    # First launch writes remote server with workspace "alpha".
    cli.prepare_workspace(
        ws, "https://ent.example", "alice", "shakerscan", authenticated=True,
        mcp_env={"SHAKERSCAN_WORKSPACE": "alpha"},
        remote_servers={"enterprise-tools": "https://ent.example/mcp"},
        state_directory=state_dir,
    )
    # Second launch switches to "beta" while discovery fails (remote_servers={}).
    cli.prepare_workspace(
        ws, "https://ent.example", "alice", "shakerscan", authenticated=True,
        mcp_env={"SHAKERSCAN_WORKSPACE": "beta"},
        remote_servers={},
        state_directory=state_dir,
    )
    mcp_json = json.loads((ws / ".mcp.json").read_text(encoding="utf-8"))
    opencode_json = json.loads((ws / "opencode.json").read_text(encoding="utf-8"))
    assert mcp_json["mcpServers"]["enterprise-tools"]["env"]["SHAKERSCAN_WORKSPACE"] == "beta"
    assert opencode_json["mcp"]["enterprise-tools"]["environment"]["SHAKERSCAN_WORKSPACE"] == "beta"

    # Third launch clears workspace while discovery still fails.
    cli.prepare_workspace(
        ws, "https://ent.example", "alice", "shakerscan", authenticated=True,
        mcp_env={},
        remote_servers={},
        state_directory=state_dir,
    )
    mcp_json2 = json.loads((ws / ".mcp.json").read_text(encoding="utf-8"))
    opencode_json2 = json.loads((ws / "opencode.json").read_text(encoding="utf-8"))
    assert "SHAKERSCAN_WORKSPACE" not in (mcp_json2["mcpServers"]["enterprise-tools"].get("env") or {})
    assert opencode_json2["mcp"]["enterprise-tools"]["environment"]["SHAKERSCAN_WORKSPACE"] == ""


def test_dotenv_host_skips_multiline_values(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text(
        'SHAKERSCAN_PUBLIC_HOST=10.10.0.5\n'
        'NOTES="line1\n'
        'SHAKERSCAN_PUBLIC_HOST=evil.invalid\n'
        'line3"\n',
        encoding="utf-8",
    )
    script = f"""
    set -eu
    eval "$(sed -n '/^dotenv_host()/,/^print_next_steps()/p' {json.dumps(str(REPO_ROOT / 'install' / 'index.sh'))} | sed '$d')"
    dotenv_host {json.dumps(str(env_file))} SHAKERSCAN_PUBLIC_HOST
    """
    proc = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True)
    assert proc.stdout.strip() == "10.10.0.5"

