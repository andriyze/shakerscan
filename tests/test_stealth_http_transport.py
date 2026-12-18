"""Tests for browser-grade stealth HTTP transport and execution-location parity (API/MCP/CLI)."""
from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
import types
from pathlib import Path
from types import SimpleNamespace

import httpx

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT, ROOT / "api", ROOT / "scanner"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from capabilities import stealth_http  # noqa: E402
from hunt.run_router import HuntStartV2Request  # noqa: E402
from scanner_tools import traffic_attribution  # noqa: E402


def _load_module(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# Stealth HTTP transport (curl_cffi IP pinning, HTTP/2, WAF detection, pacing)
# ---------------------------------------------------------------------------


def test_stealth_browser_headers_include_brotli():
    enc = traffic_attribution.STEALTH_BROWSER_HEADERS.get("Accept-Encoding", "")
    assert "br" in enc and "gzip" in enc


def test_build_resolve_entry_pins_host_and_skips_ip_literals():
    assert stealth_http.build_resolve_entry("app.example.test", 443, "203.0.113.10") == "app.example.test:443:203.0.113.10"
    assert stealth_http.build_resolve_entry("app.example.test", 443, "2001:db8::1") == "app.example.test:443:[2001:db8::1]"
    assert stealth_http.build_resolve_entry("203.0.113.10", 443, "203.0.113.10") is None
    assert stealth_http.build_resolve_entry("[2001:db8::1]", 443, "2001:db8::1") is None
    assert stealth_http.build_resolve_entry("", 443, "203.0.113.10") is None


def test_is_waf_challenge_response_detects_challenges_without_false_positives():
    cf_headers = httpx.Headers({"cf-mitigated": "challenge"})
    assert stealth_http.is_waf_challenge_response(403, cf_headers, b"") is True

    turnstile = b"<html><title>Just a moment...</title><script src='/cdn-cgi/challenge-platform/h/b'></script></html>"
    assert stealth_http.is_waf_challenge_response(403, httpx.Headers(), turnstile) is True

    normal_403 = b"<html><body>Forbidden: insufficient role</body></html>"
    assert stealth_http.is_waf_challenge_response(403, httpx.Headers(), normal_403) is False
    assert stealth_http.is_waf_challenge_response(200, httpx.Headers(), turnstile) is False


def test_stealth_pacing_delay_respects_env_and_deadline(monkeypatch):
    import time

    monkeypatch.setenv("SHAKERSCAN_STEALTH_JITTER_SECONDS", "0")
    assert stealth_http.stealth_pacing_delay(time.perf_counter() + 30.0) == 0.0

    monkeypatch.setenv("SHAKERSCAN_STEALTH_JITTER_SECONDS", "0.2")
    delay = stealth_http.stealth_pacing_delay(time.perf_counter() + 30.0)
    assert 0.08 <= delay <= 0.2

    # Tight deadline disables jitter completely
    assert stealth_http.stealth_pacing_delay(time.perf_counter() + 0.5) == 0.0


def test_send_stealth_pinned_request_enforces_resolve_pin_and_no_redirects(monkeypatch):
    captured: dict[str, object] = {}

    class _FakeResp:
        status_code = 200
        http_version = 3  # CURL_HTTP_VERSION_2_0
        headers = {
            "Content-Type": "text/html; charset=utf-8",
            "Content-Encoding": "gzip",
            "Set-Cookie": "sid=abc; Path=/",
        }
        cookies = {"sid": "abc"}

        async def aiter_content(self, chunk_size: int = 8192):
            yield b"hello "
            yield b"stealth-world"

        async def aclose(self):
            captured["closed"] = True

    class _FakeSession:
        def __init__(self, **kwargs):
            captured["session_kwargs"] = kwargs

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def request(self, method, url, **kwargs):
            captured["method"] = method
            captured["url"] = url
            captured["request_kwargs"] = kwargs
            return _FakeResp()

    fake_curl_cffi = types.ModuleType("curl_cffi")
    fake_const = types.ModuleType("curl_cffi.const")
    fake_const.CurlOpt = SimpleNamespace(RESOLVE=10203)
    fake_curl_cffi.CurlOpt = fake_const.CurlOpt
    fake_requests = types.ModuleType("curl_cffi.requests")
    fake_requests.AsyncSession = _FakeSession
    fake_curl_cffi.const = fake_const
    fake_curl_cffi.requests = fake_requests

    monkeypatch.setitem(sys.modules, "curl_cffi", fake_curl_cffi)
    monkeypatch.setitem(sys.modules, "curl_cffi.const", fake_const)
    monkeypatch.setitem(sys.modules, "curl_cffi.requests", fake_requests)

    import time

    resp, body, sha, total_bytes, truncated, deadline_exceeded = asyncio.run(
        stealth_http.send_stealth_pinned_request(
            method="GET",
            current_url="https://protected.example.test/login",
            candidate_address="198.51.100.42",
            sni_hostname="protected.example.test",
            host_header="protected.example.test",
            headers={"User-Agent": traffic_attribution.browser_user_agent(), "Accept": "text/html"},
            cookies=None,
            query=None,
            json_body=None,
            form_body=None,
            raw_body=None,
            timeout=15,
            deadline=time.perf_counter() + 15.0,
            body_limit=1024,
        )
    )
    assert isinstance(resp, httpx.Response)
    assert resp.status_code == 200
    assert resp.http_version == "HTTP/2"
    assert resp.encoding == "utf-8"
    assert resp.headers.get("content-encoding") == "gzip"
    assert resp.cookies == {"sid": "abc"}
    from http_experiment import response_summary

    summary = response_summary(resp, body)
    assert summary["status"] == 200
    assert summary["body_sample"] == "hello stealth-world"
    assert body == b"hello stealth-world"
    assert total_bytes == len(b"hello stealth-world")
    assert truncated is False
    assert deadline_exceeded is False
    assert len(sha) == 64
    assert captured["closed"] is True
    assert captured["session_kwargs"]["impersonate"] == stealth_http.STEALTH_IMPERSONATE_PROFILE
    assert captured["session_kwargs"]["verify"] is False
    assert captured["session_kwargs"]["allow_redirects"] is False
    assert captured["session_kwargs"]["curl_options"] == {10203: ["protected.example.test:443:198.51.100.42"]}
    assert "curl_options" not in captured["request_kwargs"]


def test_send_stealth_pinned_request_live_curl_cffi_loopback():
    import pytest
    pytest.importorskip("curl_cffi")
    import http.server
    import threading
    import time

    seen_headers: dict[str, str] = {}

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            for k, v in self.headers.items():
                seen_headers[k.lower()] = v
            payload = b"ok-from-pinned-stealth"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format, *args):
            return None

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        resp, body, sha, total_bytes, truncated, deadline_exceeded = asyncio.run(
            stealth_http.send_stealth_pinned_request(
                method="GET",
                current_url=f"http://pinned-stealth.invalid:{port}/login",
                candidate_address="127.0.0.1",
                sni_hostname="pinned-stealth.invalid",
                host_header=f"pinned-stealth.invalid:{port}",
                headers={"User-Agent": traffic_attribution.browser_user_agent(), "Accept": "text/html"},
                cookies=None,
                query=None,
                json_body=None,
                form_body=None,
                raw_body=None,
                timeout=10,
                deadline=time.perf_counter() + 10.0,
                body_limit=4096,
            )
        )
    finally:
        server.shutdown()
        server.server_close()

    assert isinstance(resp, httpx.Response)
    assert resp.status_code == 200
    assert resp.encoding is not None
    assert body == b"ok-from-pinned-stealth"
    assert total_bytes == len(b"ok-from-pinned-stealth")
    assert truncated is False
    assert deadline_exceeded is False
    assert len(sha) == 64
    assert not any(k.startswith("x-shakerscan") for k in seen_headers)
    from http_experiment import response_summary

    summary = response_summary(resp, body)
    assert summary["status"] == 200
    assert summary["body_sample"] == "ok-from-pinned-stealth"


def test_execute_bound_http_request_stealth_end_to_end_live_curl_cffi():
    import pytest
    pytest.importorskip("curl_cffi")
    import http.server
    import threading
    from capabilities import http as cap_http
    from runtime.models import TargetBinding

    seen_headers: dict[str, str] = {}

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            for k, v in self.headers.items():
                seen_headers[k.lower()] = v
            payload = b"<!DOCTYPE html><html><title>Stealth E2E</title></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Server", "cloudflare")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format, *args):
            return None

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    recorded: list[dict] = []
    try:
        base_url = f"http://127.0.0.1:{port}"
        binding = TargetBinding(
            target_id="10000000-0000-4000-8000-000000000001",
            target_kind="web",
            canonical_host="127.0.0.1",
            allowed_origins=(base_url,),
            allowed_addresses=("127.0.0.1",),
            allowed_root_domains=(),
            scope_receipt_id="10000000-0000-4000-8000-000000000002",
        )
        with traffic_attribution.bound_run(
            "hunt",
            "stealth-e2e-hunt",
            enabled=False,
        ):
            result = asyncio.run(
                cap_http.execute_bound_http_request(
                    base_url,
                    {"method": "GET", "path": "/login"},
                    target=binding,
                    transaction_recorder=recorded.append,
                )
            )
    finally:
        server.shutdown()
        server.server_close()

    assert result["ok"] is True, result
    assert result["response"]["status"] == 200
    assert "Stealth E2E" in result["response"]["body_sample"]
    assert not any(k.startswith("x-shakerscan") for k in seen_headers)
    assert len(recorded) == 1
    assert recorded[0]["status_code"] == 200
    assert not any("shakerscan" in k.lower() for k in recorded[0]["request_headers"])


# ---------------------------------------------------------------------------
# HuntStartV2Request placement compatibility on standalone OSS
# ---------------------------------------------------------------------------


def test_hunt_start_v2_request_accepts_optional_placement():
    req = HuntStartV2Request.model_validate({
        "schema_version": "hunt-start/v2",
        "target_id": "t-123",
        "target_kind": "web",
        "policy": {"active_testing": False},
        "placement": {"network": "base"},
    })
    assert req.placement == {"network": "base"}


# ---------------------------------------------------------------------------
# MCP execution_location & shakerscan_system(action="locations")
# ---------------------------------------------------------------------------


def test_mcp_scans_and_system_locations():
    mcp = _load_module("shakerscan_mcp_loc_test", "scripts/shakerscan_mcp.py")
    agent_tools = _load_module("mcp_agent_tools_loc_test", "scripts/mcp_agent_tools.py")

    class _FakeClient(mcp.ArsenalClient):
        def __init__(self, *, enterprise: bool):
            super().__init__("http://127.0.0.1:8080")
            self.enterprise = enterprise
            self.calls: list[tuple[str, str, object]] = []

        def request_json(self, method, path, payload=None):
            self.calls.append((method, path, payload))
            if path == "/_enterprise/execution-locations":
                if not self.enterprise:
                    raise mcp.MCPError(-32001, "Not Found", http_status=404)
                return {
                    "default": "base",
                    "locations": [
                        {"id": "base", "kind": "server", "name": "ShakerScan Server", "default": True, "online": True},
                        {"id": "eu-edge", "kind": "agent", "name": "EU Edge", "egress_ip": "198.51.100.7", "online": True},
                    ],
                }
            if path.startswith("/targets/lookup"):
                return {"target": {"id": "11111111-1111-4111-8111-111111111111"}}
            if path == "/targets/11111111-1111-4111-8111-111111111111":
                return {"id": "11111111-1111-4111-8111-111111111111", "url": "https://app.example.test", "authorized_for_active_testing": False}
            if path == "/scans":
                return {"scan_id": "22222222-2222-4222-8222-222222222222", "status": "queued"}
            if path == "/scans/batch":
                return {"status": "queued", "queued_count": 1, "failed_count": 0, "jobs": []}
            raise AssertionError(f"unexpected {method} {path}")

    # Standalone OSS fallback
    oss_client = _FakeClient(enterprise=False)
    oss_res = agent_tools.call(oss_client, "shakerscan_system", {"action": "locations"})["structuredContent"]
    assert oss_res["enterprise"] is False
    assert oss_res["locations"][0]["id"] == "base"

    # Enterprise locations
    ent_client = _FakeClient(enterprise=True)
    ent_res = agent_tools.call(ent_client, "shakerscan_system", {"action": "locations"})["structuredContent"]
    assert ent_res["enterprise"] is True
    assert len(ent_res["locations"]) == 2
    assert ent_res["locations"][1]["egress_ip"] == "198.51.100.7"

    # shakerscan_scans start forwards execution_location -> options.placement.network
    agent_tools.call(
        ent_client,
        "shakerscan_scans",
        {"action": "start", "target": "https://app.example.test", "execution_location": "eu-edge"},
    )
    post_scan = [c for c in ent_client.calls if c[0] == "POST" and c[1] == "/scans"][-1]
    assert post_scan[2]["options"]["placement"] == {"network": "eu-edge"}

    # shakerscan_scans batch_start forwards execution_location too
    agent_tools.call(
        ent_client,
        "shakerscan_scans",
        {"action": "batch_start", "targets": ["https://app.example.test"], "execution_location": "pool:eu"},
    )
    post_batch = [c for c in ent_client.calls if c[0] == "POST" and c[1] == "/scans/batch"][-1]
    assert post_batch[2]["options"]["placement"] == {"network": "pool:eu"}


def test_mcp_hunt_start_forwards_execution_location():
    mcp = _load_module("shakerscan_mcp_hunt_loc_test", "scripts/shakerscan_mcp.py")
    from api.hunt.start_contract import hunt_start_public_contract

    posted: list[dict[str, object]] = []

    class _FakeHuntClient(mcp.ArsenalClient):
        def __init__(self):
            super().__init__("http://127.0.0.1:8080")

        def request_json(self, method, path, payload=None):
            if path.startswith("/hunts/contract"):
                return json.loads(json.dumps(hunt_start_public_contract(), default=str))
            if path.startswith("/arsenal/commands"):
                return {"commands": []}
            if method == "POST" and path == "/hunts":
                posted.append(dict(payload or {}))
                return {"hunt_id": "33333333-3333-4333-8333-333333333333", "status": "active"}
            raise AssertionError(f"unexpected {method} {path}")

        def serves_route(self, method, path):
            return True

    client = _FakeHuntClient()
    client.call_tool(
        "shakerscan_hunt_start",
        {
            "target_id": "11111111-1111-4111-8111-111111111111",
            "target_kind": "web",
            "goal": "Passive check via EU agent",
            "execution_location": "eu-edge",
        },
    )
    assert posted[-1]["placement"] == {"network": "eu-edge"}
    assert "execution_location" not in posted[-1]


# ---------------------------------------------------------------------------
# CLI --location flags (scan_cli, v2_cli)
# ---------------------------------------------------------------------------


def test_cli_location_flags():
    scan_cli = _load_module("scan_cli_loc_test", "scripts/scan_cli.py")
    args = scan_cli._parser().parse_args([
        "https://app.example.test",
        "--location", "eu-edge",
        "--stealth",
        "--api-url", "http://127.0.0.1:8080",
        "--ui-url", "http://127.0.0.1:3000",
    ])
    assert args.network == "eu-edge"
    assert args.traffic_attribution is False

    v2_cli = _load_module("v2_cli_loc_test", "scripts/v2_cli.py")
    parser = v2_cli.build_parser()
    hargs = parser.parse_args([
        "--api-url", "http://127.0.0.1:8080",
        "hunt", "start",
        "--target-id", "t-1",
        "--target-kind", "web",
        "--location", "pool:us-east",
        "--stealth",
    ])
    body = v2_cli._hunt_start_payload_body(hargs, {"schema_version": "hunt-start/v2"}, {})
    assert body["placement"] == {"network": "pool:us-east"}
    assert body["policy"]["traffic_attribution"] is False


def test_client_cli_locations_enterprise_and_oss_fallback(monkeypatch, capsys):
    client_src = str(ROOT / "client" / "src")
    if client_src not in sys.path:
        sys.path.insert(0, client_src)
    from shakerscan import cli as client_cli

    mcp = _load_module("shakerscan_mcp_client_loc_test", "scripts/shakerscan_mcp.py")

    class _FakeClient:
        mode = "enterprise"

        def __init__(self, base_url, timeout_seconds=20.0, api_token=None):
            self.base_url = base_url

        def request_json(self, method, path, payload=None):
            assert method == "GET" and path == "/_enterprise/execution-locations"
            if self.mode == "oss":
                raise mcp.MCPError(-32001, "Not Found", http_status=404)
            if self.mode == "enterprise_legacy_shape":
                return {
                    "base": {"location": "base", "name": "Enterprise server (local)", "kind": "base", "status": "active"},
                    "pools": [
                        {"location": "pool:eu", "slug": "eu", "name": "EU Egress", "region": "eu-central", "status": "active", "exit_ips": ["198.51.100.77"]},
                    ],
                    "agents": [
                        {"location": "lan-1", "slug": "lan-1", "name": "Office LAN", "status": "connected", "exit_ip": "203.0.113.5"},
                    ],
                }
            return {
                "default": "base",
                "locations": [
                    {"id": "base", "kind": "server", "name": "ShakerScan Server", "default": True, "online": True},
                    {"id": "eu-vps", "kind": "agent", "name": "Frankfurt VPS", "region": "eu-central", "egress_ip": "198.51.100.99", "online": True},
                ],
            }

    fake_mcp = SimpleNamespace(
        normalize_api_url=lambda url, allow_remote=False: url,
        DEFAULT_TIMEOUT_SECONDS=20.0,
        ArsenalClient=_FakeClient,
        MCPError=mcp.MCPError,
    )
    monkeypatch.setattr(client_cli, "load", lambda name: fake_mcp)
    monkeypatch.setattr(client_cli, "apply_connection", lambda args: "http://127.0.0.1:8080")

    rc = client_cli.main(["locations"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "eu-vps" in out and "198.51.100.99" in out and "ShakerScan Server" in out

    _FakeClient.mode = "enterprise_legacy_shape"
    rc_legacy = client_cli.main(["locations"])
    assert rc_legacy == 0
    out_legacy = capsys.readouterr().out
    assert "pool:eu" in out_legacy and "198.51.100.77" in out_legacy and "lan-1" in out_legacy and "203.0.113.5" in out_legacy

    _FakeClient.mode = "oss"
    rc_json = client_cli.main(["locations", "--json"])
    assert rc_json == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["enterprise"] is False
    assert parsed["locations"][0]["id"] == "base"

