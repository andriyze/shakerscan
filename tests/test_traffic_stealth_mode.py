"""Stealth traffic identity: no X-ShakerScan-* header and a browser's User-Agent everywhere.

The default (attributed) behaviour is covered by tests/test_traffic_attribution_and_pacing.py.
Fixtures only: no network.
"""
from __future__ import annotations

import asyncio
import os
import sys
import uuid

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "api"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scanner"))

import agent_tools  # noqa: E402
import traffic_identity  # noqa: E402
from scan.worker_action_executor import scan_traffic_attribution  # noqa: E402
from scanner_tools import traffic_attribution as ta  # noqa: E402

SCAN = str(uuid.uuid4())
BROWSER = ta.BROWSER_USER_AGENT


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    for name in (ta.ENABLED_ENV, ta.USER_AGENT_ENV, ta.RUN_ENV, ta.STEALTH_ENV, ta.STEALTH_USER_AGENT_ENV, "REDIS_URL"):
        monkeypatch.delenv(name, raising=False)
    ta.forget_install_mode()
    yield
    ta.forget_install_mode()


def _revealing(argv) -> list[str]:
    """What would reach the target naming ShakerScan (local scratch paths never leave the worker)."""
    text = [str(v) for v in argv if not str(v).startswith("/tmp/")]
    return [v for v in text if "shakerscan" in v.lower() or v.lower().startswith("x-shakerscan")]


def test_the_install_mode_decides_a_run_that_does_not_choose():
    ta.remember_install_mode("stealth")
    with ta.bound_run("scan", SCAN) as label:
        assert label is None and ta.headers() == {} and ta.stealth_active()
    with ta.bound_run("scan", SCAN, enabled=True) as label:  # the Scan's own choice wins
        assert label == f"scan:{SCAN}" and ta.headers() == {ta.HEADER: f"scan:{SCAN}"}
    ta.remember_install_mode("attributed")
    with ta.bound_run("hunt", SCAN):
        assert ta.headers() == {ta.HEADER: f"hunt:{SCAN}"}
    with ta.bound_run("hunt", SCAN, enabled=False):
        assert ta.headers() == {} and ta.run_stealth()


def test_the_environment_switch_makes_every_run_stealth(monkeypatch):
    monkeypatch.setenv(ta.ENABLED_ENV, "off")
    with ta.bound_run("scan", SCAN, enabled=True):
        assert ta.headers() == {} and ta.stealth_active()
    assert ta.install_mode() == ta.MODE_STEALTH


def test_unreadable_settings_fall_back_to_attributed(monkeypatch):
    monkeypatch.setenv("REDIS_URL", "redis://127.0.0.1:1/0")  # nothing listens
    assert ta.install_mode() == ta.MODE_ATTRIBUTED


@pytest.mark.parametrize("agent,kept", [
    ("ShakerScan-Liveness/1", False), ("python-httpx/0.28", False), ("curl/8.1", False),
    ("Mozilla/5.0 (compatible; SecurityScanner/1.0)", False), ("Mozilla/5.0", False),
    ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36", False),
    ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/120.0 Safari/537.36", False),
    ("shakerscan-sqlmap/1.0", False), ("Nuclei - Open-source project (github.com/projectdiscovery/nuclei)", False),
    ("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15", True),
])
def test_only_a_real_browser_user_agent_survives_stealth(agent, kept):
    assert ta.stealth_user_agent(agent) == (agent if kept else BROWSER)


def test_an_operator_browser_override_is_used_only_when_it_reads_as_a_browser(monkeypatch):
    firefox = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0"
    monkeypatch.setenv(ta.STEALTH_USER_AGENT_ENV, firefox)
    assert ta.browser_user_agent() == firefox
    monkeypatch.setenv(ta.STEALTH_USER_AGENT_ENV, "Mozilla/5.0 (bot) ShakerScan")
    assert ta.browser_user_agent() == BROWSER


def test_stealth_curl_carries_a_browser_agent_and_no_run_header():
    with ta.bound_run("scan", SCAN, enabled=False):
        out = ta.curl_arguments(["curl", "-sS", "-H", f"{ta.HEADER}: scan:{SCAN}", "-H",
                                 "User-Agent: Mozilla/5.0 (compatible; SecurityScanner/1.0)", "https://t.test/"])
        assert not _revealing(out)
        assert f"User-Agent: {BROWSER}" in out and f"Accept-Language: {ta.BROWSER_ACCEPT_LANGUAGE}" in out
        bare = ta.curl_arguments(["curl", "-sS", "https://t.test/"])
        assert bare[bare.index("-A") + 1] == BROWSER
        assert ta.curl_arguments(bare) == bare  # idempotent


@pytest.mark.parametrize("tool", ["nuclei", "katana", "katana_headless", "ffuf", "dalfox", "httpx", "sqlmap"])
def test_every_external_tool_sends_a_browser_agent_in_stealth(tool):
    with ta.bound_run("scan", SCAN, enabled=False):
        _binary, argv, _timeout = agent_tools.build_scanner_argv(tool, "https://app.example.test/?q=1", {})
    assert not _revealing(argv), argv
    joined = " ".join(str(v) for v in argv)
    assert BROWSER in joined
    assert "shakerscan-sqlmap/1" not in joined and "--random-agent" not in argv


def test_sqlmap_keeps_trusted_headers_but_drops_the_run_header_in_stealth():
    with ta.bound_run("hunt", SCAN, enabled=False):
        _binary, argv, _timeout = agent_tools.build_scanner_argv(
            "sqlmap", "https://app.example.test/?q=1", {"technique": "B"},
            trusted_headers={"Cookie": "session=abcdef123456"})
    value = argv[argv.index("--headers") + 1]
    assert "Cookie: session=abcdef123456" in value and ta.HEADER not in value
    assert argv[argv.index("--user-agent") + 1] == BROWSER


def test_scanner_run_rewrites_tool_agents_in_stealth():
    cmd = ["katana", "-u", "https://t.test/", "-H", "User-Agent: Mozilla/5.0 (compatible; SecurityScanner/1.0)"]
    with ta.bound_run("scan", SCAN, enabled=False):
        assert ta.stealth_arguments("katana", cmd)[-1] == f"User-Agent: {BROWSER}"
    with ta.bound_run("scan", SCAN, enabled=True):
        assert ta.stealth_arguments("katana", cmd) == cmd


def test_engine_senders_with_fixed_agents_hide_them_in_stealth():
    with ta.bound_run("scan", SCAN, enabled=False):
        assert ta.identify("ShakerScan-Liveness/1") == BROWSER
        assert ta.with_user_agent("python-httpx/0.28") == BROWSER
        headers = ta.outbound_headers({"X-ShakerScan-Run": "x", "User-Agent": "ShakerScan-NSE", "Accept": "*/*"})
        assert headers["User-Agent"] == BROWSER and "X-ShakerScan-Run" not in headers and headers["Accept"] == "*/*"
    assert ta.identify("ShakerScan-Liveness/1") == "ShakerScan-Liveness/1"


def test_python_clients_follow_a_stealth_run_and_leave_other_calls_alone():
    httpx = pytest.importorskip("httpx")
    seen: list[httpx.Headers] = []

    def handler(request):
        seen.append(request.headers)
        return httpx.Response(204)

    async def call():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            await client.get("https://t.test/", headers={"X-ShakerScan-Run": "scan:x"})

    ta.install_client_hooks()
    with ta.bound_run("scan", SCAN, enabled=False):
        asyncio.run(call())
    asyncio.run(call())  # no run bound: the engine's own call keeps its identity
    assert seen[0]["user-agent"] == BROWSER and "x-shakerscan-run" not in seen[0]
    assert seen[1]["user-agent"].startswith("python-httpx/") and "x-shakerscan-run" in seen[1]


def test_aiohttp_keeps_repeated_headers_and_replaces_the_agent():
    items = [("Cookie", "a=1"), ("Cookie", "b=2"), ("User-Agent", "Python/3.13 aiohttp/3.9"),
             ("X-ShakerScan-Run", "scan:x")]
    out = ta._stealth_header_items(items)
    assert [v for k, v in out if k == "Cookie"] == ["a=1", "b=2"]
    assert ("User-Agent", BROWSER) in out and not any(k.lower().startswith("x-shakerscan") for k, _ in out)


def test_playwright_contexts_get_a_browser_agent_only_in_a_stealth_run():
    with ta.bound_run("hunt", SCAN, enabled=False):
        options = ta.playwright_context_options({"extra_http_headers": {"X-ShakerScan-Run": "hunt:x"}})
        assert options["user_agent"] == BROWSER and "X-ShakerScan-Run" not in options["extra_http_headers"]
        assert "--disable-blink-features=AutomationControlled" in ta.playwright_launch_arguments([])
    assert ta.playwright_context_options({}) == {}


def test_child_processes_inherit_stealth():
    with ta.bound_run("scan", SCAN, enabled=False):
        env = ta.subprocess_environment()
    assert env == {ta.STEALTH_ENV: "1"}
    assert ta.current_label({**env, ta.RUN_ENV: f"scan:{SCAN}"}) is None
    assert ta.stealth_active(env)


def test_a_scan_option_is_tri_state():
    assert scan_traffic_attribution({}) is None
    assert scan_traffic_attribution({"traffic_attribution": False}) is False
    assert scan_traffic_attribution({"traffic_attribution": True}) is True


class _Conn:
    def __init__(self, store):
        self.store = store

    async def fetchval(self, _sql, key):
        return self.store.get(key)

    async def execute(self, _sql, key, value):
        self.store[key] = value


class _Pool:
    def __init__(self, store):
        self.store = store

    def acquire(self):
        pool = self

        class _Ctx:
            async def __aenter__(self):
                return _Conn(pool.store)

            async def __aexit__(self, *exc):
                return False
        return _Ctx()


class _Redis:
    def __init__(self):
        self.values = {}

    def set(self, key, value):
        self.values[key] = value


def test_the_setting_is_durable_cached_for_workers_and_frozen_into_new_scans(monkeypatch):
    store, redis = {}, _Redis()
    pool = _Pool(store)

    async def run():
        assert await traffic_identity.scan_attribution(pool) is True  # default: attributed
        async with pool.acquire() as conn:
            assert await traffic_identity.effective_mode(conn, redis) == ("attributed", "default")
            await traffic_identity.write_mode(conn, redis, "stealth")
            assert await traffic_identity.effective_mode(conn, redis) == ("stealth", "setting")
            with pytest.raises(ValueError):
                await traffic_identity.write_mode(conn, redis, "loud")
        assert await traffic_identity.scan_attribution(pool) is False
        monkeypatch.setenv(ta.ENABLED_ENV, "off")
        async with pool.acquire() as conn:
            assert await traffic_identity.effective_mode(conn, redis) == ("stealth", "environment")

    asyncio.run(run())
    assert store[ta.SETTING_KEY] == "stealth" and redis.values[ta.REDIS_KEY] == "stealth"
    status = traffic_identity.status("stealth", "environment")
    assert status["stealth"] and not status["enabled"] and status["locked_by_environment"]
    assert status["user_agent"] == "browser" and status["stealth_user_agent"] == BROWSER


def test_the_settings_routes_read_and_switch_the_mode(monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from settings_routes import router as settings_router

    store, redis = {}, _Redis()
    # Configured only for this test: the module's injected collaborators are put back afterwards.
    monkeypatch.setattr(settings_router, "_pool_provider", lambda: _Pool(store))
    monkeypatch.setattr(settings_router, "_deps", {**settings_router._deps, "get_redis": lambda: redis})
    app = FastAPI()
    app.include_router(settings_router.router)
    client = TestClient(app)

    assert client.get("/settings/traffic-identity").json()["mode"] == "attributed"
    updated = client.put("/settings/traffic-identity", json={"mode": "stealth"}).json()
    assert updated["settings"]["mode"] == "stealth" and updated["settings"]["source"] == "setting"
    assert store[ta.SETTING_KEY] == "stealth" and redis.values[ta.REDIS_KEY] == "stealth"
    assert client.put("/settings/traffic-identity", json={"mode": "loud"}).status_code == 422
    assert client.put("/settings/traffic-identity", json={"mode": "stealth", "x": 1}).status_code == 422
    assert client.put("/settings/traffic-identity", json={"mode": "attributed"}).json()["settings"]["enabled"] is True
