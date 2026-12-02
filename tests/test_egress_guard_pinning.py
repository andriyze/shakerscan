"""API-side probe egress: fail closed, judge like the scope guard, and pin the connection.

- A name that does not resolve is refused (no request is sent on the hope that the HTTP client
  fails on its own), and so is a missing guard.
- Loopback, link-local and metadata addresses are refused whatever the private-network setting.
- Each HTTP client connects only to the addresses the guard validated, keeping the hostname for
  ``Host`` and TLS, so a second DNS answer cannot rebind the request.
- An operator-configured HTTPS_PROXY is honoured for AI provider calls (NO_PROXY too).
- Auto-provisioning is judged under the target's environment, as a Scan of it is.
"""
from __future__ import annotations

import asyncio
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import threading
import urllib.error
import urllib.request
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "api"))
sys.path.insert(0, str(ROOT / "scanner"))

import egress_guard  # noqa: E402
from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from scanner_tools import ai_classifier  # noqa: E402

PUBLIC = "93.184.215.14"
_PROXY_VARIABLES = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY",
                    "all_proxy", "NO_PROXY", "no_proxy")


@pytest.fixture(autouse=True)
def _no_ambient_proxy(monkeypatch):
    for name in _PROXY_VARIABLES:
        monkeypatch.delenv(name, raising=False)


@contextmanager
def _http_server(routes=None):
    seen: list[dict[str, str]] = []
    routes = routes or {}

    class Handler(BaseHTTPRequestHandler):
        def _answer(self):
            seen.append({"path": self.path, "host": self.headers.get("Host", "")})
            status, headers, body = routes.get(self.path, (200, {}, b'{"ok": true}'))
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = _answer

        def log_message(self, *_args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1], seen
    finally:
        server.shutdown()
        server.server_close()


# --- policy ---------------------------------------------------------------------------------------

def test_an_unresolvable_name_is_refused(egress_dns):
    with pytest.raises(egress_guard.EgressResolutionError, match="Unable to resolve"):
        egress_guard.validate_egress_url("https://no-such-provider.example/v1")
    with pytest.raises(egress_guard.EgressResolutionError):
        asyncio.run(egress_guard.avalidate_egress_url("https://no-such-provider.example/v1"))
    assert "allow_unresolved_hostname" not in egress_guard.validate_egress_url.__code__.co_varnames


@pytest.mark.parametrize("setting", ["allow", "refuse", ""])
@pytest.mark.parametrize("url", [
    "http://127.0.0.1:8080/health",
    "http://[::1]:8080/health",
    "http://127.10.0.1/",
    "http://169.254.169.254/latest/meta-data/",
    "http://169.254.10.10/",
    "http://[::ffff:127.0.0.1]/",
])
def test_loopback_link_local_and_metadata_are_refused_under_every_setting(monkeypatch, setting, url):
    monkeypatch.setenv("SHAKERSCAN_PRIVATE_NETWORK_TARGETS", setting)
    with pytest.raises(egress_guard.EgressPolicyError, match="blocked by egress policy"):
        egress_guard.validate_egress_url(url)


def test_a_name_resolving_to_loopback_is_refused(monkeypatch, egress_dns):
    monkeypatch.setenv("SHAKERSCAN_PRIVATE_NETWORK_TARGETS", "allow")
    egress_dns["sneaky.example"] = [PUBLIC, "127.0.0.1"]
    with pytest.raises(egress_guard.EgressPolicyError, match="deployment_own_address"):
        egress_guard.validate_egress_url("https://sneaky.example/")


def test_a_lab_environment_admits_private_space_as_the_scope_guard_does(monkeypatch):
    monkeypatch.setenv("SHAKERSCAN_PRIVATE_NETWORK_TARGETS", "refuse")
    with pytest.raises(egress_guard.EgressPolicyError, match="loopback_or_private_range"):
        egress_guard.validate_egress_url("http://10.0.0.5/")
    assert egress_guard.validate_egress_url("http://10.0.0.5/", environment="lab") == ["10.0.0.5"]
    with pytest.raises(egress_guard.EgressPolicyError):
        egress_guard.validate_egress_url("http://127.0.0.1/", environment="lab")


# --- AI provider calls ----------------------------------------------------------------------------

class _RecordingAiohttp:
    """A stand-in aiohttp module: records each post, answers with a valid chat completion."""

    ClientError = OSError

    def __init__(self):
        self.posts: list[dict] = []
        self.sessions: list[dict] = []

    @staticmethod
    def ClientTimeout(**_kwargs):  # noqa: N802 - aiohttp's name
        return object()

    def ClientSession(self, **kwargs):  # noqa: N802 - aiohttp's name
        self.sessions.append(kwargs)
        outer = self

        class _Response:
            status = 200

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_args):
                return False

            async def json(self, content_type=None):  # noqa: ARG002
                return {"choices": [{"message": {"content": json.dumps({"ok": True})},
                                     "finish_reason": "stop"}]}

            async def text(self):
                return ""

        class _Session:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *_args):
                connector = kwargs.get("connector")
                if connector is not None:
                    await connector.close()
                return False

            def post(self, url, **post_kwargs):
                outer.posts.append({"url": url, **post_kwargs})
                return _Response()

        return _Session()


def _call(url: str):
    return asyncio.run(ai_classifier.call_ai_provider(
        ai_url=url, ai_api_key="k", model="m",
        messages=[{"role": "user", "content": "json"}], use_circuit_breaker=False,
    ))


@pytest.fixture
def fake_aiohttp(monkeypatch):
    fake = _RecordingAiohttp()
    monkeypatch.setattr(ai_classifier, "aiohttp", fake)
    monkeypatch.setattr(ai_classifier, "AI_RETRY_ATTEMPTS", 1)

    async def no_sleep(_delay, _deadline):
        return True

    monkeypatch.setattr(ai_classifier, "_sleep_with_budget", no_sleep)
    return fake


def test_provider_call_to_an_unresolvable_name_sends_nothing(fake_aiohttp, egress_dns):
    _parsed, error, _latency = _call("https://no-such-provider.example/v1/chat/completions")
    assert error and "Unable to resolve host" in error
    assert fake_aiohttp.posts == []


def test_provider_call_without_the_guard_sends_nothing(fake_aiohttp, monkeypatch, egress_dns):
    egress_dns["provider.example"] = [PUBLIC]

    def missing():
        raise ImportError("no egress guard")

    monkeypatch.setattr(ai_classifier, "_egress_guard", missing)
    _parsed, error, _latency = _call("https://provider.example/v1/chat/completions")
    assert error and "egress policy unavailable" in error
    assert fake_aiohttp.posts == []


def test_provider_call_to_loopback_is_refused_under_allow(fake_aiohttp, monkeypatch):
    monkeypatch.setenv("SHAKERSCAN_PRIVATE_NETWORK_TARGETS", "allow")
    _parsed, error, _latency = _call("http://127.0.0.1:11434/v1/chat/completions")
    assert error and "blocked by egress policy" in error
    assert fake_aiohttp.posts == []


def test_provider_call_is_pinned_and_sends_no_netrc_or_redirects(fake_aiohttp, egress_dns):
    egress_dns["provider.example"] = [PUBLIC]
    parsed, error, _latency = _call("https://provider.example/v1/chat/completions")
    assert error is None and parsed["ok"] is True
    session = fake_aiohttp.sessions[0]
    assert session["trust_env"] is False
    assert type(session["connector"]).__name__ == "TCPConnector"
    assert fake_aiohttp.posts[0]["allow_redirects"] is False
    assert "proxy" not in fake_aiohttp.posts[0]


def test_provider_call_honours_the_operator_proxy_and_no_proxy(fake_aiohttp, monkeypatch, egress_dns):
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.corp.example:3128")
    # Proxy-only networks often cannot resolve public names: the proxy resolves them.
    parsed, error, _latency = _call("https://provider.example/v1/chat/completions")
    assert error is None and parsed["ok"] is True
    assert fake_aiohttp.posts[0]["proxy"] == "http://proxy.corp.example:3128"

    # A refused address is refused through the proxy too.
    fake_aiohttp.posts.clear()
    _parsed, error, _latency = _call("https://169.254.169.254/v1/chat/completions")
    assert error and "blocked by egress policy" in error
    assert fake_aiohttp.posts == []

    # NO_PROXY exempts the provider: then the name must resolve here.
    monkeypatch.setenv("NO_PROXY", "provider.example")
    _parsed, error, _latency = _call("https://provider.example/v1/chat/completions")
    assert error and "Unable to resolve host" in error
    assert fake_aiohttp.posts == []


# --- pinned clients -------------------------------------------------------------------------------

def test_aiohttp_connector_connects_only_to_the_validated_addresses(
    egress_dns, egress_admits_loopback_test_servers,
):
    import aiohttp

    egress_dns["pinned.example"] = ["127.0.0.1"]
    with _http_server() as (port, seen):
        destination = egress_guard.resolve_egress_destination(f"http://pinned.example:{port}/")
        # A rebinding answer after validation must not matter: the connector never asks DNS.
        egress_dns["pinned.example"] = ["10.66.66.66"]

        async def run():
            connector = egress_guard.pinned_aiohttp_connector(destination)
            async with aiohttp.ClientSession(connector=connector, trust_env=False) as session:
                async with session.get(f"http://pinned.example:{port}/x", allow_redirects=False) as resp:
                    status = resp.status
                with pytest.raises(aiohttp.ClientError):
                    async with session.get(f"http://other.example:{port}/x"):
                        pass
            return status

        assert asyncio.run(run()) == 200
    assert seen == [{"path": "/x", "host": f"pinned.example:{port}"}]


def test_httpx_transport_connects_only_to_the_validated_addresses(
    egress_dns, egress_admits_loopback_test_servers,
):
    import httpx

    egress_dns["pinned.example"] = ["127.0.0.1"]
    with _http_server() as (port, seen):
        destination = egress_guard.resolve_egress_destination(f"http://pinned.example:{port}/")
        egress_dns["pinned.example"] = ["10.66.66.66"]

        async def run():
            transport = egress_guard.pinned_httpx_transport(destination)
            async with httpx.AsyncClient(transport=transport, trust_env=False) as client:
                response = await client.post(f"http://pinned.example:{port}/signup", json={})
                with pytest.raises(httpx.ConnectError, match="not the validated destination"):
                    await client.post(f"http://other.example:{port}/signup", json={})
            return response

        response = asyncio.run(run())
    assert response.status_code == 200
    assert str(response.request.url) == f"http://pinned.example:{port}/signup"
    assert seen == [{"path": "/signup", "host": f"pinned.example:{port}"}]


def test_httpx_transport_keeps_tls_on_the_hostname(monkeypatch, egress_dns):
    import httpx

    egress_dns["app.example"] = [PUBLIC]
    destination = egress_guard.resolve_egress_destination("https://app.example/login")
    sent = []

    async def capture(self, request):
        sent.append((str(request.url), dict(request.extensions), request.headers.get("host")))
        return httpx.Response(204)

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", capture)

    async def run():
        transport = egress_guard.pinned_httpx_transport(destination)
        async with httpx.AsyncClient(transport=transport, trust_env=False) as client:
            return await client.post("https://app.example/login", json={})

    asyncio.run(run())
    url, extensions, host = sent[0]
    assert url == f"https://{PUBLIC}/login"
    assert extensions["sni_hostname"] == "app.example"  # SNI and certificate check use the name
    assert host == "app.example"


def test_urllib_opener_pins_same_origin_redirects_and_refuses_other_hosts(
    egress_dns, egress_admits_loopback_test_servers,
):
    from redirect_policy import SameOriginRedirectHandler

    egress_dns["pinned.example"] = ["127.0.0.1"]
    with _http_server({"/start": (302, {"Location": "/next"}, b"")}) as (port, seen):
        destination = egress_guard.resolve_egress_destination(f"http://pinned.example:{port}/")
        egress_dns["pinned.example"] = ["10.66.66.66"]
        opener = egress_guard.pinned_urllib_opener(destination, SameOriginRedirectHandler())
        with opener.open(f"http://pinned.example:{port}/start", timeout=5) as response:
            assert response.status == 200
        with pytest.raises(urllib.error.URLError, match="not the validated destination"):
            opener.open(f"http://other.example:{port}/start", timeout=5)
    assert seen == [
        {"path": "/start", "host": f"pinned.example:{port}"},
        {"path": "/next", "host": f"pinned.example:{port}"},
    ]
    assert isinstance(opener, urllib.request.OpenerDirector)


# --- API routes -----------------------------------------------------------------------------------

def test_settings_probe_refuses_a_destination_the_policy_refuses(monkeypatch):
    import settings_routes.router as settings_router

    calls = []

    async def fake_probe(**kwargs):
        calls.append(kwargs)
        return {"ok": True}

    monkeypatch.setitem(settings_router._deps, "load_effective_ai_settings", lambda: {})
    monkeypatch.setattr(settings_router, "_probe_ai_provider", fake_probe)
    monkeypatch.setenv("SHAKERSCAN_PRIVATE_NETWORK_TARGETS", "allow")
    app = FastAPI()
    app.include_router(settings_router.router)
    client = TestClient(app)
    for url in ("http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:11434/v1"):
        response = client.post("/settings/ai/test", json={
            "ai_url": url, "ai_api_key": "request-key", "ai_model": "m",
        })
        assert response.status_code == 400, response.text
        assert "blocked by egress policy" in response.json()["detail"]
    response = client.post("/settings/ai/test", json={
        "ai_url": "https://no-such-provider.example/v1", "ai_api_key": "request-key", "ai_model": "m",
    })
    assert response.status_code == 400
    assert calls == []


def test_ai_target_connectivity_probe_refuses_loopback_under_allow(monkeypatch):
    from ai_targets import router as ai_router

    monkeypatch.setenv("SHAKERSCAN_PRIVATE_NETWORK_TARGETS", "allow")
    result = ai_router._run_ai_target_connectivity_probe(
        {"target_type": "api_chat", "method": "GET", "endpoint_url": "http://127.0.0.1:9/chat",
         "request_template": {}, "response_path": "reply"},
        prompt="connectivity check", timeout_seconds=1,
    )
    assert result["stage"] == "destination_policy"
    assert "blocked by egress policy" in result["error"]


class _ProvisionConn:
    def __init__(self):
        self.attempts: dict[str, str] = {}

    async def fetchrow(self, query, *args):
        if "FROM target_principals p" in str(query):
            return None
        if "FROM target_principal_provisioning_attempts" in str(query):
            return {"encrypted_variables": self.attempts[args[1]]}
        raise AssertionError(str(query))

    async def execute(self, query, *args):
        if "INSERT INTO target_principal_provisioning_attempts" in str(query):
            self.attempts[args[2]] = args[3]


def _provision(monkeypatch, environment):
    import httpx
    import targets.router as targets_router

    monkeypatch.setattr(targets_router, "encryption_enabled", lambda: True)
    monkeypatch.setattr(targets_router, "encrypt_secret", lambda value: f"enc:fernet:{value}")
    monkeypatch.setattr(targets_router, "decrypt_secret", lambda value: value.removeprefix("enc:fernet:"))
    monkeypatch.setattr(targets_router, "_provision_same_origin_url", lambda base, path: f"{base}{path}")
    sent = []

    def transport(destination, **_options):
        def handler(request):
            sent.append((destination.addresses, str(request.url)))
            return httpx.Response(500)
        return httpx.MockTransport(handler)

    monkeypatch.setattr(targets_router.egress_guard, "pinned_httpx_transport", transport)
    with pytest.raises(targets_router.HTTPException) as exc:
        asyncio.run(targets_router._auto_provision_principals(
            _ProvisionConn(), uuid.uuid4(), "http://10.0.0.5",
            {"enabled": True, "signup": {"method": "POST", "path": "/signup", "json": {}},
             "login": {"method": "POST", "path": "/login", "json": {}}},
            environment=environment,
        ))
    return exc.value, sent


def test_auto_provisioning_uses_the_targets_environment(monkeypatch):
    monkeypatch.setenv("SHAKERSCAN_PRIVATE_NETWORK_TARGETS", "refuse")
    # A Lab target on a private address passes the scan scope guard, so provisioning reaches it
    # (the stub answers 500, so signup fails after the request was sent to the pinned address).
    error, sent = _provision(monkeypatch, "lab")
    assert error.status_code == 502 and "signup failed" in str(error.detail)
    assert sent == [(("10.0.0.5",), "http://10.0.0.5/signup")]
    # The same address for a production target is refused before any request.
    error, sent = _provision(monkeypatch, "production")
    assert error.status_code == 400 and "blocked by egress policy" in str(error.detail)
    assert sent == []



def test_auto_provisioning_keeps_signup_cookies_for_login(monkeypatch):
    # Each request gets its own pinned client, but a session cookie set by signup must still be
    # sent on login, as one browser session would.
    import httpx
    import targets.router as targets_router

    monkeypatch.setenv("SHAKERSCAN_PRIVATE_NETWORK_TARGETS", "refuse")
    monkeypatch.setattr(targets_router, "encryption_enabled", lambda: True)
    monkeypatch.setattr(targets_router, "encrypt_secret", lambda value: f"enc:fernet:{value}")
    monkeypatch.setattr(targets_router, "decrypt_secret", lambda value: value.removeprefix("enc:fernet:"))
    monkeypatch.setattr(targets_router, "_provision_same_origin_url", lambda base, path: f"{base}{path}")
    login_cookies = []

    def transport(destination, **_options):
        def handler(request):
            if request.url.path == "/signup":
                return httpx.Response(200, json={}, headers={"Set-Cookie": "csrf=signup-token; Path=/"})
            login_cookies.append(request.headers.get("cookie", ""))
            return httpx.Response(500)
        return httpx.MockTransport(handler)

    monkeypatch.setattr(targets_router.egress_guard, "pinned_httpx_transport", transport)
    with pytest.raises(targets_router.HTTPException):
        asyncio.run(targets_router._auto_provision_principals(
            _ProvisionConn(), uuid.uuid4(), "http://10.0.0.5",
            {"enabled": True, "signup": {"method": "POST", "path": "/signup", "json": {}},
             "login": {"method": "POST", "path": "/login", "json": {}}},
            environment="lab",
        ))
    assert login_cookies and "csrf=signup-token" in login_cookies[0]


def _provision_two_principals_with_seed(monkeypatch, handler):
    import httpx
    import targets.router as targets_router

    async def _no_legacy_sync(*_args, **_kwargs):
        return None

    monkeypatch.setenv("SHAKERSCAN_PRIVATE_NETWORK_TARGETS", "refuse")
    monkeypatch.setattr(targets_router, "encryption_enabled", lambda: True)
    monkeypatch.setattr(targets_router, "encrypt_secret", lambda value: f"enc:fernet:{value}")
    monkeypatch.setattr(targets_router, "decrypt_secret", lambda value: value.removeprefix("enc:fernet:"))
    monkeypatch.setattr(targets_router, "_provision_same_origin_url", lambda base, path: f"{base}{path}")
    monkeypatch.setattr(targets_router, "sync_legacy_web_credential_by_name", _no_legacy_sync)
    monkeypatch.setattr(targets_router, "_target_credential_profile_values", lambda **values: {
        "name": values["name"], "auth_kind": values["auth_kind"], "secret_value": "enc:fernet:x",
        "secret_preview": "x", "expires_at": None, "metadata_json": values["metadata_json"],
    })
    monkeypatch.setattr(
        targets_router.egress_guard, "pinned_httpx_transport",
        lambda destination, **_options: httpx.MockTransport(handler),
    )
    return asyncio.run(targets_router._auto_provision_principals(
        _ProvisionConn(), uuid.uuid4(), "http://10.0.0.5",
        {"enabled": True, "signup": {"method": "POST", "path": "/signup", "json": {}},
         "login": {"method": "POST", "path": "/login", "json": {}},
         "seed_requests": [{"method": "POST", "path": "/seed", "json": {}}]},
        environment="lab",
    ))


def test_auto_provisioning_drops_a_cookie_the_target_deleted(monkeypatch):
    # Login rotates the session and deletes the signup-only cookie; the seed request must not
    # send the deleted cookie, as a browser would not.
    import httpx

    seed_cookies = []

    def handler(request):
        if request.url.path == "/signup":
            return httpx.Response(200, json={}, headers=[
                ("Set-Cookie", "signup_step=1; Path=/"), ("Set-Cookie", "session=s-signup; Path=/"),
            ])
        if request.url.path == "/login":
            return httpx.Response(200, json={"token": "t"}, headers=[
                ("Set-Cookie", "signup_step=; Path=/; Max-Age=0"), ("Set-Cookie", "session=s-login; Path=/"),
            ])
        seed_cookies.append(request.headers.get("cookie", ""))
        return httpx.Response(201, json={})

    provisioned = _provision_two_principals_with_seed(monkeypatch, handler)
    assert [item["reused"] for item in provisioned] == [False, False]
    assert len(seed_cookies) == 2
    for sent in seed_cookies:
        assert "signup_step" not in sent
        assert "session=s-login" in sent and "session=s-signup" not in sent


def test_auto_provisioning_keeps_each_principals_cookies_apart(monkeypatch):
    # The second principal signs up as a fresh browser session: no cookie of the first one.
    import httpx

    signup_cookies = []
    count = {"signup": 0}

    def handler(request):
        if request.url.path == "/signup":
            signup_cookies.append(request.headers.get("cookie", ""))
            count["signup"] += 1
            return httpx.Response(200, json={}, headers={"Set-Cookie": f"session=p{count['signup']}; Path=/"})
        if request.url.path == "/login":
            return httpx.Response(200, json={"token": "t"})
        return httpx.Response(201, json={})

    _provision_two_principals_with_seed(monkeypatch, handler)
    assert signup_cookies == ["", ""]
