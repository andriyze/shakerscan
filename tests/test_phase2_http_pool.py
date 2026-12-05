"""Regression tests for Phase 2 pooled async HTTP transport fast-path in common.run()."""
from __future__ import annotations

import asyncio
from http.server import BaseHTTPRequestHandler, HTTPServer
import threading

import pytest

from scanner.scanner_tools import common, http_pool


@pytest.fixture
def local_http_server():
    received: list[dict] = []

    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args):
            pass

        def _handle(self, method: str) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length).decode("utf-8", errors="ignore") if length else ""
            received.append({
                "method": method,
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": body,
            })
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "/final")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            payload = f"{method}:{self.path}:{body}".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("X-Echo-Test", self.headers.get("X-Custom", "none"))
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(payload)

        def do_GET(self):  # noqa: N802
            self._handle("GET")

        def do_POST(self):  # noqa: N802
            self._handle("POST")

        def do_HEAD(self):  # noqa: N802
            self._handle("HEAD")

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", received
    finally:
        server.shutdown()
        server.server_close()


def test_parse_simple_curl_cmd_accepts_common_flags_and_falls_back_on_exotic(monkeypatch):
    for var in ("ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.delenv(http_pool.POOL_ENABLED_ENV, raising=False)

    spec = http_pool.parse_simple_curl_cmd([
        "curl", "-sSk", "-i", "-X", "POST",
        "-H", "X-Custom: abc", "-d", "a=1",
        "-m", "15", "-w", "\n%{http_code}",
        "https://app.example.test/api",
    ])
    assert spec is not None
    assert spec.method == "POST"
    assert spec.verify_ssl is False
    assert spec.include_headers is True
    assert spec.body == b"a=1"
    assert spec.max_time == 15.0
    assert spec.write_out == "\n%{http_code}"

    # Exotic curl flags fall back cleanly to /usr/bin/curl
    assert http_pool.parse_simple_curl_cmd(["curl", "--resolve", "a:443:1.2.3.4", "https://a/"]) is None
    assert http_pool.parse_simple_curl_cmd(["curl", "-x", "http://127.0.0.1:8080", "https://a/"]) is None
    assert http_pool.parse_simple_curl_cmd(["curl", "-F", "file=@/tmp/a", "https://a/"]) is None
    assert http_pool.parse_simple_curl_cmd(["curl", "-o", "/tmp/out.txt", "https://a/"]) is None
    assert http_pool.parse_simple_curl_cmd(["curl", "-w", "%{ssl_verify_result}", "https://a/"]) is None

    # SOCKS proxy env falls back cleanly to curl
    monkeypatch.setenv("ALL_PROXY", "socks5h://127.0.0.1:1080")
    assert http_pool.parse_simple_curl_cmd(["curl", "-s", "https://a/"]) is None

    # Explicit opt-out disables pooling
    monkeypatch.delenv("ALL_PROXY")
    monkeypatch.setenv(http_pool.POOL_ENABLED_ENV, "false")
    assert http_pool.parse_simple_curl_cmd(["curl", "-s", "https://a/"]) is None


def test_pooled_http_probe_executes_without_spawning_subprocess(local_http_server, monkeypatch):
    base_url, received = local_http_server
    for var in ("ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv(http_pool.POOL_ENABLED_ENV, "true")

    async def _run_probes():
        try:
            out1, err1, rc1 = await common.run([
                "curl", "-sS", "-i", "-H", "X-Custom: hello", f"{base_url}/ping",
            ])
            assert rc1 == 0 and err1 == ""
            assert "HTTP/1.1 200 OK" in out1
            assert "x-echo-test: hello" in out1.lower()
            assert "GET:/ping:" in out1

            out2, err2, rc2 = await common.run([
                "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                "-X", "POST", "-d", "k=v", f"{base_url}/submit",
            ])
            assert rc2 == 0 and err2 == ""
            assert out2 == "200"

            out3, err3, rc3 = await common.run(["curl", "-sI", f"{base_url}/headcheck"])
            assert rc3 == 0 and err3 == ""
            assert "HTTP/1.1 200 OK" in out3

            out4, err4, rc4 = await common.run(["curl", "-sL", f"{base_url}/redirect"])
            assert rc4 == 0 and err4 == ""
            assert "GET:/final:" in out4
        finally:
            await http_pool.close_loop_clients()

    asyncio.run(_run_probes())
    assert [r["path"] for r in received] == ["/ping", "/submit", "/headcheck", "/redirect", "/final"]
    assert received[1]["body"] == "k=v"


def test_monkeypatched_create_subprocess_exec_bypasses_pool(monkeypatch):
    called = []

    class _FakeProc:
        returncode = 0
        pid = 1

        async def communicate(self, input=None):  # noqa: A002
            return b"mocked-curl", b""

    async def fake_exec(*cmd, **_kw):
        called.append(cmd)
        return _FakeProc()

    monkeypatch.setattr(common.asyncio, "create_subprocess_exec", fake_exec)
    out, err, rc = asyncio.run(common.run(["curl", "-s", "https://example.test/"]))
    assert rc == 0 and out == "mocked-curl"
    assert len(called) == 1
