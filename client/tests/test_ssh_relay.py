"""Offline tests for SSH session safeguards, loopback relay, and ~/.ssh/config discovery."""
from __future__ import annotations

import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import stat
import threading
import urllib.error
import urllib.request

import pytest

from shakerscan import _ssh_relay as ssh_relay
from shakerscan import cli


def test_discover_ssh_config_hosts_parses_aliases_and_skips_wildcards(tmp_path: Path):
    ssh_dir = tmp_path / ".ssh"
    ssh_dir.mkdir(mode=0o700)
    (ssh_dir / "config").write_text(
        """
# Comment
Host *
    ServerAliveInterval 60

Host kali-box lab-vm
    HostName 10.10.0.12
    User analyst
    Port 2222
    IdentityFile ~/.ssh/id_ed25519
    ProxyJump bastion.internal

Match user someone
    User conditional
    HostName ignored

Host -bad-option
    HostName 10.0.0.1

Host kali-box
    HostName 10.99.99.99
""",
        encoding="utf-8",
    )
    hosts = ssh_relay.discover_ssh_config_hosts(tmp_path)
    assert [h.alias for h in hosts] == ["kali-box", "lab-vm"]
    assert hosts[0].host_name == "10.10.0.12"
    assert hosts[0].user == "analyst"
    assert hosts[0].port == 2222
    assert hosts[0].proxy_jump == "bastion.internal"
    assert hosts[0].identity_file == "~/.ssh/id_ed25519"


def test_hosts_inert_output(monkeypatch, capsys):
    host = ssh_relay.SshConfigHost("alias", host_name="host\x1b[2J", user="alice\u202e")
    monkeypatch.setattr(ssh_relay, "discover_ssh_config_hosts", lambda: [host])
    assert cli.main(["ssh", "hosts"]) == 0
    output = capsys.readouterr().out
    assert "host" in output
    assert "\x1b" not in output and "\u202e" not in output


def test_build_ssh_args_validates_inputs_and_builds_safe_forwards(tmp_path: Path):
    key = tmp_path / "id_test"
    key.write_text("dummy", encoding="utf-8")

    tunnel_args = ssh_relay.build_ssh_args(
        host="engine.internal",
        user="ops",
        port=2200,
        identity_file=str(key),
        proxy_jump="bastion.internal",
        strict_host_key=True,
        local_forward=(18080, 8080),
        use_control_master=True,
    )
    assert "-N" in tunnel_args
    assert "ExitOnForwardFailure=yes" in tunnel_args
    assert "StrictHostKeyChecking=yes" in tunnel_args
    assert "127.0.0.1:18080:127.0.0.1:8080" in tunnel_args
    assert tunnel_args[-2:] == ["--", "ops@engine.internal"]

    relay_args = ssh_relay.build_ssh_args(
        host="kali-box",
        remote_forward=(51234, 49123),
        use_control_master=True,
    )
    assert "127.0.0.1:51234:127.0.0.1:49123" in relay_args
    for argv in (relay_args, tunnel_args):
        assert "StrictHostKeyChecking=yes" in argv
        assert "ControlMaster=no" in argv and "ControlPath=none" in argv
        assert "ControlPersist=no" in argv and "ForwardAgent=no" in argv
        assert "ForkAfterAuthentication=no" in argv
        assert "ControlMaster=auto" not in argv

    for bad_host in ("-oProxyCommand=id", "host;id", "bad host", ""):
        with pytest.raises(cli.ClientError):
            ssh_relay.build_ssh_args(host=bad_host)

    with pytest.raises(cli.ClientError):
        ssh_relay.build_ssh_args(host="valid.host", user="-root")

    with pytest.raises(cli.ClientError):
        ssh_relay.build_ssh_args(host="valid.host", port=70000)


@pytest.mark.parametrize("url", [
    "https://provider:invalid", "https://provider:0", "https://provider/v1/../other",
    "https://provider/v1/%2f", "https://provider?secret=123", "https://user:pass@provider",
    "https://provider/v1\n/path", "http://example.test",
])
def test_unsafe_upstream_rejected(url):
    with pytest.raises(cli.ClientError):
        ssh_relay.validate_upstream_url(url)


def test_loopback_relay_enforces_token_and_injects_upstream_secret(monkeypatch):
    monkeypatch.setattr(ssh_relay, "_MAX_RELAY_BODY_BYTES", 128)
    received: list[dict[str, object]] = []

    class _UpstreamHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length)
            received.append({
                "path": self.path,
                "auth": self.headers.get("Authorization"),
                "x_api_key": self.headers.get("x-api-key"),
                "cookie": self.headers.get("Cookie"),
                "forwarded": self.headers.get("X-Forwarded-Host"),
                "body": body.decode("utf-8"),
            })
            payload = json.dumps({"ok": True, "echo": self.path}).encode("utf-8")
            if body in (b'"echo"', b'"error"'):
                payload = json.dumps({"detail": self.headers["Authorization"]}).encode()
            elif body == b'"escaped"':
                payload = b'{"error": "\\u0073uper-real-upstream-secret", "error": "overwritten"}'
            elif body == b'"large"':
                payload = b" " * 129
            self.send_response(401 if body == b'"error"' else 200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Set-Cookie", "session=must-stay-local")
            self.send_header("X-Debug", self.headers["Authorization"] or self.headers["x-api-key"])
            if body == b'"opaque"':
                self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    upstream = HTTPServer(("127.0.0.1", 0), _UpstreamHandler)
    upstream_port = upstream.server_address[1]
    thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    thread.start()

    relay = ssh_relay.LoopbackRelayServer(
        f"http://127.0.0.1:{upstream_port}/v1",
        upstream_headers={"Authorization": "Bearer super-real-upstream-secret"},
    )
    local_port = relay.start()
    try:
        # Reject missing/wrong token with 401.
        bad_req = urllib.request.Request(
            f"http://127.0.0.1:{local_port}/relay/chat/completions",
            data=b'{"model":"test"}',
            headers={"Authorization": "Bearer wrong-token", "Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(bad_req, timeout=5)
        assert exc.value.code == 401

        # Reject non-/relay routes with 404.
        not_found_req = urllib.request.Request(
            f"http://127.0.0.1:{local_port}/other",
            data=b"{}",
            headers={"Authorization": f"Bearer {relay.relay_token}"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc2:
            urllib.request.urlopen(not_found_req, timeout=5)
        assert exc2.value.code == 404

        # Valid single-session relay token proxies and injects real upstream secret.
        ok_req = urllib.request.Request(
            f"http://127.0.0.1:{local_port}/relay/chat/completions",
            data=b'{"model":"test"}',
            headers={
                "Authorization": f"Bearer {relay.relay_token}",
                "Content-Type": "application/json",
                "Cookie": "remote-cookie",
                "X-Forwarded-Host": "other-host",
            },
            method="POST",
        )
        with urllib.request.urlopen(ok_req, timeout=5) as resp:
            assert resp.status == 200
            assert "X-Debug" not in resp.headers and "Set-Cookie" not in resp.headers
            data = json.loads(resp.read().decode("utf-8"))
            assert data == {"ok": True, "echo": "/v1/chat/completions"}

        assert len(received) == 1
        assert received[0]["auth"] == "Bearer super-real-upstream-secret"
        assert received[0]["cookie"] is None and received[0]["forwarded"] is None
        assert received[0]["body"] == '{"model":"test"}'
        stats = relay.stats()
        assert stats["requests"] == 1
        assert stats["rejected_auth"] == 1
        assert stats["last_status"] == 200

        for body, status in [
            (b'"echo"', 502), (b'"error"', 401), (b'"escaped"', 502),
            (b'"opaque"', 502), (b'"large"', 502),
        ]:
            ok_req.data = body
            with pytest.raises(urllib.error.HTTPError) as rejected:
                urllib.request.urlopen(ok_req, timeout=5)
            assert rejected.value.code == status
            assert "X-Debug" not in rejected.value.headers
            assert b"upstream-secret" not in rejected.value.read()

        # A provider with a custom endpoint can be configured explicitly.
        custom = ssh_relay.LoopbackRelayServer(
            f"http://127.0.0.1:{upstream_port}/custom/model/",
            upstream_headers={"x-api-key": "provider-key"},
        )
        try:
            custom_req = urllib.request.Request(
                f"http://127.0.0.1:{custom.start()}/relay",
                data=b"{}",
                headers={"x-api-key": custom.relay_token, "Content-Type": "application/json"},
            )
            with urllib.request.urlopen(custom_req, timeout=5) as resp:
                assert resp.status == 200 and "X-Debug" not in resp.headers
            assert received[-1]["path"] == "/custom/model/"
            assert received[-1]["x_api_key"] == "provider-key"
            assert received[-1]["auth"] is None
        finally:
            custom.close()
    finally:
        relay.close()
        upstream.shutdown()
        upstream.server_close()
        thread.join(timeout=2)


def test_relay_rejects_ambiguous_framing_and_unapproved_routes():
    relay = ssh_relay.LoopbackRelayServer("http://127.0.0.1:1/v1")
    local_port = relay.start()
    try:
        for method, path, headers, status in [
            ("POST", "/relay", [("Content-Length", "1"), ("Content-Length", "0")], 400),
            ("POST", "/relay", [("Content-Length", "-1")], 400),
            ("POST", "/relay", [("Content-Length", "99999999")], 413),
            ("POST", "/relay", [("Transfer-Encoding", "chunked")], 400),
            ("POST", "/relay", [("x-api-key", "second-token")], 401),
            ("GET", "/relay/models?debug=1", [], 404),
            ("GET", "/relay/../other", [], 404),
            ("GET", "/relay/accounts", [], 404),
            ("DELETE", "/relay/models", [], 405),
        ]:
            conn = http.client.HTTPConnection("127.0.0.1", local_port, timeout=3)
            try:
                conn.putrequest(method, path)
                conn.putheader("Authorization", f"Bearer {relay.relay_token}")
                conn.putheader("Content-Type", "application/json")
                for name, value in headers:
                    conn.putheader(name, value)
                conn.endheaders()
                with conn.getresponse() as response:
                    assert response.status == status
                    assert relay.relay_token.encode() not in response.read()
            finally:
                conn.close()
        assert relay.stats()["requests"] == 0
    finally:
        relay.close()


def test_cli_ssh_subcommands_dry_run_and_validation(monkeypatch, capsys):
    monkeypatch.setenv("TEST_UPSTREAM_KEY", "sk-secret-value")
    assert cli.main(["ssh", "tunnel", "engine.internal", "--local-port", "18080", "--dry-run"]) == 0
    tunnel_out = json.loads(capsys.readouterr().out)
    assert tunnel_out["local_url"] == "http://127.0.0.1:18080"
    assert "127.0.0.1:18080:127.0.0.1:8080" in tunnel_out["argv"]

    assert cli.main([
        "ssh", "relay", "kali-box",
        "--upstream-url", "https://api.example.com/v1",
        "--api-key-env", "TEST_UPSTREAM_KEY",
        "--remote-port", "51234",
        "--dry-run",
    ]) == 0
    relay_out = json.loads(capsys.readouterr().out)
    assert relay_out["remote_relay_url"] == "http://127.0.0.1:51234/relay"
    assert relay_out["secret_configured"] is True
    assert "sk-secret-value" not in json.dumps(relay_out)

    # Plaintext non-loopback upstream is refused.
    assert cli.main([
        "ssh", "relay", "kali-box",
        "--upstream-url", "http://10.0.0.5:8080",
        "--dry-run",
    ]) == 2


def test_live_ssh_requires_person_at_terminal(monkeypatch):
    def unexpected():
        pytest.fail("A refused command must never try to run ssh")

    monkeypatch.setattr(ssh_relay, "_find_ssh_binary", unexpected)
    monkeypatch.delenv("SHAKERSCAN_AGENT_NAME", raising=False)
    assert cli.main(["ssh", "tunnel", "example.test"]) == 3
    monkeypatch.setenv("SHAKERSCAN_AGENT_NAME", "agent")
    monkeypatch.setattr(ssh_relay.helper("_hunt_approve"), "_is_tty", lambda stream: True)
    cmd = ["ssh", "relay", "example.test", "--upstream-url", "https://api.example.test/v1"]
    assert cli.main(cmd) == 3
    assert cli.main(cmd + ["--dry-run"]) == 0


def test_cli_ssh_private_session_file_lifetime(monkeypatch, capsys):
    monkeypatch.setenv("TEST_KEY", "provider-credential")
    monkeypatch.setenv("TEST_KEY_ALIAS", "provider-credential")
    monkeypatch.setattr(ssh_relay.helper("_hunt_approve"), "person_at_terminal", lambda *streams: True)
    monkeypatch.setattr(ssh_relay, "_find_ssh_binary", lambda: "mock-ssh")
    monkeypatch.setattr(ssh_relay.LoopbackRelayServer, "start", lambda relay: 51880)
    files = []

    class FakeSSH:
        done = False

        def __init__(self, argv, env):
            assert "TEST_KEY" not in env and "TEST_KEY_ALIAS" not in env
            assert "provider-credential" not in str(argv)

        def poll(self):
            return 0 if self.done else None

        def wait(self):
            self.done = True
            out, err = capsys.readouterr()
            assert "Forwarding is unconfirmed" in out
            path = Path(out.split("Private local session token file: ")[1].splitlines()[0])
            files.append(path)
            if os.name == "posix":
                assert stat.S_IMODE(path.stat().st_mode) == 0o600
                assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
            token = path.read_text(encoding="ascii").strip()
            assert token and token not in out + err
            assert "provider-credential" not in out + err
            return 0

    monkeypatch.setattr(ssh_relay.subprocess, "Popen", FakeSSH)
    cmd = ["ssh", "relay", "host", "--api-key-env", "TEST_KEY", "--upstream-url", "https://api.example.test/v1"]
    assert cli.main(cmd) == 0
    assert len(files) == 1 and not files[0].parent.exists()
    monkeypatch.setenv("TEST_KEY", "provider-credential\ninvalid")
    assert cli.main(cmd) == 2
    out, err = capsys.readouterr()
    assert "provider-credential" not in out + err
