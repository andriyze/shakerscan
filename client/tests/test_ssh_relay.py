"""Tests for zero-secret SSH tunnel, loopback relay, and ~/.ssh/config discovery."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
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
    # Remote port-forward sessions must not share ControlMaster.
    assert "ControlMaster=auto" not in relay_args

    for bad_host in ("-oProxyCommand=id", "host;id", "bad host", ""):
        with pytest.raises(cli.ClientError):
            ssh_relay.build_ssh_args(host=bad_host)

    with pytest.raises(cli.ClientError):
        ssh_relay.build_ssh_args(host="valid.host", user="-root")

    with pytest.raises(cli.ClientError):
        ssh_relay.build_ssh_args(host="valid.host", port=70000)


def test_loopback_relay_enforces_token_and_injects_upstream_secret():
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
                "body": body.decode("utf-8"),
            })
            payload = json.dumps({"ok": True, "echo": self.path}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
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
            },
            method="POST",
        )
        with urllib.request.urlopen(ok_req, timeout=5) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert data == {"ok": True, "echo": "/v1/chat/completions"}

        assert len(received) == 1
        assert received[0]["auth"] == "Bearer super-real-upstream-secret"
        assert received[0]["body"] == '{"model":"test"}'
        stats = relay.stats()
        assert stats["requests"] == 1
        assert stats["rejected_auth"] == 1
        assert stats["last_status"] == 200
    finally:
        relay.close()
        upstream.shutdown()
        upstream.server_close()
        thread.join(timeout=2)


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
