"""Tests for first-class `shakerscan credentials` CLI commands (list, create, edit, share, unshare)."""
from __future__ import annotations

import io
import json
from pathlib import Path
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
for path in (ROOT, ROOT / "scripts", ROOT / "client" / "src"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

import v2_cli  # noqa: E402
from shakerscan import cli as client_cli  # noqa: E402


TARGET_ID = str(uuid.uuid4())
PROFILE_ID = str(uuid.uuid4())


class _FakeCredentialClient:
    def __init__(self):
        self.calls: list[tuple[str, str, object]] = []

    def get(self, path: str):
        self.calls.append(("GET", path, None))
        if path.startswith("/targets/lookup?"):
            return {"target": {"id": TARGET_ID, "url": "https://mriyaamrclub.com", "name": "mriyaamrclub.com"}}
        if path == f"/credential-profiles/{PROFILE_ID}":
            return {
                "profile": {
                    "id": PROFILE_ID,
                    "target_id": TARGET_ID,
                    "target_kind": "web",
                    "auth_kind": "form_login",
                    "name": "s",
                    "record_version": 3,
                    "home_target_locator": "https://mriyaamrclub.com",
                    "configuration": {"endpoint_url": "/admin", "endpoint_configured": True},
                }
            }
        if path.startswith("/credential-profiles/capabilities?"):
            return {
                "capabilities": [
                    {"name": "web.probe", "requires_active_approval": False},
                    {"name": "http.request", "requires_active_approval": False},
                    {"name": "templates.scan", "requires_active_approval": True},
                ],
                "safe_defaults": ["web.probe", "http.request"],
            }
        if path.startswith("/credential-profiles"):
            return {"profiles": [{"id": PROFILE_ID, "name": "s"}], "count": 1}
        raise AssertionError(f"unexpected GET {path}")

    def post(self, path: str, payload=None, **_kwargs):
        self.calls.append(("POST", path, payload))
        if path == "/scope/evaluate":
            return {"receipt_id": "scope-1"}
        if path == "/approvals":
            return {"approval_receipt_id": "approval-1"}
        if path == "/credential-profiles":
            return {"profile": {"id": PROFILE_ID, "name": payload["name"]}}
        if path == f"/credential-profiles/{PROFILE_ID}/grants":
            return {"grant": {"target_id": payload["target_id"], "active": True}}
        if path == f"/credential-profiles/{PROFILE_ID}/rotate":
            return {"profile": {"id": PROFILE_ID, "current_version": 2}}
        raise AssertionError(f"unexpected POST {path}")

    def patch(self, path: str, payload=None, **_kwargs):
        self.calls.append(("PATCH", path, payload))
        return {"profile": {"id": PROFILE_ID, "record_version": 4, **dict(payload or {})}}

    def delete(self, path: str):
        self.calls.append(("DELETE", path, None))
        return {"grant": {"target_id": TARGET_ID, "active": False}}


def test_credentials_command_is_registered_in_standalone_client():
    assert "credentials" in client_cli.CLIENT_COMMANDS
    assert "credentials" in client_cli.COMMANDS
    assert "credentials" in client_cli.FORWARDING_COMMANDS


def test_credentials_edit_updates_endpoint_and_capabilities_without_json_file(monkeypatch, capsys):
    fake = _FakeCredentialClient()
    monkeypatch.setattr(v2_cli, "ApiClient", lambda *_args, **_kwargs: fake)

    rc = v2_cli.main([
        "--api-url", "http://127.0.0.1:8080",
        "credentials", "edit", PROFILE_ID,
        "--endpoint", "/login",
        "--name", "Admin login",
        "--allow-all-capabilities",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["profile"]["endpoint_url"] == "/login"
    patch_calls = [call for call in fake.calls if call[0] == "PATCH"]
    assert len(patch_calls) == 1
    assert patch_calls[0][1] == f"/credential-profiles/{PROFILE_ID}"
    assert patch_calls[0][2] == {
        "expected_record_version": 3,
        "name": "Admin login",
        "endpoint_url": "/login",
        "allowed_capabilities": ["http.request", "templates.scan", "web.probe"],
        "allow_active_capabilities": True,
        "approval_receipt_id": "approval-1",
    }


def test_credentials_create_list_and_share_resolve_target_urls(monkeypatch, capsys):
    fake = _FakeCredentialClient()
    monkeypatch.setattr(v2_cli, "ApiClient", lambda *_args, **_kwargs: fake)
    monkeypatch.setattr(sys, "stdin", io.StringIO("fixture-password\n"))

    rc = v2_cli.main([
        "--api-url", "http://127.0.0.1:8080",
        "credentials", "create",
        "--target", "https://www.mriyaamrclub.com",
        "--name", "Admin",
        "--kind", "form_login",
        "--username", "admin",
        "--endpoint", "/login",
        "--secret-stdin",
    ])
    assert rc == 0
    capsys.readouterr()
    create_calls = [call for call in fake.calls if call[0] == "POST" and call[1] == "/credential-profiles"]
    assert len(create_calls) == 1
    assert create_calls[0][2]["target_id"] == TARGET_ID
    assert create_calls[0][2]["endpoint_url"] == "/login"
    assert create_calls[0][2]["secret"] == "fixture-password"

    rc = v2_cli.main(["--api-url", "http://127.0.0.1:8080", "credentials", "list", "--target", "https://mriyaamrclub.com"])
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["count"] == 1

    rc = v2_cli.main(["--api-url", "http://127.0.0.1:8080", "credentials", "share", PROFILE_ID, "--target", "https://mriyaamrclub.com"])
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["grant"]["target_id"] == TARGET_ID

    rc = v2_cli.main(["--api-url", "http://127.0.0.1:8080", "credentials", "unshare", PROFILE_ID, "--target", "https://mriyaamrclub.com"])
    assert rc == 0
    assert any(call == ("DELETE", f"/credential-profiles/{PROFILE_ID}/grants/{TARGET_ID}", None) for call in fake.calls)
