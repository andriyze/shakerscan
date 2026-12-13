"""Tests for first-class `shakerscan credentials` CLI commands (list, create, edit, share, unshare)."""
from __future__ import annotations

import io
import json
from pathlib import Path
import re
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
    def __init__(self, *, allowed_capabilities=None, endpoint_scope="relative_path", endpoint_url="/admin"):
        self.calls: list[tuple[str, str, object]] = []
        self.allowed_capabilities = list(allowed_capabilities or ["web.probe", "http.request"])
        self.endpoint_scope = endpoint_scope
        self.endpoint_url = endpoint_url

    def get(self, path: str):
        self.calls.append(("GET", path, None))
        if path.startswith("/targets/lookup?"):
            return {"target": {"id": TARGET_ID, "url": "https://mriyaamrclub.com", "name": "mriyaamrclub.com"}}
        if path == f"/targets/{TARGET_ID}/asset":
            return {"target": {"id": TARGET_ID, "url": "https://mriyaamrclub.com", "locator": "mriyaamrclub.com"}}
        if path == f"/credential-profiles/{PROFILE_ID}":
            config = {
                "endpoint_configured": True,
                "endpoint_path": "/admin",
                "endpoint_scope": self.endpoint_scope,
            }
            if self.endpoint_url is not None:
                config["endpoint_url"] = self.endpoint_url
            return {
                "profile": {
                    "id": PROFILE_ID,
                    "target_id": TARGET_ID,
                    "target_kind": "web",
                    "auth_kind": "form_login",
                    "name": "s",
                    "record_version": 3,
                    "home_target_locator": "https://mriyaamrclub.com",
                    "allowed_capabilities": self.allowed_capabilities,
                    "configuration": config,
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
        if path == "/arsenal/scope/preview":
            assert payload["url"] == "https://mriyaamrclub.com"
            assert payload["allowed_hosts"] == ["mriyaamrclub.com"]
            assert payload["target_id"] == TARGET_ID
            return {"scope_receipt": {"receipt_id": "scope-1", "verdict": "needs_approval"}}
        if path == "/arsenal/approvals":
            assert payload["scope_receipt_id"] == "scope-1"
            assert payload["risk_tier"] == "credential"
            assert "action_name" not in payload
            assert "expires_at" in payload
            return {"approval_receipt": {"id": "approval-1"}}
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


def test_every_credentials_cli_route_exists_in_openapi_manifest(monkeypatch, capsys):
    manifest = json.loads((ROOT / "docs/generated/public-openapi-manifest.json").read_text())
    patterns = [
        (key.split(" ", 1)[0], re.compile("^" + re.sub(r"\{[^/]+\}", r"[^/]+", key.split(" ", 1)[1]) + "$"))
        for key in manifest["operations"]
    ]
    fake = _FakeCredentialClient()
    monkeypatch.setattr(v2_cli, "ApiClient", lambda *_args, **_kwargs: fake)
    rc = v2_cli.main([
        "--api-url", "http://127.0.0.1:8080",
        "credentials", "edit", PROFILE_ID,
        "--endpoint", "/login",
        "--allow-all-capabilities",
    ])
    assert rc == 0
    capsys.readouterr()
    for method, path, _payload in fake.calls:
        base = path.split("?", 1)[0]
        assert any(m == method and rx.match(base) for m, rx in patterns), f"CLI called nonexistent route {method} {path}"


def test_credentials_edit_narrowing_active_capabilities_needs_no_new_approval(monkeypatch, capsys):
    fake = _FakeCredentialClient(allowed_capabilities=["web.probe", "http.request", "templates.scan"])
    monkeypatch.setattr(v2_cli, "ApiClient", lambda *_args, **_kwargs: fake)
    rc = v2_cli.main([
        "--api-url", "http://127.0.0.1:8080",
        "credentials", "edit", PROFILE_ID,
        "--capabilities", "web.probe,templates.scan",
    ])
    assert rc == 0
    capsys.readouterr()
    assert not any(call[1] == "/arsenal/approvals" for call in fake.calls)
    patch_calls = [call for call in fake.calls if call[0] == "PATCH"]
    assert patch_calls[0][2]["allow_active_capabilities"] is False
    assert "approval_receipt_id" not in patch_calls[0][2]


def test_credentials_rotate_refuses_to_strip_absolute_endpoint_origin(monkeypatch, capsys):
    fake = _FakeCredentialClient(endpoint_scope="absolute_url", endpoint_url=None)
    monkeypatch.setattr(v2_cli, "ApiClient", lambda *_args, **_kwargs: fake)
    monkeypatch.setattr(sys, "stdin", io.StringIO("new-password\n"))
    rc = v2_cli.main([
        "--api-url", "http://127.0.0.1:8080",
        "credentials", "rotate", PROFILE_ID,
        "--secret-stdin",
    ])
    assert rc == 2
    err = capsys.readouterr().err
    assert "absolute login/token URL" in err
    assert not any(call[1].endswith("/rotate") for call in fake.calls)


def test_credentials_edit_updates_metadata_and_partial_secret_together(monkeypatch, capsys):
    fake = _FakeCredentialClient()
    monkeypatch.setattr(v2_cli, "ApiClient", lambda *_args, **_kwargs: fake)
    monkeypatch.setattr(sys, "stdin", io.StringIO("new-secret-pw\n"))
    rc = v2_cli.main([
        "--api-url", "http://127.0.0.1:8080",
        "credentials", "edit", PROFILE_ID,
        "--name", "Edited Hub",
        "--endpoint", "/hub/login",
        "--username", "hub-user",
        "--secret-stdin",
    ])
    assert rc == 0
    capsys.readouterr()
    patch_calls = [call for call in fake.calls if call[0] == "PATCH"]
    rotate_calls = [call for call in fake.calls if call[0] == "POST" and call[1].endswith("/rotate")]
    assert len(patch_calls) == 1
    assert patch_calls[0][2]["name"] == "Edited Hub"
    assert patch_calls[0][2]["endpoint_url"] == "/hub/login"
    assert len(rotate_calls) == 1
    assert rotate_calls[0][2]["preserve_unchanged"] is True
    assert rotate_calls[0][2]["username"] == "hub-user"
    assert rotate_calls[0][2]["secret"] == "new-secret-pw"
    assert rotate_calls[0][2]["expected_record_version"] == 4


def test_credentials_edit_username_only_skips_patch_and_preserves_password(monkeypatch, capsys):
    fake = _FakeCredentialClient()
    monkeypatch.setattr(v2_cli, "ApiClient", lambda *_args, **_kwargs: fake)
    rc = v2_cli.main([
        "--api-url", "http://127.0.0.1:8080",
        "credentials", "edit", PROFILE_ID,
        "--username", "only-user-changed",
    ])
    assert rc == 0
    capsys.readouterr()
    assert not any(call[0] == "PATCH" for call in fake.calls)
    rotate_calls = [call for call in fake.calls if call[0] == "POST" and call[1].endswith("/rotate")]
    assert len(rotate_calls) == 1
    assert rotate_calls[0][2]["preserve_unchanged"] is True
    assert rotate_calls[0][2]["username"] == "only-user-changed"
    assert "secret" not in rotate_calls[0][2]
