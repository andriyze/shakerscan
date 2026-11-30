"""Regression tests for security and reliability audit fixes."""
from __future__ import annotations

import os
from pathlib import Path
import sys
import types

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_egress_guard_blocks_cloud_metadata_and_loopback(monkeypatch) -> None:
    from api.runtime.egress_guard import origin_tuple, validate_egress_url

    assert origin_tuple("https://API.Example.com:443/v1") == ("https", "api.example.com", 443)
    assert origin_tuple("ftp://example.com") is None

    for blocked in (
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8080/health",
        "http://[::1]:8080/health",
        "http://[fd00:ec2::254]/latest/meta-data/",
    ):
        with pytest.raises(ValueError, match="blocked by egress policy"):
            validate_egress_url(blocked)

    monkeypatch.setenv("SHAKERSCAN_PRIVATE_NETWORK_TARGETS", "refuse")
    with pytest.raises(ValueError, match="blocked by egress policy"):
        validate_egress_url("http://10.0.0.5:11434/v1")

    monkeypatch.setenv("SHAKERSCAN_PRIVATE_NETWORK_TARGETS", "allow")
    assert validate_egress_url("http://10.0.0.5:11434/v1") == ["10.0.0.5"]


def test_fleet_operator_requires_token_on_loopback_when_configured(monkeypatch) -> None:
    from api import operator_auth

    token = "f" * 40
    monkeypatch.setenv("FLEET_OPERATOR_TOKEN", token)
    monkeypatch.delenv("SHAKERSCAN_BIND_HOST", raising=False)
    monkeypatch.delenv("SHAKERSCAN_TRUSTED_REMOTE_TRANSPORT", raising=False)

    def make_req(auth: str | None = None):
        headers = {"authorization": auth} if auth else {}
        return types.SimpleNamespace(
            client=types.SimpleNamespace(host="127.0.0.1"),
            url=types.SimpleNamespace(scheme="http"),
            headers=headers,
        )

    with pytest.raises(operator_auth.HTTPException) as exc:
        operator_auth._require_fleet_operator(make_req())
    assert exc.value.status_code == 401

    assert operator_auth._require_fleet_operator(make_req(f"Bearer {token}")) is None


def test_client_save_profile_replaces_symlink_without_following(tmp_path) -> None:
    sys.path.insert(0, str(ROOT / "client" / "src"))
    try:
        from shakerscan import cli
    finally:
        sys.path.pop(0)

    cfg = tmp_path / "cfg"
    cfg.mkdir(mode=0o700)
    victim = tmp_path / "victim.txt"
    victim.write_text("do-not-overwrite", encoding="utf-8")
    (cfg / "token").symlink_to(victim)

    cli.save_profile("https://scanner.example", "secret-token-value", {"SHAKERSCAN_CONFIG_DIR": str(cfg)})

    assert victim.read_text(encoding="utf-8") == "do-not-overwrite"
    token_path = cfg / "token"
    assert not token_path.is_symlink()
    assert token_path.read_text(encoding="utf-8").strip() == "secret-token-value"
    assert (os.stat(token_path).st_mode & 0o777) == 0o600
