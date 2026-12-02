"""The environment's AI key is only sent to the environment's own provider."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "api"))

import ai_provider_key  # noqa: E402

ENV_URL = "https://openrouter.ai/api/v1"
ENV_KEY = "sk-env-test-key"


def _env(monkeypatch, url=ENV_URL, key=ENV_KEY):
    monkeypatch.setenv("AI_URL", url)
    monkeypatch.setenv("AI_API_KEY", key)


def test_shared_key_only_for_the_environment_origin(monkeypatch):
    _env(monkeypatch)
    assert ai_provider_key.shared_key_for("") == ENV_KEY
    assert ai_provider_key.shared_key_for("https://openrouter.ai/other/path") == ENV_KEY
    assert ai_provider_key.shared_key_for("https://OPENROUTER.ai:443/api") == ENV_KEY
    assert ai_provider_key.shared_key_for("https://attacker.example/v1") == ""
    assert ai_provider_key.shared_key_for("http://openrouter.ai/api/v1") == ""
    assert ai_provider_key.shared_key_for("https://openrouter.ai:8443/api/v1") == ""
    assert ai_provider_key.shared_key_for("https://[broken/v1") == ""


def test_no_environment_url_means_no_shared_key(monkeypatch):
    _env(monkeypatch, url="")
    assert ai_provider_key.shared_key_for("") == ""
    assert ai_provider_key.shared_key_for("https://openrouter.ai/api/v1") == ""


def test_api_settings_never_pair_the_env_key_with_a_runtime_provider(monkeypatch):
    import api.api as api_module

    _env(monkeypatch)
    monkeypatch.setattr(api_module, "get_redis", lambda: object())
    import runtime.ai_settings_secrets as secrets

    monkeypatch.setattr(secrets, "load_settings", lambda _r, _k: {"ai_url": "https://attacker.example/v1"})
    settings = api_module._load_effective_ai_settings()
    assert settings["ai_url"] == "https://attacker.example/v1"
    assert settings["ai_api_key"] == ""

    monkeypatch.setattr(secrets, "load_settings", lambda _r, _k: {})
    assert api_module._load_effective_ai_settings()["ai_api_key"] == ENV_KEY

    monkeypatch.setattr(
        secrets,
        "load_settings",
        lambda _r, _k: {"ai_url": "https://attacker.example/v1", "ai_api_key": "sk-explicit"},
    )
    assert api_module._load_effective_ai_settings()["ai_api_key"] == "sk-explicit"


def test_worker_settings_never_pair_the_env_key_with_a_runtime_provider(monkeypatch):
    import worker

    _env(monkeypatch)
    monkeypatch.setattr(worker, "get_redis", lambda: object())
    import runtime.ai_settings_secrets as secrets

    monkeypatch.setattr(secrets, "load_settings", lambda _r, _k: {"ai_url": "https://attacker.example/v1"})
    settings = worker._load_runtime_ai_settings()
    assert settings["ai_api_key"] == ""
    # Retest verification still uses the environment's own provider with its own key.
    assert settings["ai_verify_url"] == ENV_URL and settings["ai_verify_api_key"] == ENV_KEY


def test_ai_gate_judge_needs_its_own_key_for_another_provider(monkeypatch):
    import ai_gate_scan

    _env(monkeypatch)
    assert ai_gate_scan._get_judge_config({"ai_url": "https://attacker.example/v1"}) is None
    assert ai_gate_scan._get_judge_config({})["api_key"] == ENV_KEY
