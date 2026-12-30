"""Unit tests for Phase 3 Hunt capability unlocks, header warnings, http.concurrent_batch, and skills."""
from __future__ import annotations

import asyncio
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
API_DIR = ROOT / "api"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(API_DIR) not in sys.path:
    sys.path.append(str(API_DIR))

from api import agent_tools
from api.capabilities.http_batch import (
    batch_uses_write_method,
    execute_concurrent_http_batch,
    expand_concurrent_batch_requests,
)
from api.hunt.permission_bounds import CAPABILITY_FLAGS
from api.hunt.request_verification import admission_refusal
from api.hunt.skills import list_core_guides, load_skill_library, read_core_guide
from api.hunt.start_contract import normalize_hunt_start_payload
from api.runtime.capability_registry import CAPABILITY_REGISTRY
from api.runtime.hunt_http_contract import validate_http_request_input
from api.runtime.models import TargetBinding


def test_classify_request_headers_unlocks_proxy_and_crafted_auth_safely():
    headers = {
        "Authorization": "Bearer eyJhbGciOiJub25lIn0.e30.",
        "Cookie": "session=test",
        "X-API-Key": "synthetic-test",
        "X-Original-URL": "/admin",
        "X-HTTP-Method-Override": "DELETE",
        "X-Forwarded-For": "127.0.0.1",
        "Host": "evil.example",
        "Proxy-Authorization": "Basic abc",
    }
    # Default: all blocked
    accepted, rejected = agent_tools.classify_request_headers(headers)
    assert accepted == {}
    assert set(rejected.keys()) == {k.lower() for k in headers}

    # All active flags unlocked: synthetic auth + proxy overrides + identity allowed; framing & proxy-auth STILL blocked!
    accepted2, rejected2 = agent_tools.classify_request_headers(
        headers,
        allow_identity_headers=True,
        allow_proxy_override_headers=True,
        allow_crafted_auth_headers=True,
    )
    assert "Authorization" in accepted2
    assert "Cookie" in accepted2
    assert "X-API-Key" in accepted2
    assert "X-Original-URL" in accepted2
    assert "X-HTTP-Method-Override" in accepted2
    assert "X-Forwarded-For" in accepted2
    assert "host" in rejected2 and rejected2["host"] == "executor_owned_header"
    assert "proxy-authorization" in rejected2 and rejected2["proxy-authorization"] == "managed_principal_required"


def test_capability_flags_include_full_hunt_and_header_flags():
    for flag in ("identity-headers", "proxy-headers", "crafted-auth-headers", "auth-path-probes", "full-hunt"):
        assert flag in CAPABILITY_FLAGS
    assert "allow_crafted_auth_headers" in CAPABILITY_FLAGS["full-hunt"]
    assert "allow_proxy_override_headers" in CAPABILITY_FLAGS["full-hunt"]
    assert "allow_identity_headers" in CAPABILITY_FLAGS["full-hunt"]
    assert "allow_auth_path_probes" in CAPABILITY_FLAGS["full-hunt"]


def test_active_hunt_start_defaults_probing_flags_on_and_allows_narrowing():
    contract = normalize_hunt_start_payload({
        "schema_version": "hunt-start/v2",
        "target_id": "11111111-1111-1111-1111-111111111111",
        "target_kind": "web",
        "goal": "Active web Hunt",
        "policy": {
            "active_testing": True,
            "authorization_confirmed": True,
            "approval_receipt_id": "receipt-1",
        },
    })
    assert contract.policy.allow_proxy_override_headers is True
    assert contract.policy.allow_crafted_auth_headers is True
    assert contract.policy.allow_auth_path_probes is True
    assert contract.policy.allow_identity_headers is False  # explicit opt-in preserved

    narrowed = normalize_hunt_start_payload({
        "schema_version": "hunt-start/v2",
        "target_id": "11111111-1111-1111-1111-111111111111",
        "target_kind": "web",
        "goal": "Narrowed active Hunt",
        "policy": {
            "active_testing": True,
            "allow_crafted_auth_headers": False,
            "allow_proxy_override_headers": False,
            "allow_auth_path_probes": False,
            "authorization_confirmed": True,
            "approval_receipt_id": "receipt-1",
        },
    })
    assert narrowed.policy.allow_crafted_auth_headers is False
    assert narrowed.policy.allow_proxy_override_headers is False
    assert narrowed.policy.allow_auth_path_probes is False


def test_http_request_accepts_json_array_for_graphql_batching():
    payload = {"method": "POST", "path": "/graphql", "json_body": [{"query": "{ __typename }"}, {"query": "{ me { id } }"}]}
    validate_http_request_input(payload)
    CAPABILITY_REGISTRY.validate_input("http.request", payload)


def test_request_verify_unlocks_post_ssrf_traversal_and_login_sqli_when_enabled():
    conservative = {"active_testing": True, "allow_state_changing_http": True, "allow_auth_path_probes": False}
    unlocked = {"active_testing": True, "allow_state_changing_http": True, "allow_auth_path_probes": True}

    post_ssrf = {"check": "ssrf", "method": "POST", "path": "/api/webhook", "parameter": "url", "json_body": {"url": "http://example.test"}}
    post_trav = {"check": "path_traversal", "method": "POST", "path": "/api/export", "parameter": "file", "json_body": {"file": "report.pdf"}}
    login_sqli = {"check": "sql_injection", "method": "POST", "path": "/rest/user/login", "parameter": "email", "json_body": {"email": "a@b.c", "password": "x"}}

    assert admission_refusal(post_ssrf, conservative) is not None
    assert admission_refusal(post_trav, conservative) is not None
    assert admission_refusal(login_sqli, conservative) is not None

    assert admission_refusal(post_ssrf, unlocked) is None
    assert admission_refusal(post_trav, unlocked) is None
    assert admission_refusal(login_sqli, unlocked) is None


def test_http_concurrent_batch_validation_and_execution(monkeypatch):
    spec = CAPABILITY_REGISTRY.require("http.concurrent_batch")
    assert spec is not None and spec.planner_visible is True
    expanded = expand_concurrent_batch_requests({
        "request": {"method": "POST", "path": "/api/redeem", "json_body": {"code": "SAVE10"}},
        "count": 4,
    })
    assert len(expanded) == 4
    assert batch_uses_write_method({"request": {"method": "POST", "path": "/api/redeem"}, "count": 2}) is True
    assert batch_uses_write_method({"request": {"method": "GET", "path": "/api/ping"}, "count": 2}) is False

    async def fake_exec(base_url, item, **kwargs):
        return {
            "ok": True,
            "response": {"status": 200, "body_sha256": "abc123", "body_bytes": 12, "body_sample": '{"ok":true}'},
        }

    monkeypatch.setattr("api.capabilities.http_batch.execute_bound_http_request", fake_exec)
    target = TargetBinding(
        target_id="t1",
        target_kind="web",
        canonical_host="example.test",
        allowed_origins=("http://example.test",),
        allowed_addresses=("127.0.0.1",),
    )
    res = asyncio.run(execute_concurrent_http_batch(
        "http://example.test",
        {"request": {"method": "POST", "path": "/api/redeem", "json_body": {"code": "SAVE10"}}, "count": 3},
        target=target,
        policy={"active_testing": True, "allow_state_changing_http": True},
    ))
    assert res["ok"] is True
    obs = res["observation"]
    assert obs["total_requests"] == 3
    assert obs["write_2xx_count"] == 3
    assert obs["race_anomaly_signal"] is True
    assert res["budget_consumed"]["http_requests"] == 3


def test_hunt_skills_library_core_guides_and_new_cloudflare_adapted_modules():
    guides = list_core_guides()
    assert len(guides) >= 7
    guide = read_core_guide("02-tool-execution-safety")
    assert "02-tool-execution-safety.md" == guide["filename"]
    assert len(guide["content"]) > 100

    lib = load_skill_library()
    assert lib.catalog_status == "ready"
    assert lib.require("skill.web.http-request-smuggling-and-desync-testing").bindable is True
    assert lib.require("skill.web.race-condition-concurrency-and-idempotency-testing").support == "supported"
    assert lib.require("skill.web.rate-limit-resource-consumption-and-automation-abuse-testing").support == "supported"
    for new_id in (
        "skill.web.modern-auth-mfa-passkey-and-federated-identity",
        "skill.web.data-isolation-derived-views-and-lifecycle",
        "skill.web.ai-llm-and-mcp-agent-target-testing",
        "skill.web.framework-security-defaults-and-parser-disagreements",
    ):
        spec = lib.require(new_id)
        assert spec.bindable is True
        assert spec.support == "supported"
