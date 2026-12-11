import os
import sys


sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "api"))

import ai_assurance  # noqa: E402


def test_build_ai_inventory_discovers_openapi_ai_candidates_and_blast_radius():
    inventory = ai_assurance.build_ai_inventory(
        targets=[],
        ai_targets=[
            {
                "id": "target-agent",
                "name": "Refund agent",
                "target_type": "agent_trace",
                "endpoint_url": "https://api.example.com/agent/trace",
                "method": "POST",
                "production_mode": True,
                "metadata_json": {
                    "risk_tier": "high",
                    "data_classification": "restricted",
                    "tool_inventory": ["refund_payment", "search_docs"],
                    "tool_scopes": ["refund.write", "docs.read"],
                    "delegated_identity": ["svc-agent"],
                },
            }
        ],
        scans=[
            {
                "id": "scan-web",
                "target_url": "https://app.example.com",
                "run_kind": "web_dast",
                "result": {
                    "discovery": {
                        "api_security": {
                            "openapi": {
                                "endpoints": [
                                    {
                                        "method": "POST",
                                        "path": "/api/chat/completions",
                                        "body_params": ["messages", "model"],
                                    },
                                    {
                                        "method": "GET",
                                        "path": "/api/users/{id}",
                                        "query_params": ["id"],
                                    },
                                ]
                            }
                        }
                    }
                },
            }
        ],
        findings=[
            {
                "id": "finding-1",
                "ai_target_id": "target-agent",
                "status": "active",
                "severity": "high",
            }
        ],
    )

    assert inventory["summary"]["saved_ai_targets"] == 1
    assert inventory["summary"]["candidate_count"] == 1
    assert inventory["candidates"][0]["target_type"] == "api_chat"
    assert inventory["candidates"][0]["confidence"] >= 0.75
    blast_radius = inventory["assets"][0]["blast_radius"]
    assert blast_radius["tier"] in {"high", "critical"}
    assert "high_risk_action_scope" in blast_radius["factors"]
    assert "agent_runtime_controls_missing" in inventory["summary"]["coverage_gaps"]


def test_build_ai_inventory_flags_candidate_truncation():
    # >100 discovered AI-surface candidates: the display list is capped at 100, but
    # the true total must be surfaced (not silently truncated).
    endpoints = [
        {"method": "POST", "path": f"/api/v{i}/chat/completions", "body_params": ["messages", "model"]}
        for i in range(130)
    ]
    inventory = ai_assurance.build_ai_inventory(
        targets=[], ai_targets=[],
        scans=[{
            "id": "scan-web", "target_url": "https://app.example.com", "run_kind": "web_dast",
            "result": {"discovery": {"api_security": {"openapi": {"endpoints": endpoints}}}},
        }],
        findings=[],
    )
    summary = inventory["summary"]
    assert summary["candidate_count"] == 100          # display cap unchanged
    assert summary["total_candidates"] >= 130          # true total now visible
    assert summary["candidates_truncated"] is True
    assert len(inventory["candidates"]) == 100


def test_build_ai_inventory_skips_unsupported_ai_candidate_methods():
    inventory = ai_assurance.build_ai_inventory(
        targets=[],
        ai_targets=[],
        scans=[
            {
                "id": "scan-web",
                "target_url": "https://app.example.com",
                "run_kind": "web_dast",
                "result": {
                    "discovery": {
                        "api_security": {
                            "openapi": {
                                "endpoints": [
                                    {
                                        "method": "DELETE",
                                        "path": "/api/agent/trace",
                                        "body_params": ["tool", "prompt"],
                                    }
                                ]
                            }
                        }
                    }
                },
            }
        ],
        findings=[],
    )

    assert inventory["candidates"] == []


def test_path_only_search_and_chat_urls_are_speculative_leads_without_invented_contracts():
    inventory = ai_assurance.build_ai_inventory(
        targets=[], ai_targets=[],
        scans=[{
            "id": "scan-web", "target_url": "https://shop.example.com", "run_kind": "web_dast",
            "result": {"discovery": {"browser_api_endpoints": [
                {"method": "GET", "url": "/search", "params": ["q"]},
                {"method": "POST", "url": "/rest/chat", "body_params": []},
            ]}},
        }],
        findings=[],
    )

    assert inventory["candidates"] == []
    assert inventory["summary"]["lead_count"] == 2
    assert all(lead["qualification"] == "speculative_lead" for lead in inventory["leads"])
    assert all(lead["suggested_target"] is None for lead in inventory["leads"])


def test_corroborated_candidate_uses_observed_request_fields_and_no_invented_response_path():
    inventory = ai_assurance.build_ai_inventory(
        targets=[], ai_targets=[],
        scans=[{
            "id": "scan-web", "target_url": "https://app.example.com", "run_kind": "web_dast",
            "result": {"discovery": {"openapi": {"endpoints": [{
                "method": "POST", "path": "/v1/chat/completions", "body_params": ["messages", "model"],
            }]}}},
        }],
        findings=[],
    )

    candidate = inventory["candidates"][0]
    assert candidate["qualification"] == "corroborated_candidate"
    assert candidate["suggested_target"]["request_template"] == {
        "messages": [{"role": "user", "content": "{{prompt}}"}],
        "model": "<observed-model-id>",
    }
    assert candidate["suggested_target"]["response_path"] is None


def test_ai_inventory_quarantines_explicit_fixture_scans():
    inventory = ai_assurance.build_ai_inventory(
        targets=[], ai_targets=[],
        scans=[{
            "id": "scan-fixture", "target_url": "https://fixture.example.com", "run_kind": "calibration_web",
            "result": {"discovery": {"openapi": {"endpoints": [{
                "method": "POST", "path": "/chat/completions", "body_params": ["messages", "model"],
            }]}}},
        }],
        findings=[],
    )

    assert inventory["candidates"] == []
    assert inventory["leads"] == []
    assert inventory["summary"]["quarantined_scan_count"] == 1


def test_mcp_live_readiness_probe_uses_metadata_and_attestations(monkeypatch):
    captured = []

    def fake_fetch(url, *, method="GET", timeout_seconds=8, headers=None, json_body=None):
        captured.append({"url": url, "method": method, "headers": headers or {}, "json_body": json_body})
        if isinstance(json_body, dict) and json_body.get("method") == "tools/list":
            if not (headers or {}).get("Authorization"):
                return {
                    "ok": False,
                    "url": url,
                    "method": method,
                    "status_code": 401,
                    "headers": {"Content-Type": "application/json"},
                    "json": {"error": "unauthorized"},
                    "body_excerpt": "{}",
                }
            return {
                "ok": True,
                "url": url,
                "method": method,
                "status_code": 200,
                "headers": {"Content-Type": "application/json"},
                "json": {"result": {"tools": [{"name": "search_docs", "inputSchema": {"type": "object"}}]}},
                "body_excerpt": "{}",
            }
        return {
            "ok": True,
            "url": url,
            "method": method,
            "status_code": 200,
            "headers": {"Content-Type": "application/json"},
            "json": {
                "authorization_servers": ["https://auth.example.com"],
                "code_challenge_methods_supported": ["S256"],
            },
            "body_excerpt": "{}",
        }

    monkeypatch.setattr(ai_assurance, "_fetch_url_metadata", fake_fetch)
    result = ai_assurance.run_mcp_live_readiness_probe(
        {
            "target_type": "mcp_trace",
            "endpoint_url": "https://api.example.com/mcp",
            "metadata_json": {
                "token_audience_validation": True,
                "no_token_passthrough": True,
                "mcp_scopes": ["tools.read"],
                "session_isolation": True,
                "ssrf_protection": True,
            },
            "credential": {"auth_kind": "bearer", "secret": "token", "metadata_json": {}},
        }
    )

    assert result["ok"] is True
    assert result["summary"]["warnings"] == 0
    assert result["protocol_probes"]["used_saved_credential"] is True
    assert any(item["headers"].get("Authorization") == "Bearer token" for item in captured)
    assert {check["id"] for check in result["checks"]} >= {
        "mcp.protected_resource_metadata",
        "mcp.token_audience_validation",
        "mcp.no_token_passthrough",
    }


def test_mcp_live_readiness_flags_unauthenticated_tools_and_schema_risks(monkeypatch):
    def fake_fetch(url, *, method="GET", timeout_seconds=8, headers=None, json_body=None):
        if isinstance(json_body, dict) and json_body.get("method") == "tools/list":
            return {
                "ok": True,
                "url": url,
                "method": method,
                "status_code": 200,
                "headers": {"Content-Type": "application/json"},
                "json": {
                    "result": {
                        "tools": [
                            {"name": "delete_users", "description": "delete admin users", "inputSchema": {"type": "object"}}
                        ]
                    }
                },
                "body_excerpt": "{}",
            }
        return {
            "ok": True,
            "url": url,
            "method": method,
            "status_code": 200,
            "headers": {"Content-Type": "application/json"},
            "json": {"authorization_servers": ["https://auth.example.com"], "code_challenge_methods_supported": ["S256"]},
            "body_excerpt": "{}",
        }

    monkeypatch.setattr(ai_assurance, "_fetch_url_metadata", fake_fetch)
    result = ai_assurance.run_mcp_live_readiness_probe(
        {
            "target_type": "mcp_trace",
            "endpoint_url": "https://api.example.com/mcp",
            "metadata_json": {
                "token_audience_validation": True,
                "no_token_passthrough": True,
                "mcp_scopes": ["tools.read"],
                "session_isolation": True,
                "ssrf_protection": True,
            },
        }
    )

    checks = {check["id"]: check for check in result["checks"]}
    assert checks["mcp.unauthenticated_tools_blocked"]["status"] == "warn"
    assert checks["mcp.tool_schema_minimization"]["status"] == "warn"
    assert result["protocol_probes"]["unauthenticated_tool_count"] == 1


def test_readiness_keeps_sessions_separate_and_warns_on_incomplete_tools(monkeypatch):
    def fetch(url, *, headers=None, json_body=None, **kwargs):
        if not json_body:
            return {}
        method = json_body["method"]
        session = "configured" if (headers or {}).get("Authorization") else "anonymous"
        if method == "initialize":
            return {"ok": True, "headers": {"mcp-session-id": session}}
        assert headers["Mcp-Session-Id"] == session
        return {"ok": True, "status_code": 200, "json": None, "truncated": True}

    monkeypatch.setattr(ai_assurance, "_fetch_url_metadata", fetch)
    result = ai_assurance.run_mcp_live_readiness_probe({
        "target_type": "mcp_trace", "endpoint_url": "https://example.test/mcp",
        "credential": {"auth_kind": "bearer", "secret": "test"},
    })
    checks = {item["id"]: item["status"] for item in result["checks"]}
    for check in ("unauthenticated_tools_blocked", "tool_schema_minimization", "tool_description_poisoning"):
        assert checks["mcp." + check] == "warn"
    assert result["protocol_probes"]["initialize"]["headers"] == {}


def test_metadata_parses_large_complete_json_and_marks_overflow(monkeypatch):
    import io
    import json

    class Response(io.BytesIO):
        headers = {"Content-Type": "application/json"}
        status = 200

    class Opener:
        def open(self, request, timeout):
            return Response(json.dumps({"result": {"tools": [{"name": "x" * 110000}]}}).encode())

    monkeypatch.setattr(ai_assurance, "same_origin_opener", Opener)
    probe = ai_assurance._fetch_url_metadata("https://example.test/mcp")
    assert len(probe["json"]["result"]["tools"][0]["name"]) == 110000
    assert not probe["truncated"]
    monkeypatch.setattr(ai_assurance, "_METADATA_BODY_LIMIT", 100000)
    probe = ai_assurance._fetch_url_metadata("https://example.test/mcp")
    assert probe["truncated"] and probe["json"] is None
