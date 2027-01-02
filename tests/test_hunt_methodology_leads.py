"""Unit tests for Hunt methodology rules, JS-vs-OpenAPI diff leads, and interpreter-param elevation."""
from __future__ import annotations

from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "api", ROOT / "scanner"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from finding_routes.vulnerability_identity import canonical_vulnerability_route
from targets import router as targets_router


TARGET_ID = "11111111-1111-4111-8111-111111111111"


@pytest.fixture(autouse=True)
def _wire_route_helper(monkeypatch):
    monkeypatch.setitem(targets_router._deps, "canonical_vulnerability_route", canonical_vulnerability_route)


def test_js_vs_openapi_diff_emits_undocumented_shadow_route_leads_only_when_spec_exists():
    # Without OpenAPI routes, JS endpoints are NOT labelled as undocumented spec drift.
    no_spec = targets_router._endpoint_inventory_hypothesis_requests(
        TARGET_ID,
        [
            {"method": "GET", "path": "/api/internal/flags", "source": "js", "auth_state": "anonymous"},
        ],
        created_by="test",
    )
    assert not any((r.metadata_json or {}).get("js_undocumented") for r in no_spec)

    # With OpenAPI routes present, JS routes absent from OpenAPI become high-priority leads.
    with_spec = targets_router._endpoint_inventory_hypothesis_requests(
        TARGET_ID,
        [
            {"method": "GET", "path": "/api/v1/orders", "source": "openapi", "auth_state": "user1"},
            {"method": "GET", "path": "/api/v1/orders", "source": "js", "auth_state": "user1"},
            {"method": "POST", "path": "/api/internal/export-preview", "source": "js", "auth_state": "anonymous"},
            {"method": "GET", "path": "/health", "source": "js", "auth_state": "anonymous"},
        ],
        created_by="test",
    )
    undoc = [r for r in with_spec if (r.metadata_json or {}).get("js_undocumented")]
    assert len(undoc) == 1
    lead = undoc[0]
    assert lead.family == "auth_bypass"
    assert lead.severity_guess == "high"
    assert lead.dedupe_dimensions["route"] == "/api/internal/export-preview"
    assert lead.metadata_json["unexplained_residue"] is True
    assert lead.metadata_json["residue_source"] == "endpoint_inventory_js_openapi_diff"


def test_interpreter_shaped_parameters_emit_high_priority_injection_leads():
    reqs = targets_router._endpoint_inventory_hypothesis_requests(
        TARGET_ID,
        [
            {
                "method": "POST",
                "path": "/api/reports/render",
                "param_location": "json",
                "param_shape": "template,title,formula",
                "auth_state": "user1",
            },
            {
                "method": "GET",
                "path": "/api/items?expr=price>10&page=1",
                "param_location": "query",
                "param_shape": "",
                "auth_state": "user1",
            },
            {
                "method": "GET",
                "path": "/api/items?page=1&limit=20",
                "param_location": "query",
                "param_shape": "page,limit",
                "auth_state": "user1",
            },
        ],
        created_by="test",
    )
    interp = [r for r in reqs if (r.metadata_json or {}).get("interpreter_param")]
    assert len(interp) == 2
    by_route = {r.dedupe_dimensions["route"]: r for r in interp}
    assert set(by_route["/api/reports/render"].metadata_json["matched_params"]) == {"template", "formula"}
    assert by_route["/api/reports/render"].family == "injection"
    assert by_route["/api/reports/render"].severity_guess == "high"
    assert by_route["/api/items"].metadata_json["matched_params"] == ["expr"]


def test_js_undocumented_and_interpreter_leads_float_above_cap():
    endpoints = [
        {"method": "GET", "path": f"/api/admin/item-{i}", "source": "openapi", "auth_state": "user1"}
        for i in range(120)
    ]
    endpoints.append(
        {"method": "POST", "path": "/api/hidden/backoffice", "source": "js", "auth_state": "anonymous"}
    )
    reqs = targets_router._endpoint_inventory_hypothesis_requests(TARGET_ID, endpoints, created_by="test")
    assert len(reqs) == 100
    assert any(
        (r.metadata_json or {}).get("js_undocumented")
        and r.dedupe_dimensions.get("route") == "/api/hidden/backoffice"
        for r in reqs
    )


def test_openapi_paths_prevents_false_undocumented_leads_and_truncation_fails_closed():
    # Merged rows may retain only source="js" when a duplicate (method, path) had source="openapi".
    # Passing openapi_paths from the full target inventory must suppress false positives.
    suppressed = targets_router._endpoint_inventory_hypothesis_requests(
        TARGET_ID,
        [
            {"method": "GET", "path": "/api/v1/orders", "source": "js", "auth_state": "anonymous"},
            {"method": "POST", "path": "/api/internal/shadow", "source": "js", "auth_state": "anonymous"},
        ],
        created_by="test",
        openapi_paths=["/api/v1/orders"],
    )
    undoc = [r for r in suppressed if (r.metadata_json or {}).get("js_undocumented")]
    assert [r.dedupe_dimensions["route"] for r in undoc] == ["/api/internal/shadow"]

    # When the OpenAPI inventory exceeds the query cap, fail closed rather than emitting false positives.
    truncated = targets_router._endpoint_inventory_hypothesis_requests(
        TARGET_ID,
        [
            {"method": "GET", "path": "/api/v1/orders", "source": "openapi", "auth_state": "user1"},
            {"method": "POST", "path": "/api/internal/shadow", "source": "js", "auth_state": "anonymous"},
        ],
        created_by="test",
        openapi_paths=[],
        openapi_truncated=True,
    )
    assert not any((r.metadata_json or {}).get("js_undocumented") for r in truncated)


def test_callback_and_webhook_parameters_emit_ssrf_cwe_918_leads():
    reqs = targets_router._endpoint_inventory_hypothesis_requests(
        TARGET_ID,
        [
            {
                "method": "POST",
                "path": "/api/hooks/register",
                "param_location": "json",
                "param_shape": "webhook_url,callback_url,event",
                "auth_state": "user1",
            },
        ],
        created_by="test",
    )
    ssrf_leads = [r for r in reqs if (r.metadata_json or {}).get("ssrf_param")]
    assert len(ssrf_leads) == 1
    lead = ssrf_leads[0]
    assert lead.family == "ssrf"
    assert lead.cwe == "CWE-918"
    assert set(lead.metadata_json["matched_params"]) == {"webhook_url", "callback_url"}
    assert not any((r.metadata_json or {}).get("interpreter_param") for r in reqs)


def test_core_guide_and_hunt_skill_document_epistemic_rules():
    core04 = (ROOT / "skills/web/core/04-evidence-validation-and-finding-promotion.md").read_text(encoding="utf-8")
    hunt_skill = (ROOT / "skills/hunt/SKILL.md").read_text(encoding="utf-8")
    assert "Two-method rule for negatives" in core04
    assert "Report blind spots, not absences" in core04
    assert "Audit your own pipeline first" in core04
    assert "interpreter-shaped parameters" in hunt_skill.lower()
    assert "openapi" in hunt_skill.lower()
