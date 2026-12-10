"""Regression tests for PR 5: Hunt yield improvements and CI gate hardening."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

try:
    from capabilities.product_api import product_api_for
    from hunt import candidate_verification_preflight as preflight
    from hunt import route_words, server_sweep
except ModuleNotFoundError:
    from api.capabilities.product_api import product_api_for
    from api.hunt import candidate_verification_preflight as preflight
    from api.hunt import route_words, server_sweep


async def _always_live() -> bool:
    return True


def test_product_api_supports_mounted_prefixes_jenkins_variants_and_ignition():
    ollama = product_api_for("/ollama/api/tags")
    assert ollama is not None and ollama.product == "Ollama"

    grafana = product_api_for("/grafana/api/datasources")
    assert grafana is not None and grafana.product == "Grafana"

    jenkins = product_api_for("/jenkins/api/json")
    assert jenkins is not None and jenkins.product == "Jenkins"
    assert jenkins.answers('{"_class":"org.jenkinsci.plugins.workflow.job.WorkflowJob"}')
    assert jenkins.answers('{"_class":"jenkins.model.Jenkins"}')

    ignition = product_api_for("/_ignition/health-check")
    assert ignition is not None and ignition.product == "Laravel Ignition"
    assert ignition.answers('{"can_execute_commands":true,"can_edit_files":true}')

    langflow = product_api_for("/api/v1/auto_login")
    assert langflow is not None and langflow.product == "Langflow"
    assert langflow.answers('{"access_token":"tok","token_type":"bearer"}')


def test_submounted_api_prefix_and_higher_prefix_cap():
    assert route_words.MAX_API_PREFIXES >= 8
    assert server_sweep._API_PREFIX.match("/hub/api/users").group(1) == "/hub/api"
    assert server_sweep._API_PREFIX.match("/shop/api/v1/orders").group(1) == "/shop/api/v1"
    assert server_sweep._API_PREFIX.match("/api/v2/items").group(1) == "/api/v2"


def test_mass_assignment_preflight_matches_post_only_bridge():
    import pytest

    cand_post = {
        "family": "mass_assignment",
        "canonical_locus": {"path": "/api/users", "method": "POST"},
        "verification_context": {},
    }
    assert preflight.web_candidate_preflight(cand_post) == ("mass_assignment", "/api/users", "POST")
    for method in ("PUT", "PATCH"):
        with pytest.raises(preflight.CandidateVerificationRefused) as exc:
            preflight.web_candidate_preflight({
                **cand_post,
                "canonical_locus": {"path": "/api/profile", "method": method},
            })
        assert exc.value.status_code == 422


def test_signed_in_reads_record_candidate_without_firing_anonymous_only_verifier():
    calls = []

    async def call(capability, values, key, **_kwargs):
        calls.append((capability, values))
        if capability == "http.request":
            if values.get("as_principal"):
                return {
                    "action_id": "a-signed",
                    "action_result": {"observations": [{"response": {"status": 200, "body_sample": "-----BEGIN PRIVATE KEY-----\nMIIE"}}]},
                }
            return {
                "action_id": "a-anon",
                "action_result": {"observations": [{"response": {"status": 401, "body_sample": "login"}}]},
            }
        return {"action_id": "a-other", "result": {}}

    async def create_candidate(payload):
        calls.append(("candidate", payload))
        return {"id": "c-1"}

    sweep = server_sweep.Sweep(call=call, create_candidate=create_candidate, state={}, live=_always_live)
    items = [{"endpoint": "GET /api/me", "untested": ["exposure", "review"], "params": []}]
    asyncio.run(sweep._read_all(items, slots=("primary",), writes=False))
    filed = [p for name, p in calls if name == "candidate" and p.get("family") == "data_exposure"]
    verified = [v for name, v in calls if name == "candidate.verify"]
    assert len(filed) == 1, "candidate is still recorded for the planner"
    assert verified == [], "signed-in reads must not waste candidate.verify on anonymous-only data_exposure"


def test_sweep_drain_stops_near_wall_deadline_when_planner_finished():
    cancelled = []

    async def call(capability, values, key, **_kwargs):
        return {"action_id": "a1", "result": {}}

    async def create_candidate(payload):
        return {"id": "c1"}

    async def run_test():
        sweep = server_sweep.Sweep(call=call, create_candidate=create_candidate, state={}, live=_always_live)

        async def slow_job():
            try:
                await asyncio.sleep(60)
            except asyncio.CancelledError:
                cancelled.append(True)
                raise

        task = asyncio.create_task(slow_job())
        await asyncio.sleep(0)
        sweep._long_jobs.add(task)
        run = {
            "id": "h1",
            "created_at": datetime.now(timezone.utc) - timedelta(seconds=1750),
            "budget_json": {"max_duration_seconds": 1800},
            "policy_json": {"allowed_capabilities": []},
        }
        await sweep.run(run, report={"open": []}, planner_finished=lambda: True)
        assert sweep.state["sweep"] == "done"
        assert cancelled == [True]

    asyncio.run(run_test())


def test_install_manifest_check_enforces_html_parity():
    from scripts import generate_install_manifest as gen

    assert gen.INSTALLER.read_bytes() == gen.INSTALLER_HTML.read_bytes()
    assert gen.main(["--check"]) == 0


def test_network_scan_route_rejects_malformed_target_id_with_400():
    import pytest
    from fastapi import HTTPException
    try:
        from targets.asset_router import start_target_network_scan
        from devices.router import DeviceScanRequest
    except ModuleNotFoundError:
        from api.targets.asset_router import start_target_network_scan
        from api.devices.router import DeviceScanRequest

    with pytest.raises(HTTPException) as exc:
        asyncio.run(start_target_network_scan("not-a-valid-uuid", DeviceScanRequest()))
    assert exc.value.status_code == 400


def test_runtime_dockerfiles_upgrade_dbus_and_glibc_security_packages():
    from pathlib import Path
    repo_root = Path(__file__).resolve().parents[1]
    for rel in ("scanner/Dockerfile", "scanner/Dockerfile.api"):
        text = (repo_root / rel).read_text(encoding="utf-8")
        for pkg in ("dbus", "libdbus-1-3", "libc6", "libc-bin"):
            assert pkg in text, f"{rel} missing security-upgraded package {pkg}"
