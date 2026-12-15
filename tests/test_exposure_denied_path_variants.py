"""A denied operational endpoint is re-read in its other spellings (case, trailing slash).

An edge rule that answers 403 for the exact path ``/metrics`` does not guard an application that
routes ``/Metrics`` or ``/metrics/`` to the same handler. The probe read only the canonical
spelling, took the 403 as the answer and reported nothing while the telemetry stayed readable.
"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import replace

import scan.action_adapter as action_adapter_module
from capabilities.exposure_probe import (
    ACCESS_DENIED_VARIANT_LIMIT, GRAPHQL_SEED_PROBE_COUNT, SOFT_404_CONTROL_COUNT,
    access_denied_path_variants, exposure_first_slice_hold, seed_paths,
)
from runtime.models import ScanPolicy
from runtime.request_replay_executor import ReplayTransportResult
from scan.action_plan import ScanActionPlan

from tests.test_exposure_probe_batch_controls import _manifest
from tests.test_scan_action_adapter import Backend, _action, _dispatcher, _lease, _noop

ORIGIN = "https://app.example.test"
METRICS = (
    b"# HELP http_requests_total Total requests.\n# TYPE http_requests_total counter\n"
    b"http_requests_total{code=\"200\"} 1027\n"
)


class _Transport:
    def __init__(self, answer):
        self.answer = answer
        self.sent: list[str] = []

    async def send(self, request, *, target, timeout_seconds, follow_redirects):
        self.sent.append(request.url)
        status, body = self.answer(request.url)
        return ReplayTransportResult(
            status_code=status, connected_address="192.0.2.10", final_url=request.url,
            response_headers={"Content-Type": "text/plain; version=0.0.4"}, response_body=body,
            elapsed_ms=5,
        )


def _run(monkeypatch, answer, profile="thorough"):
    scan_id = str(uuid.uuid4())
    manifest = _manifest(scan_id, ("/app",))
    transport = _Transport(answer)
    monkeypatch.setattr(action_adapter_module, "PinnedAiohttpReplayTransport", lambda **_: transport)
    action = _action(
        "verify.exposure", "exposure.verify_batch", 0,
        capability_args={
            "endpoint_manifest_ref": manifest.reference().canonical_dict(),
            "slice": {"start": 0, "count": 100},
            "profile": profile,
            "proof_policy": "deterministic_proof_contract_required",
        },
    )
    action = replace(
        action, requested_budget={"http_requests": 180, "tool_wall_seconds": 180}, action_digest=None,
    )
    plan = ScanActionPlan(scan_id=scan_id, execution_plan_digest="a" * 64,
                          target_binding_digest=action.target_binding_digest, actions=(action,))
    backend = Backend(manifests={manifest.manifest_id: manifest})
    receipt = asyncio.run(_dispatcher(plan, backend, policy=ScanPolicy())(action, _lease(plan, action), _noop))
    return receipt, transport


def _proofs(receipt):
    return [item for item in receipt.observations if item.get("kind") == "sensitive_exposure_proof"]


def test_variants_are_the_capitalised_segment_and_the_toggled_slash():
    assert access_denied_path_variants("/metrics") == ("/Metrics", "/metrics/")
    assert access_denied_path_variants("/debug/pprof/") == ("/Debug/pprof/", "/debug/pprof")
    # A slash is never added after a file name.
    assert access_denied_path_variants("/swagger/v1/swagger.json") == ("/Swagger/v1/swagger.json",)
    # Only operational endpoints are re-read: a denied secrets file is the server's own answer.
    assert access_denied_path_variants("/.env") == ()


def test_only_thorough_plans_hold_and_send_the_variant_reads(monkeypatch):
    def fixed(profile):
        return len(seed_paths(profile)) + GRAPHQL_SEED_PROBE_COUNT + SOFT_404_CONTROL_COUNT + 10

    assert exposure_first_slice_hold(0, "thorough")["http_requests"] == fixed("thorough") + ACCESS_DENIED_VARIANT_LIMIT
    # Fast and balanced plans are the ones earlier releases compiled, and send what they sent.
    assert exposure_first_slice_hold(0, "balanced")["http_requests"] == fixed("balanced")
    receipt, transport = _run(
        monkeypatch, lambda url: (200, METRICS) if url.endswith("/metrics/") else (403, b"Forbidden"),
        profile="balanced",
    )
    assert _proofs(receipt) == [] and f"{ORIGIN}/metrics/" not in transport.sent


def test_a_denied_metrics_path_served_under_another_spelling_is_verified(monkeypatch):
    def answer(url):
        if url == f"{ORIGIN}/metrics":
            return 403, b"Forbidden"
        if url == f"{ORIGIN}/metrics/":
            return 200, METRICS
        return 404, b"not found"

    receipt, transport = _run(monkeypatch, answer)
    proofs = _proofs(receipt)
    assert [item["request_url"] for item in proofs] == [f"{ORIGIN}/metrics/"]
    proof = proofs[0]
    assert proof["proof_state"] == "verified" and proof["exposure_class"] == "metrics_endpoint"
    assert proof["discovered_via"] == "path_spelling_variant"
    assert proof["denied_request_url"] == f"{ORIGIN}/metrics" and proof["denied_response_status"] == 403
    assert f"{ORIGIN}/Metrics" in transport.sent


def test_a_host_that_denies_everything_costs_a_bounded_number_of_reads(monkeypatch):
    receipt, transport = _run(monkeypatch, lambda url: (403, b"Forbidden"))
    assert _proofs(receipt) == []
    variants = {
        f"{ORIGIN}{variant}" for path in seed_paths("thorough") for variant in access_denied_path_variants(path)
    } - {f"{ORIGIN}{path}" for path in seed_paths("thorough")}
    sent = [url for url in transport.sent if url in variants]
    assert len(variants) > ACCESS_DENIED_VARIANT_LIMIT
    assert len(sent) == ACCESS_DENIED_VARIANT_LIMIT


def test_a_variant_that_is_the_hosts_answer_for_any_path_proves_nothing(monkeypatch):
    """A host serving the same body everywhere but denying /metrics has no bypass."""
    def answer(url):
        return (403, b"Forbidden") if url == f"{ORIGIN}/metrics" else (200, METRICS)

    receipt, _transport = _run(monkeypatch, answer)
    assert _proofs(receipt) == []


def test_a_served_or_missing_canonical_path_sends_no_variants(monkeypatch):
    receipt, transport = _run(monkeypatch, lambda url: (404, b"not found"))
    assert _proofs(receipt) == []
    assert f"{ORIGIN}/Metrics" not in transport.sent and f"{ORIGIN}/metrics/" not in transport.sent


def test_the_finding_names_the_denied_spelling_and_the_rule_that_was_bypassed():
    from finding_detail import exposure as detail

    built = detail.build({"url": f"{ORIGIN}/metrics/"}, {
        "exposure_class": "metrics_endpoint", "request_url": f"{ORIGIN}/metrics/", "response_status": 200,
        "discovered_via": "path_spelling_variant", "denied_request_url": f"{ORIGIN}/metrics",
    })
    assert any(f"{ORIGIN}/metrics answered 403" in line for line in built["context"])
