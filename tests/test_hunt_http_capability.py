from __future__ import annotations

from pathlib import Path

from api.runtime.capability_registry import CAPABILITY_REGISTRY


from tests.api_sources import (
    api_tree_source, definition_source, route_is_declared, route_source,
)

ROOT = Path(__file__).resolve().parents[1]


def _slice(source: str, start: str, end: str) -> str:
    begin = source.index(start)
    return source[begin:source.index(end, begin)]


def test_auth_and_http_routes_derive_from_the_canonical_registry():
    auth = {spec.name for spec in CAPABILITY_REGISTRY.for_hunt_executor("worker_auth")}
    http = {spec.name for spec in CAPABILITY_REGISTRY.for_hunt_executor("worker_http")}
    assert auth == {
        "auth.session.establish",
        "auth.session.refresh",
        "auth.session.revoke",
    }
    assert http == {
        "artifact.inspect", "authz.verify", "http.concurrent_batch", "http.request", "javascript.analyze", "request.verify",
    }
    assert all(
        CAPABILITY_REGISTRY.require(name).hunt_executor == "worker_auth"
        for name in auth
    )
    assert CAPABILITY_REGISTRY.require("http.request").hunt_executor == "worker_http"


def test_planner_sees_only_opaque_session_and_principal_inputs():
    establish = CAPABILITY_REGISTRY.require(
        "auth.session.establish"
    ).planner_contract()["input_schema"]
    assert set(establish["properties"]) == {"as_principal", "origin"}
    for forbidden in (
        "username", "password", "secret", "token", "cookie", "headers",
        "endpoint_url", "auth_kind", "credential_binding_digest",
    ):
        assert forbidden not in establish["properties"]

    request = CAPABILITY_REGISTRY.require("http.request").planner_contract()
    assert "session_ref" in request["input_schema"]["properties"]
    assert request["placement"]["credentials_resolved_server_side"] is True

    authz = CAPABILITY_REGISTRY.require(
        "authz.verify"
    ).planner_contract()["input_schema"]
    assert set(authz["properties"]) == {
        "primary_session_ref", "secondary_session_ref", "primary_principal", "secondary_principal",
        "primary_bindings", "secondary_bindings", "routes", "origin", "mode",
        # planted_object: an action id of this Hunt and a field name. The planted value itself is
        # read by the worker from the archived create request, never supplied by the planner.
        "create_action_id", "planted_field",
        # function write-mode: opt-in state-changing verification and optional JSON payload.
        "allow_state_changing", "json_body",
    }
    assert authz["required"] == ["routes"]
    # Two logins the Hunt captured itself are named by reference only, never by value.
    for side in ("primary_bindings", "secondary_bindings"):
        fields = set(authz["properties"][side]["items"]["properties"])
        assert fields == {"source_action_id", "capture_name", "withheld_ref", "header", "prefix"}


def test_control_plane_queue_contains_no_decrypted_session_or_profile_material():
    enqueue = definition_source("_enqueue_canonical_http_capability")
    assert '"type": "canonical_http_capability"' in enqueue
    assert '"capability_input": dict(capability_input)' in enqueue
    for forbidden in (
        "encrypted_headers", "decrypted", "password", "client_secret",
        "authorization_header", "credential_profile_refs", "target_url",
    ):
        assert forbidden not in enqueue


def test_authz_session_use_requires_fresh_credential_approval():
    handler = (
        definition_source("execute_hunt_capability")
        + definition_source("_execute_hunt_capability_lifecycle")
    )
    assert 'name == "authz.verify"' in handler
    assert 'request.input.get("primary_session_ref")' in handler
    assert 'request.input.get("secondary_session_ref")' in handler
    # The risk tier is now a three-way expression, since a forged identity header elevates
    # an otherwise anonymous call. Session and principal use still select the credential
    # tier, which is what this guards.
    assert (
        '"credential" if principal_slot != "anonymous" or uses_session'
        in handler
    )
    assert 'else "active" if forges_identity' in handler


def test_worker_reloads_every_authority_before_session_or_http_execution():
    source = (ROOT / "api/worker.py").read_text()
    handler = _slice(
        source,
        "async def process_canonical_http_capability_job(",
        "\n\nasync def process_job(",
    )
    for required in (
        "SELECT * FROM hunt_runs WHERE id=$1 FOR UPDATE",
        "_revalidate_hunt_action_authority(",
        "validate_worker_credential_authority(",
        "WorkerCredentialResolver().resolve(",
        "session_store.load_for_worker(",
        "authorization proof requires distinct primary and secondary profiles",
        "verify_target_bound_object_authorization(",
        "verify_function_authorization(",
        "prepare_http_operation(",
        "terminalize_hunt_capability(",
        "reservation_store.persist_terminal(",
        "session_store.bind_evidence_receipt(",
        'network_binding": "runtime_target_binding"',
    ):
        assert required in handler
    workflow = (ROOT / "api/capabilities/http_workflow.py").read_text()
    assert "execute_bound_http_request(" in workflow
    assert "allow_write=inputs['method'] in {'POST', 'PUT', 'PATCH', 'DELETE'}" in workflow
    assert "await revalidate(conn)" in workflow
    # The write authority is re-read at dispatch through the dispatch wrapper, which turns a
    # withdrawn authority (a grant revoked after admission) into a refusal that releases the hold.
    assert "dispatch_http_request_authority(" in handler
    dispatch = (ROOT / "api/hunt/dispatch_authority.py").read_text()
    assert "return require_http_request_authority(capability_input, policy, requested_budget=requested_budget)" in dispatch
    assert "requested_budget=requested_budget" in handler
    assert "capability_input=capability_input" in handler
    assert "worker_session.close()" in handler
    assert "secondary_worker_session.close()" in handler
    assert "private_session.close()" in handler
    assert "credential_stack.aclose()" in handler

    authority_helper = _slice(
        source,
        "async def _revalidate_hunt_action_authority(",
        "\n\ndef _worker_hunt_profile_context(",
    )
    assert "revalidate_scan_action_authority(" in authority_helper
    assert "Hunt target is no longer active" in authority_helper
    assert "Hunt target locator changed after admission" in authority_helper


def test_worker_router_accepts_the_opaque_http_job_type():
    source = (ROOT / "api/worker.py").read_text()
    router = source[source.index("async def process_job("):]
    assert "elif job_type == 'canonical_http_capability':" in router
    assert "await process_canonical_http_capability_job(job_data)" in router
