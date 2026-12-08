import os
import sys

import pytest


sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "api"))

from policy_profiles.router import (  # noqa: E402
    PolicyProfileRequest,
    _validate_policy_profile_request,
)
from fastapi import HTTPException  # noqa: E402


def test_dast_profile_rejects_model_intake_only_controls():
    request = PolicyProfileRequest(
        name="DAST production",
        product_area="dast",
        strict_model_intake=True,
    )

    with pytest.raises(HTTPException) as exc:
        _validate_policy_profile_request(request)

    assert exc.value.status_code == 422
    assert "no longer part of ShakerScan" in exc.value.detail


def test_removed_model_intake_product_area_is_rejected():
    request = PolicyProfileRequest(
        name="Advisory intake",
        product_area="model_intake",
        strict_model_intake=False,
        required_trust_anchor_ids=["11111111-1111-4111-8111-111111111111"],
    )

    with pytest.raises(HTTPException) as exc:
        _validate_policy_profile_request(request)

    assert exc.value.status_code == 422
    assert "ai_gate or dast" in exc.value.detail


def test_product_applicable_policy_profile_is_accepted():
    request = PolicyProfileRequest(
        name="DAST production",
        product_area="dast",
        minimum_block_severity="high",
        strict_model_intake=False,
    )

    _validate_policy_profile_request(request)


def test_historical_profile_can_keep_its_product_area():
    request = PolicyProfileRequest(name="Archived policy", product_area="model_intake")
    _validate_policy_profile_request(request, existing_area="model_intake")


def test_policy_session_requires_bootstrap_secret_and_loopback(monkeypatch):
    import asyncio
    from fastapi import Request, Response
    from policy_profiles.router import policy_profile_operator_session

    secret = "fixture-only-local-policy-session-secret"
    monkeypatch.setenv("MODEL_INTAKE_LOCAL_SESSION_SECRET", secret)
    monkeypatch.setenv("SHAKERSCAN_BIND_HOST", "127.0.0.1")
    monkeypatch.delenv("SHAKERSCAN_PUBLIC_HOST", raising=False)

    def bootstrap(value):
        request = Request({"type": "http", "headers": [
            (b"x-shakerscan-local-session-secret", value.encode()),
        ]})
        response = Response()
        return asyncio.run(policy_profile_operator_session(request, response)), response

    with pytest.raises(HTTPException) as exc:
        bootstrap("wrong")
    assert exc.value.status_code == 403
    result, response = bootstrap(secret)
    assert result["available"] is True
    assert result["token"] != secret
    assert response.headers["cache-control"] == "no-store"

    monkeypatch.setenv("SHAKERSCAN_BIND_HOST", "0.0.0.0")
    result, _ = bootstrap(secret)
    assert result == {"available": False, "reason": "manual_required"}


def _operator_session(secret_header=None):
    import asyncio
    from fastapi import Request, Response
    from policy_profiles.router import policy_profile_operator_session

    headers = []
    if secret_header is not None:
        headers.append((b"x-shakerscan-local-session-secret", secret_header.encode()))
    request = Request({"type": "http", "headers": headers})
    return asyncio.run(policy_profile_operator_session(request, Response()))


def test_policy_session_checks_secret_before_revealing_deployment_state(monkeypatch):
    secret = "fixture-only-local-policy-session-secret"
    monkeypatch.setenv("MODEL_INTAKE_LOCAL_SESSION_SECRET", secret)
    # A non-loopback deployment must not tell an unauthenticated caller that
    # it is "manual_required"; the secret check comes first.
    monkeypatch.setenv("SHAKERSCAN_BIND_HOST", "0.0.0.0")
    for presented in (None, "", "wrong"):
        with pytest.raises(HTTPException) as exc:
            _operator_session(presented)
        assert exc.value.status_code == 403
    assert _operator_session(secret) == {"available": False, "reason": "manual_required"}


def test_policy_session_without_configured_secret_is_indistinguishable(monkeypatch):
    monkeypatch.setenv("SHAKERSCAN_BIND_HOST", "127.0.0.1")
    monkeypatch.delenv("SHAKERSCAN_PUBLIC_HOST", raising=False)
    for configured in ("", "short-secret"):
        monkeypatch.setenv("MODEL_INTAKE_LOCAL_SESSION_SECRET", configured)
        for presented in (None, "", configured):
            with pytest.raises(HTTPException) as exc:
                _operator_session(presented)
            assert exc.value.status_code == 403
