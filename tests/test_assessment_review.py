"""Review existing records only, with a mock model transport."""
import asyncio
import json
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException

from targets.assessment_evidence import contributions, masked_finding
from targets import assessment_reviewer as reviewer
from targets.assessment_routes import AssessmentCapture


def test_contribution_requires_control_and_deduplicates():
    rows = {k: dict(fingerprint=v, sources=[]) for k, v in enumerate(["a", "a", "b", "c"])}
    result = contributions(rows, {0, 1, 2}, {1, 3}, True)
    assert result == dict(scan=2, hunt=2, shared=1, scan_only=1, hunt_only=1,
                          combined=3, increase_percent=50, comparable=True)
    assert "hunt_only" not in contributions(rows, {0}, {3}, False)
    assert contributions(rows, set(), {3}, True)["increase_percent"] is None
    with pytest.raises(HTTPException):
        contributions(rows, {12}, set(), True)
    for bad in ({"scan_id": uuid4()}, {"comparable": True}, {"comparable": "false"}, {"url": "user"}):
        with pytest.raises(ValueError):
            AssessmentCapture(**bad)


def test_reviewer_input_is_closed_and_destination_bound(monkeypatch):
    monkeypatch.setenv("AI_URL", "https://review.example/v1")
    monkeypatch.setenv("AI_MODEL", "one")
    monkeypatch.setenv("AI_API_KEY", "configured-secret")
    provider = reviewer.providers()["primary"]
    assert "configured-secret" not in repr(provider)
    assert provider.public()["origin"] == "https://review.example"
    monkeypatch.setenv("AI_MODEL", "two")
    assert provider.route != reviewer.providers()["primary"].route
    for url in ("https://token@domain.test", "https://domain.test?api_key=key",
                "http://169.254.169.254", "http://8.8.8.8", "file:///tmp", "https://domain.test:bogus"):
        monkeypatch.setenv("AI_URL", url)
        assert "primary" not in reviewer.providers()
    row = masked_finding(dict(id=uuid4(), fingerprint="abc", severity="critical", status="active",
        evidence={"control_status": 403, "status_code": 200, "method": "GET",
                  "matched": "private", "response": "private", "request": "private"},
        title="Private finding", cwe="CWE-123", last_verified_at=None, last_verification_status=None))
    row["paired_run_selected"] = False
    row["reviews"] = [{"prior_opinion": "private"}]
    assert reviewer.review_input(row)["observations"] == {
        "control_status": 403, "status_code": 200, "method": "GET", "cwe": "CWE-123"}
    calls = []
    def model(request):
        calls.append(request)
        assert str(request.url) == "https://review.example/v1/chat/completions"
        messages = json.loads(request.content)["messages"]
        assert len(messages) == 2 and "private" not in str(messages).lower()
        if len(calls) == 1:
            return httpx.Response(302, headers={"Location": "https://other.example"})
        content = {"severity": "medium", "verdict": "uncertain",
                   "explanation": "Insufficient data", "limitations": "No context"}
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(content)}}]})
    real = httpx.AsyncClient
    def client(**kwargs):
        assert not kwargs["trust_env"] and not kwargs["follow_redirects"]
        return real(transport=httpx.MockTransport(model), **kwargs)
    monkeypatch.setattr(reviewer.httpx, "AsyncClient", client)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(reviewer.independent_review(provider, row))
    assert exc.value.status_code == 502 and len(calls) == 1
    assert asyncio.run(reviewer.independent_review(provider, row))["severity"] == "medium"
    assert len(calls) == 2
