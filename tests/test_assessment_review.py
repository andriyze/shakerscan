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


def test_reviewer_unwraps_single_json_fence_and_rejects_prose(monkeypatch):
    monkeypatch.setenv("AI_URL", "https://review.example/v1")
    monkeypatch.setenv("AI_MODEL", "one")
    monkeypatch.delenv("AI_API_KEY", raising=False)
    provider = reviewer.providers()["primary"]
    row = masked_finding(dict(id=uuid4(), fingerprint="abc", severity="high", status="active",
        evidence={"status_code": 200}, title="Finding", cwe="CWE-79",
        last_verified_at=None, last_verification_status=None))
    row["paired_run_selected"] = False
    valid = json.dumps({"severity": "high", "verdict": "supported",
                        "explanation": "Matches observations", "limitations": "Structured facts only"})
    replies = iter([
        f"```json\n{valid}\n```",
        f"Here is my review:\n```json\n{valid}\n```",
    ])

    def model(_request):
        return httpx.Response(200, json={"choices": [{"message": {"content": next(replies)}}]})

    real = httpx.AsyncClient
    monkeypatch.setattr(reviewer.httpx, "AsyncClient",
                        lambda **kw: real(transport=httpx.MockTransport(model), **kw))
    assert asyncio.run(reviewer.independent_review(provider, row))["verdict"] == "supported"
    with pytest.raises(HTTPException) as exc:
        asyncio.run(reviewer.independent_review(provider, row))
    assert exc.value.status_code == 502


def test_review_route_enforces_model_egress_denied(monkeypatch):
    from fastapi import FastAPI
    import request_guards as rg
    from targets import assessment_routes as routes

    monkeypatch.setenv("AI_URL", "https://review.example/v1")
    monkeypatch.setenv("AI_MODEL", "one")
    called = []

    async def fail_if_called(*_args, **_kwargs):
        called.append(True)
        raise AssertionError("independent_review must not run when model egress is denied")

    monkeypatch.setattr(routes, "independent_review", fail_if_called)

    app = FastAPI()
    rg.configure_request_guards(app)
    app.include_router(routes.router)
    target = uuid4()
    body = dict(snapshot_id=str(uuid4()), digest="a" * 64, finding_id=str(uuid4()),
                provider="primary", route=reviewer.providers()["primary"].route)

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            res = await client.post(
                f"/targets/{target}/assessments/reviews",
                json=body,
                headers={"X-ShakerScan-Model-Egress": "deny"},
            )
            assert res.status_code == 403
            assert not called

    asyncio.run(run())


def test_compare_runs_allows_unverified_hunt_findings_but_blocks_unledgered_verified(monkeypatch):
    from targets import assessment_evidence as ev

    target = uuid4()
    scan_id = uuid4()
    hunt_id = uuid4()
    verified_id = uuid4()
    unverified_id = uuid4()
    rows = {
        verified_id: dict(fingerprint="fp-verified", sources=[]),
        unverified_id: dict(fingerprint="fp-unverified", sources=[]),
    }

    async def fake_read_detail_findings(*_args, **_kwargs):
        return [], 0, False

    monkeypatch.setattr(ev, "read_detail_findings", fake_read_detail_findings)

    class _FakeConn:
        def __init__(self, unledgered_rows, *, history_incomplete=False):
            self._unledgered = unledgered_rows
            self._history_incomplete = history_incomplete
            self._fetch_calls = 0

        async def fetchrow(self, sql, *_args):
            if "FROM scans" in sql:
                return dict(duration_seconds=10, coverage_status="complete", status="completed",
                            current_phase="completed", report={"findings": []})
            return dict(duration_seconds=20, verification_history_incomplete=self._history_incomplete)

        async def fetch(self, sql, *_args):
            self._fetch_calls += 1
            if "finding_hunt_verifications" in sql:
                return [dict(finding_id=verified_id, status="completed")]
            return self._unledgered

    pair = AssessmentCapture(scan_id=scan_id, hunt_id=hunt_id, comparable=True)
    # Ordinary unverified Hunt finding does not block paired comparison.
    ok_conn = _FakeConn([dict(
        id=unverified_id, target_id=target, severity="medium",
        evidence={"proof_state": "unverified", "authoritative": False},
        last_verification_verdict=None, latest_retest_mode=None,
    )])
    compared = asyncio.run(ev.compare_runs(ok_conn, target, pair, rows, []))
    assert compared["hunt"] == 1 and compared["hunt_only"] == 1

    # Even a surviving proof cannot establish the original total after a deletion.
    incomplete = _FakeConn([], history_incomplete=True)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(ev.compare_runs(incomplete, target, pair, rows, []))
    assert exc.value.status_code == 409 and "verification history" in exc.value.detail

    # Un-ledgered verified Hunt finding still fails closed with 409.
    bad_conn = _FakeConn([dict(
        id=unverified_id, target_id=target, severity="high",
        evidence={"verification_verdict": "exploited"},
        last_verification_verdict="exploited", latest_retest_mode="deterministic",
    )])
    with pytest.raises(HTTPException) as exc:
        asyncio.run(ev.compare_runs(bad_conn, target, pair, rows, []))
    assert exc.value.status_code == 409
