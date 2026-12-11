"""A finding retest of an archived target is refused, as a Scan of it is (target_archived).

Unit fixtures: an in-memory connection that answers only the archived-target check; no database,
queue or network.
"""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
import sys
import uuid

import pytest
from fastapi import HTTPException

ROOT = Path(__file__).resolve().parents[1]
for path in (ROOT / "api", ROOT / "scanner"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

import finding_routes.router as findings_router  # noqa: E402

ARCHIVED = uuid.uuid4()
ACTIVE = uuid.uuid4()


class _Conn:
    async def fetchval(self, sql, *args):
        assert "SELECT is_active FROM targets" in sql, sql
        return args[0] != ARCHIVED


class _Pool:
    @asynccontextmanager
    async def acquire(self):
        yield _Conn()


class _Redis:
    def ping(self):
        return True


def _finding(finding_id: str, target_id: uuid.UUID) -> dict:
    return {"id": finding_id, "target_id": target_id, "source": "scan", "title": "fixture",
            "url": "https://app.fixture.invalid/x", "target_url": "https://app.fixture.invalid"}


class _PastTheGuard(Exception):
    pass


def _patch(monkeypatch, findings: dict[str, dict]):
    async def record(_conn, finding_id):
        return findings.get(finding_id)

    async def no_receipt(*_a, **_k):
        return None

    def past_the_guard(*_a, **_k):
        raise _PastTheGuard

    monkeypatch.setattr(findings_router, "_pool_provider", lambda: _Pool())
    monkeypatch.setattr(findings_router, "get_redis", lambda: _Redis())
    monkeypatch.setattr(findings_router, "get_finding_record", record)
    monkeypatch.setattr(findings_router, "_require_approval_receipt_if_policy_enabled", no_receipt)
    monkeypatch.setattr(findings_router, "_record_blocked_command_result", no_receipt)
    return past_the_guard


def test_a_retest_of_an_archived_targets_finding_is_refused(monkeypatch):
    past_the_guard = _patch(monkeypatch, {"f-archived": _finding("f-archived", ARCHIVED),
                                          "f-active": _finding("f-active", ACTIVE)})
    monkeypatch.setattr(findings_router, "extract_retest_inputs", past_the_guard)
    with pytest.raises(HTTPException) as refused:
        asyncio.run(findings_router.retest_finding("f-archived"))
    assert refused.value.status_code == 409
    assert refused.value.detail["error"] == "target_archived"
    assert refused.value.detail["target_id"] == str(ARCHIVED)
    # Control: an active target's finding goes on to the retest itself.
    with pytest.raises(_PastTheGuard):
        asyncio.run(findings_router.retest_finding("f-active"))


def test_a_bulk_retest_skips_archived_targets_findings(monkeypatch):
    _patch(monkeypatch, {"f-archived": _finding("f-archived", ARCHIVED),
                         "f-active": _finding("f-active", ACTIVE)})
    # The active target's finding reaches the next refusal (no single-request retest).
    monkeypatch.setattr(findings_router, "retest_refusal_reason", lambda *_a: "retest_by_rescan_only")
    result = asyncio.run(findings_router.bulk_retest_findings(
        findings_router.FindingsBulkRetestRequest(finding_ids=["f-archived", "f-active"])))
    assert (result["status"], result["queued"]) == ("blocked", [])
    assert result["skipped"] == [
        {"finding_id": "f-archived", "reason": "target_archived"},
        {"finding_id": "f-active", "reason": "retest_by_rescan_only"},
    ]


def test_bulk_retest_filter_mode_excludes_archived_targets_before_limit(monkeypatch):
    seen_queries: list[str] = []

    class _QueryConn(_Conn):
        async def fetch(self, query, *args):
            seen_queries.append(query)
            return []

    class _QueryPool:
        def acquire(self):
            class _Ctx:
                async def __aenter__(self): return _QueryConn()
                async def __aexit__(self, *_a): return False
            return _Ctx()

    _patch(monkeypatch, {})
    monkeypatch.setattr(findings_router, "_pool_provider", lambda: _QueryPool())
    result = asyncio.run(findings_router.bulk_retest_findings(
        findings_router.FindingsBulkRetestRequest(root_domain="example.test", limit=10),
    ))
    assert result["queued"] == []
    assert seen_queries and "t.is_active = true" in seen_queries[0]
