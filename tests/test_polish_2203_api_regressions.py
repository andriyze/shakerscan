"""Regression tests for 2.20.3 API validation, archival filtering, and dashboard parity."""
from __future__ import annotations

import asyncio
import sys
import types
import uuid
from pathlib import Path

import pytest
from fastapi import HTTPException

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "api", ROOT / "scanner"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from investigation_routes import list_query as inv_list_query  # noqa: E402
from list_contract import SqlParams  # noqa: E402
from operations import router as ops_router  # noqa: E402
from targets import router as targets_router  # noqa: E402


def _run(coro):
    return asyncio.run(coro)


def test_candidate_filters_exclude_archived_targets_by_default():
    params = SqlParams()
    where = inv_list_query.candidate_filters(
        plane=None, target_id=None, device_target_id=None, status=None, params=params
    )
    sql = " AND ".join(where)
    assert "t.is_active = true" in sql

    explicit_params = SqlParams()
    tid = uuid.uuid4()
    explicit_where = inv_list_query.candidate_filters(
        plane=None, target_id=tid, device_target_id=None, status=None, params=explicit_params
    )
    assert all("t.is_active = true" not in clause for clause in explicit_where)


def test_malformed_uuid_returns_400_not_500_across_guarded_routes():
    bad = "not-a-uuid"

    calls = [
        lambda: ops_router.get_discovery(bad),
        lambda: targets_router.update_target(bad, targets_router.TargetUpdate(name="x")),
        lambda: targets_router.scan_target(bad),
        lambda: targets_router.get_application_graph(bad, types.SimpleNamespace(headers={})),
        lambda: targets_router.asm_list_endpoints(bad),
        lambda: targets_router.asm_coverage(bad),
        lambda: targets_router.asm_test(bad),
        lambda: targets_router.asm_recon(bad),
        lambda: targets_router.asm_prune(bad),
        lambda: targets_router.asm_improve(bad),
        lambda: targets_router.asm_get_policy(bad),
        lambda: targets_router.asm_set_policy(bad, targets_router.AsmPolicyUpdate(enabled=False)),
        lambda: targets_router.asm_diff(bad),
        lambda: targets_router.asm_gaps(bad),
    ]

    for make_coro in calls:
        with pytest.raises(HTTPException) as exc:
            _run(make_coro())
        assert exc.value.status_code == 400


def test_asm_set_policy_refuses_enabling_on_archived_target(monkeypatch):
    tid = str(uuid.uuid4())

    class _FakeConn:
        async def fetchrow(self, query, *args):
            return {
                "url": "https://archived.example.test",
                "asm_enabled": False,
                "asm_config": {},
                "is_active": False,
            }

    class _Acquire:
        async def __aenter__(self):
            return _FakeConn()

        async def __aexit__(self, exc_type, exc, tb):
            return False

    class _FakePool:
        def acquire(self):
            return _Acquire()

    monkeypatch.setattr(targets_router, "_pool", lambda: _FakePool())
    monkeypatch.setattr(targets_router, "get_redis", lambda: object())

    with pytest.raises(HTTPException) as exc:
        _run(targets_router.asm_set_policy(tid, targets_router.AsmPolicyUpdate(enabled=True)))
    assert exc.value.status_code == 409
    assert exc.value.detail["error"] == "target_archived"
    assert exc.value.detail["target_id"] == tid
