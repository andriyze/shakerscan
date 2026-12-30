from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
from types import SimpleNamespace
import uuid

import pytest

from api.hunt import run_router
from api.hunt.run_service import (
    HuntRunService,
    hunt_action_outcome_summary,
    public_hunt_action,
    public_hunt_action_trace,
    public_hunt_run,
)
from api.hunt.worker_accounting import (
    worker_hunt_budget_accounting, worker_replay_settlement_matches,
)


def _row(**overrides):
    values = {
        "id": uuid.uuid4(),
        "target_kind": "web",
        "target_id": uuid.uuid4(),
        "device_target_id": None,
        "objective": "Inspect the fixture",
        "status": "active",
        "budget_profile": "fast",
        "policy_json": json.dumps({
            "allowed_capabilities": ["collections.inspect"],
        }),
        "budget_json": {"max_http_requests": 10},
        "budget_used_json": "{}",
        "context_pack": {"secret_values_visible_to_planner": False},
        "stop_reason": None,
        "final_debrief": None,
        "created_at": datetime(2026, 8, 25, tzinfo=timezone.utc),
        "updated_at": datetime(2026, 8, 25, tzinfo=timezone.utc),
    }
    values.update(overrides)
    return values


class _Acquire:
    def __init__(self, connection):
        self.connection = connection

    async def __aenter__(self):
        return self.connection

    async def __aexit__(self, *_args):
        return False


class _Pool:
    def __init__(self, connection):
        self.connection = connection
        if not hasattr(connection, "transaction"):
            connection.transaction = lambda: _Acquire(connection)

    def acquire(self):
        return _Acquire(self.connection)


def test_public_hunt_projection_is_metadata_only_and_legacy_fail_closed():
    item = public_hunt_run(_row())

    assert item["hunt_id"]
    assert item["target_id"]
    assert item["capabilities"][0]["name"] == "collections.inspect"
    assert item["context_pack"]["secret_values_visible_to_planner"] is False
    assert item["created_at"] == "2026-08-25T00:00:00+00:00"

    legacy = public_hunt_run(_row(policy_json={}))
    assert legacy["capabilities"] == []


def test_public_hunt_action_projection_omits_inputs_and_arbitrary_result_content():
    scan_id = uuid.uuid4()
    finding_id = uuid.uuid4()
    action = public_hunt_action({
        "id": uuid.uuid4(),
        "capability_name": "device.inspect",
        "status": "completed",
        "input_summary": {
            "input": {"password": "must-not-leak"},
            "input_digest": "input-digest",
            "idempotency_key_sha256": "idempotency-digest",
        },
        "result_summary": {
            "ok": True,
            "partial": False,
            "timed_out": False,
            "secret": "must-not-leak",
            "observations": [{"message": "must-not-leak"}],
            "budget_consumed": {"agent_actions": 1, "invalid": "hidden"},
                "budget_accounting": {
                    "charge_basis": "capability_reported_settlement",
                    "settlement_status": "succeeded",
                    "reservation_id": "reservation-1",
                "reserved": {"agent_actions": 1, "http_requests": 24},
                "actual": {"agent_actions": 1, "http_requests": 1},
                "released": {"http_requests": 23},
                "used_after_reconciliation": {"agent_actions": 4, "http_requests": 7},
            },
            "data": {
                "scan_id": str(scan_id),
                "finding_ids": [str(finding_id), "not-a-uuid"],
            },
        },
        "receipt_id": uuid.uuid4(),
        "started_at": datetime(2026, 8, 25, tzinfo=timezone.utc),
        "completed_at": datetime(2026, 8, 25, tzinfo=timezone.utc),
    })

    serialized = json.dumps(action)
    assert "must-not-leak" not in serialized
    assert action["input_digest"] == "input-digest"
    assert action["result"]["observation_count"] == 1
    assert action["result"]["budget_consumed"] == {
        "agent_actions": 1,
        "http_requests": 1,
    }
    assert action["result"]["budget_accounting"] == {
        "schema_version": "hunt-budget-settlement/v1",
        "basis": "exact_settlement",
        "settlement_status": "succeeded",
        "reservation_id": "reservation-1",
        "charge_basis": "capability_reported_settlement",
        "reserved": {"agent_actions": 1, "http_requests": 24},
        "actual": {"agent_actions": 1, "http_requests": 1},
        "released": {"http_requests": 23},
        "overspent": {},
        "used_after_reconciliation": {"agent_actions": 4, "http_requests": 7},
    }
    assert action["result"]["reference_ids"]["scan_ids"] == [str(scan_id)]
    assert action["result"]["reference_ids"]["finding_ids"] == [str(finding_id)]


def test_public_hunt_action_projects_content_safe_worker_record_count():
    action = public_hunt_action({
        "id": uuid.uuid4(),
        "capability_name": "web.crawl",
        "status": "completed",
        "input_summary": {},
        "result_summary": {
            "status": "success",
            "record_count": 45,
        },
    })

    assert action["result"]["observation_count"] == 45


def test_public_hunt_action_prefers_canonical_worker_observation_count():
    action = public_hunt_action({
        "id": uuid.uuid4(),
        "capability_name": "web.probe",
        "status": "completed",
        "input_summary": {},
        "result_summary": {
            "status": "success",
            "observation_count": 1,
            "record_count": 999,
            "budget_consumed": {"http_requests": 1, "agent_actions": 1},
        },
    })

    assert action["result"]["observation_count"] == 1
    assert action["result"]["budget_consumed"] == {
        "http_requests": 1,
        "agent_actions": 1,
    }
    assert action["result"]["budget_accounting"]["basis"] == "legacy_reported_charge"
    assert action["result"]["budget_accounting"]["charge_basis"] == "legacy_unknown"
    assert action["result"]["budget_accounting"]["actual"] == {}


def test_accounting_without_a_reservation_is_not_labeled_exact():
    action = public_hunt_action({
        "id": uuid.uuid4(),
        "capability_name": "web.crawl",
        "status": "completed",
        "input_summary": {},
        "result_summary": {
            "budget_consumed": {"http_requests": 3},
            "budget_accounting": {
                "settlement_status": "worker_managed",
                "actual": {"http_requests": 3},
            },
        },
    })

    assert action["result"]["budget_accounting"]["basis"] == "no_reservation"


def test_worker_settlement_projects_success_and_exact_usage():
    receipt_id = uuid.uuid4()
    reservation_id = str(uuid.uuid4())
    accounting = worker_hunt_budget_accounting(
        {"browser_actions": 1, "http_requests": 128},
        {"browser_actions": 1, "http_requests": 62},
        {"browser_actions": 1, "http_requests": 62},
        reservation_id=reservation_id,
        settlement_status="succeeded",
    )
    action = public_hunt_action({
        "id": uuid.uuid4(),
        "capability_name": "browser.login_check",
        "status": "completed",
        "receipt_id": receipt_id,
        "input_summary": {},
        "result_summary": {
            "status": "success", "ok": True, "budget_accounting": accounting,
            "budget_consumed": {"browser_actions": 1, "http_requests": 62},
        },
    })

    assert action["result"]["ok"] is True
    assert action["result"]["budget_accounting"]["basis"] == "exact_settlement"
    assert action["result"]["budget_accounting"]["reservation_id"] == reservation_id
    assert action["result"]["budget_accounting"]["released"]["http_requests"] == 66
    assert hunt_action_outcome_summary([action])["successful_calls"] == 1


def test_historical_worker_settlement_requires_matching_receipt():
    receipt_id = uuid.uuid4()
    result = {
        "status": "success",
        "budget_reservation_id": str(uuid.uuid4()),
        "budget_reservation_state": "committed",
        "receipt_id": str(receipt_id),
        "budget_accounting": {
            "reserved": {"http_requests": 128},
            "actual": {"http_requests": 62},
        },
    }
    row = {
        "id": uuid.uuid4(), "capability_name": "browser.login_check",
        "status": "completed", "receipt_id": receipt_id,
        "input_summary": {}, "result_summary": result,
    }
    action = public_hunt_action(row)
    assert action["result"]["ok"] is True
    assert action["result"]["budget_accounting"]["basis"] == "exact_settlement"

    result["receipt_id"] = str(uuid.uuid4())
    unmatched = public_hunt_action(row)
    assert unmatched["result"]["ok"] is None
    assert unmatched["result"]["budget_accounting"]["basis"] == "no_reservation"


def test_replay_worker_settlement_must_match_the_stored_receipt_and_charge():
    reservation_id = str(uuid.uuid4())
    receipt_id = str(uuid.uuid4())
    actual = {"agent_actions": 1, "http_requests": 2}
    stored = SimpleNamespace(
        record=SimpleNamespace(
            terminal=True, reservation_id=reservation_id,
            status="committed", actual=actual,
        ),
        action_digest="action-digest",
        receipt={"receipt_id": receipt_id},
    )
    payload = {
        "durable_budget_settled": True,
        "reservation_id": reservation_id,
        "receipt_id": receipt_id,
    }
    action = {
        "status": "completed",
        "receipt_id": uuid.UUID(receipt_id),
        "result_summary": json.dumps({
            "ok": True,
            "budget_reservation_id": reservation_id,
            "budget_reservation_state": "committed",
            "budget_accounting": worker_hunt_budget_accounting(
                {"agent_actions": 1, "http_requests": 25}, actual, actual,
                reservation_id=reservation_id, settlement_status="succeeded",
            ),
        }),
    }
    assert worker_replay_settlement_matches(
        payload, stored, action, action_digest="action-digest",
    )
    action["result_summary"] = json.dumps({
        **json.loads(action["result_summary"]),
        "budget_accounting": {"settlement_status": "worker_managed"},
    })
    assert not worker_replay_settlement_matches(
        payload, stored, action, action_digest="action-digest",
    )
    assert not worker_replay_settlement_matches(
        payload, stored, action, action_digest="wrong-digest",
    )


def test_factual_hunt_outcome_excludes_unsuccessful_action_claims():
    finding_id = str(uuid.uuid4())
    summary = hunt_action_outcome_summary([
        {
            "status": "completed",
            "result": {"ok": True, "observation_count": 2, "reference_ids": {"finding_ids": [finding_id]}},
        },
        {
            "status": "blocked",
            "result": {"observation_count": 99, "reference_ids": {"finding_ids": [str(uuid.uuid4())]}},
        },
    ])

    assert summary["capability_calls"] == 1
    assert summary["total_capability_calls"] == 2
    assert summary["observation_count"] == 2
    assert summary["finding_ids"] == [finding_id]
    assert summary["action_statuses"] == {"completed": 1, "blocked": 1}
    assert summary["successful_calls"] == 1
    assert summary["executed_calls"] == 1
    assert summary["indeterminate_calls"] == 0


def test_hunt_outcome_does_not_call_unknown_or_false_results_successful():
    summary = hunt_action_outcome_summary([
        {"status": "completed", "result": {"ok": False, "observation_count": 1}},
        {"status": "completed", "result": {"ok": None, "observation_count": 2}},
        {"status": "partial", "result": {"ok": True, "observation_count": 3}},
        {"status": "blocked", "result": {"ok": False, "observation_count": 99}},
    ])

    assert summary["schema_version"] == "hunt-outcome-summary/v3"
    assert summary["capability_calls"] == 0
    assert summary["successful_calls"] == 0
    assert summary["unsuccessful_calls"] == 1
    assert summary["indeterminate_calls"] == 1
    assert summary["partial_calls"] == 1
    assert summary["executed_calls"] == 3
    assert summary["attempted_calls"] == 4
    assert summary["observation_count"] == 6


def test_explicit_hunt_trace_preserves_decision_without_secrets_or_hidden_thoughts():
    trace = public_hunt_action_trace({
        "id": uuid.uuid4(),
        "capability_name": "http.request",
        "status": "completed",
        "input_summary": {
            "input": {"method": "POST", "path": "/login", "password": "opaque"},
            "input_digest": "input-digest",
            "idempotency_key_sha256": "key-digest",
        },
        "result_summary": {"ok": True, "secret": "response-secret"},
    })

    assert trace["decision"]["kind"] == "explicit_capability_selection"
    assert trace["decision"]["input"]["path"] == "/login"
    assert trace["decision"]["input"]["password"] == "***"
    assert trace["outcome"]["secret"] == "***"
    assert "opaque" not in json.dumps(trace)
    assert "response-secret" not in json.dumps(trace)


@pytest.mark.parametrize(("marker", "origin"), [(True, "engine"), (False, "external"), (None, "unknown")])
def test_trace_distinguishes_verified_findings_from_references_and_caller_claims(marker, origin):
    verified, mentioned = uuid.uuid4(), uuid.uuid4()
    summary = {"input": {"engine_work": True, "origin": "engine"}}
    if marker is not None:
        summary["engine_work"] = marker
    trace = public_hunt_action_trace({
        "id": uuid.uuid4(), "capability_name": "candidate.verify", "status": "completed",
        "input_summary": json.dumps(summary),
        "result_summary": {"finding_id": str(mentioned), "verified_finding_ids": [str(mentioned)]},
        "verified_finding_ids": [verified],
    })
    assert trace["decision"]["origin"] == origin
    assert trace["verified_finding_ids"] == [str(verified)]
    assert str(mentioned) in trace["result"]["reference_ids"]["finding_ids"]


# Fixture row of hunt_credential_uses: a credential shared to the Hunt target from another target.
_USE_ID, _USE_ACTION, _USE_PROFILE = uuid.UUID(int=901), uuid.UUID(int=902), uuid.UUID(int=903)
_USE_HOME = uuid.UUID("0b0e6a51-63a2-4d8c-9c55-1f3c3b6c0a01")
CREDENTIAL_USE_ROW = {
    "id": _USE_ID, "action_id": _USE_ACTION, "profile_id": _USE_PROFILE, "profile_version": 3,
    "source": f"shared_from:{_USE_HOME}", "slot": "secondary",
    "used_at": datetime(2026, 10, 7, tzinfo=timezone.utc),
}
EXPECTED_CREDENTIAL_USE = {
    "schema_version": "hunt-credential-use/v1", "id": str(_USE_ID), "action_id": str(_USE_ACTION),
    "profile_id": str(_USE_PROFILE), "profile_version": 3, "source": f"shared_from:{_USE_HOME}",
    "selected": False, "shared_from_target_id": str(_USE_HOME), "slot": "secondary",
    "used_at": "2026-10-07T00:00:00+00:00", "secret_values_visible": False,
}

# A discovered secret the Hunt sent by reference (B17: it was only in the store's use table).
_SECRET_ID = uuid.UUID("5d2c1e0a-6f3b-4c8e-9a71-2b4d6e8f0a13")
SECRET_USE_ROW = {
    "id": uuid.UUID(int=904), "secret_id": _SECRET_ID, "action_id": _USE_ACTION,
    "destination_host": "app.example.test", "used_at": datetime(2026, 10, 7, tzinfo=timezone.utc),
    "kind": "password", "label": "DB_PASSWORD", "own": False,
}
EXPECTED_SECRET_USE = {
    "schema_version": "hunt-discovered-secret-use/v1", "id": str(uuid.UUID(int=904)),
    "ref": f"secret://{_SECRET_ID}", "kind": "password", "label": "DB_PASSWORD",
    "action_id": str(_USE_ACTION), "destination_host": "app.example.test",
    "granted": True, "used_at": "2026-10-07T00:00:00+00:00",
    # 2.11: a try on another target's login names its grant and the answer; an agent view is flagged.
    "permission_grant_id": None, "outcome": None, "disclosed_to_agent": False,
    "secret_values_visible": False,
}


def test_hunt_run_service_get_includes_canonical_action_ledger():
    hunt_id = str(uuid.uuid4())

    class Connection:
        async def fetchrow(self, query, *args):
            assert "LEFT JOIN targets t ON t.id=h.target_id" in query
            return _row(id=uuid.UUID(hunt_id), target_url="https://app.example.test",
                        target_name="App", root_domain="example.test")

        async def fetch(self, query, *args):
            if "SELECT private_http_result FROM hunt_actions" in query:
                return []
            if "FROM credential_profiles" in query or "FROM credential_profile_versions" in query or "FROM hunt_saved_logins" in query or "FROM hunt_credential_grants" in query:
                return []
            if "FROM hunt_skill_events" in query:
                return []
            if "FROM findings" in query or "FROM investigation_candidates" in query:
                return []
            if "FROM hunt_credential_uses" in query:
                assert args[0] == uuid.UUID(hunt_id)
                return [CREDENTIAL_USE_ROW]
            if "FROM discovered_secret_uses u" in query:
                assert args[0] == uuid.UUID(hunt_id)
                return [SECRET_USE_ROW]
            if "FROM hunt_permission_requests" in query:
                return []
            assert "FROM hunt_actions WHERE hunt_run_id=$1" in query
            assert args == (uuid.UUID(hunt_id),)
            return [{
                "id": uuid.uuid4(),
                "capability_name": "collections.inspect",
                "status": "completed",
                "input_summary": {},
                "result_summary": {},
                "receipt_id": uuid.uuid4(),
                "started_at": datetime(2026, 8, 25, tzinfo=timezone.utc),
                "completed_at": datetime(2026, 8, 25, tzinfo=timezone.utc),
            }]

    service = HuntRunService(lambda: _Pool(Connection()))
    result = asyncio.run(service.get(hunt_id))

    assert (result["target_url"], result["target_name"], result["root_domain"]) == (
        "https://app.example.test", "App", "example.test")
    assert len(result["actions"]) == 1
    assert result["actions"][0]["capability_name"] == "collections.inspect"
    # Read-only credential-use ledger: ids, version and source only.
    assert result["credential_uses"] == [EXPECTED_CREDENTIAL_USE]
    assert result["discovered_secret_uses"] == [EXPECTED_SECRET_USE]
    assert result["outcome_summary"] == {
        "schema_version": "hunt-outcome-summary/v3",
        "capability_calls": 0,
        "total_capability_calls": 1,
        "attempted_calls": 1,
        "executed_calls": 1,
        "rejected_calls": 0,
        "other_calls": 0,
        "successful_calls": 0,
        "unsuccessful_calls": 0,
        "indeterminate_calls": 1,
        "partial_calls": 0,
        "action_statuses": {"completed": 1},
        "observation_count": 0,
        "finding_ids": [],
        "finding_count": 0,
        "finding_ids_truncated": False,
        "candidate_ids": [],
        "candidate_count": 0,
        "candidate_ids_truncated": False,
        "evidence_ids": [],
    }


class _ActionLedgerConnection:
    """Answers the Hunt read's queries over an in-memory action ledger as Postgres would: the
    ORDER BY, the status filter and LIMIT/OFFSET are applied, so a test sees which rows a bounded
    query really returns. Unit fixture, not a database."""

    def __init__(self, hunt_id, rows, *, credential_uses=0, secret_uses=0):
        self.hunt_id = uuid.UUID(str(hunt_id))
        self.rows = rows
        self.credential_uses = credential_uses
        self.secret_uses = secret_uses
        self.action_queries = []
        # The settled horizon of a paged read; by default no other transaction is open.
        self.horizon = datetime(2030, 1, 1, tzinfo=timezone.utc)

    async def fetchrow(self, query, *args):
        return _row(id=self.hunt_id)

    async def fetchval(self, query, *args):
        assert "FROM pg_stat_activity" in query, query
        return self.horizon

    async def fetch(self, query, *args):
        if "FROM hunt_actions" in query and "GROUP BY" not in query:
            self.action_queries.append((" ".join(query.split()), args))
            ordered = sorted(self.rows, key=lambda item: (item["started_at"], item["id"]))
            if "status = ANY($2::text[])" in query:
                ordered = [item for item in ordered if item["status"] in args[1]]
            if "DESC" in query:
                ordered.reverse()
            if "LIMIT $2 OFFSET $3" in query:
                ordered = ordered[args[2]:args[2] + args[1]]
            elif "LIMIT $3" in query:
                ordered = ordered[:args[2]]
            elif "LIMIT $2" in query:
                ordered = ordered[:args[1]]
            if query.startswith("SELECT status, receipt_id, result_summary "):
                return [{key: item[key] for key in ("status", "receipt_id", "result_summary")}
                        for item in ordered]
            if "AS timeline_settled" in query:
                return [{**item, "timeline_settled": item["started_at"] < args[-1]} for item in ordered]
            return ordered
        when = datetime(2026, 8, 25, tzinfo=timezone.utc)
        if "FROM hunt_credential_uses" in query:
            return [{
                "id": uuid.uuid4(), "action_id": uuid.uuid4(), "profile_id": uuid.uuid4(),
                "profile_version": 1, "source": "selected", "slot": "login", "used_at": when,
            } for _ in range(min(self.credential_uses, args[1]))]
        if "FROM discovered_secret_uses" in query:
            return [{
                "id": uuid.uuid4(), "secret_id": uuid.uuid4(), "action_id": None,
                "destination_host": "app.example", "used_at": when, "permission_grant_id": None,
                "outcome": None, "revealed_by": None, "kind": "password", "label": "x", "own": True,
            } for _ in range(min(self.secret_uses, args[1]))]
        return []


def _ledger_action(status, *, minute, result=None, receipt=True, capability="http.request"):
    return {
        "id": uuid.uuid4(),
        "capability_name": capability,
        "status": status,
        "input_summary": {"input": {"method": "GET", "path": "/"}, "input_digest": "d" * 64},
        "result_summary": result if result is not None else {},
        "receipt_id": uuid.uuid4() if receipt else None,
        "started_at": datetime(2026, 8, 25, 0, minute, tzinfo=timezone.utc),
        "completed_at": None,
    }


def test_hunt_run_service_get_supports_omitting_and_paging_actions():
    hunt_id = str(uuid.uuid4())
    action_rows = [
        _ledger_action("completed", minute=index, result={"ok": True, "observation_count": 1})
        for index in range(7)
    ]
    action_rows.append(_ledger_action("running", minute=7, receipt=False, capability="sqli.verify"))
    connection = _ActionLedgerConnection(hunt_id, action_rows)
    service = HuntRunService(lambda: _Pool(connection))

    omitted = asyncio.run(service.get(hunt_id, include_actions=False))
    assert omitted["actions"] == []
    assert omitted["actions_omitted"] is True
    assert omitted["actions_total"] == 8
    assert [item["action_id"] for item in omitted["recent_actions"]] == [
        str(item["id"]) for item in action_rows[-5:]
    ]
    assert [item["status"] for item in omitted["in_flight_actions"]] == ["running"]
    assert omitted["outcome_summary"]["total_capability_calls"] == 8
    assert omitted["outcome_summary"]["successful_calls"] == 7
    # Only bounded queries send whole action rows; the unbounded summary read takes no action input.
    assert connection.action_queries
    for query, _args in connection.action_queries:
        assert "LIMIT" in query or (
            query.startswith("SELECT status, receipt_id, result_summary FROM") and "input_summary" not in query
        )

    page1 = asyncio.run(service.get(hunt_id, actions_limit=3, actions_offset=0))
    assert [item["action_id"] for item in page1["actions"]] == [str(item["id"]) for item in action_rows[:3]]
    assert page1["actions_total"] == 8
    assert page1["actions_offset"] == 0
    assert page1["actions_limit"] == 3
    assert page1["actions_has_more"] is True
    assert page1["actions_omitted"] is True

    page3 = asyncio.run(service.get(hunt_id, actions_limit=3, actions_offset=6))
    assert len(page3["actions"]) == 2
    assert page3["actions_has_more"] is False
    assert page3["actions"][-1]["capability_name"] == "sqli.verify"
    assert page3["outcome_summary"] == omitted["outcome_summary"]

    past = asyncio.run(service.get(hunt_id, actions_limit=3, actions_offset=50))
    assert past["actions"] == [] and past["actions_has_more"] is False and past["actions_total"] == 8
    # The resume point is the page's last settled row; an open transaction that began at minute 1
    # holds it before rows stamped at or after then, and a page with none settled does not move it.
    assert page1["actions_next_after"] == str(action_rows[2]["id"])
    assert page3["actions_next_after"] == str(action_rows[7]["id"])
    connection.horizon = datetime(2026, 8, 25, 0, 1, tzinfo=timezone.utc)
    held = asyncio.run(service.get(hunt_id, actions_limit=3, actions_offset=0))
    assert held["actions_next_after"] == str(action_rows[0]["id"])
    beyond = asyncio.run(service.get(hunt_id, actions_limit=3, actions_offset=3))
    assert len(beyond["actions"]) == 3 and beyond["actions_next_after"] is None
    assert past["actions_next_after"] is None, "an empty page names no resume point"


def test_slim_hunt_read_lists_every_action_finish_waits_for():
    """A reserved action is in flight: finish refuses while one exists and tells the agent to wait
    until in_flight_actions is 0, so the view without the action history must list it."""
    from api.hunt.activity import IN_FLIGHT_STATES

    assert set(IN_FLIGHT_STATES) == {"reserved", "running"}
    hunt_id = str(uuid.uuid4())
    rows = [_ledger_action("completed", minute=index, result={"ok": True}) for index in range(30)]
    rows[2] = _ledger_action("reserved", minute=2, receipt=False)
    rows[3] = _ledger_action("running", minute=3, receipt=False)
    rows[4] = _ledger_action("awaiting_permission", minute=4, receipt=False)
    connection = _ActionLedgerConnection(hunt_id, rows)
    slim = asyncio.run(HuntRunService(lambda: _Pool(connection)).get(hunt_id, include_actions=False))

    assert [(item["action_id"], item["status"]) for item in slim["in_flight_actions"]] == [
        (str(rows[2]["id"]), "reserved"), (str(rows[3]["id"]), "running"),
    ]
    # Old in-flight actions are listed however many actions came after them.
    assert all(item["status"] == "completed" for item in slim["recent_actions"])


def test_slim_and_paged_outcome_summary_equals_the_full_record():
    """The summary read from (status, receipt_id, result_summary) alone is exactly the summary of
    the full action projections, over every branch the summary distinguishes."""
    finding, candidate, evidence = (str(uuid.uuid4()) for _ in range(3))
    exact = {"reservation_id": "r-1", "settlement_status": "succeeded", "actual": {"http_requests": 1}}
    results = [
        ("completed", True, {"ok": True, "observations": [{}, {}], "finding_id": finding}),
        ("completed", True, {"ok": False, "record_count": 4}),
        ("completed", True, {"observation_count": 2, "nested": {"candidate_ids": [candidate, "nope"]}}),
        ("completed", True, {"status": "success", "budget_accounting": exact}),
        ("failed", False, {"error": "budget_exhausted: http_requests"}),
        ("failed", True, {"ok": False, "evidence_ref": evidence}),
        ("blocked", False, {"refusal_stage": "admission", "error": "needs permission"}),
        ("blocked", True, {"budget_accounting": {**exact, "charge_basis": "not_charged"}}),
        ("blocked", True, {"execution_started": False}),
        ("blocked", True, {}),
        ("partial", True, {"partial": True, "observation_count": 3}),
        ("awaiting_permission", False, {"refusal_stage": "admission"}),
        ("reserved", False, {}),
        ("running", False, {}),
        ("cancelled", False, {}),
    ]
    rows = [
        _ledger_action(status, minute=index, receipt=receipt, result=json.dumps(result))
        for index, (status, receipt, result) in enumerate(results)
    ]
    hunt_id = str(uuid.uuid4())
    service = HuntRunService(lambda: _Pool(_ActionLedgerConnection(hunt_id, rows)))
    full = asyncio.run(service.get(hunt_id))
    slim = asyncio.run(service.get(hunt_id, include_actions=False))
    paged = asyncio.run(service.get(hunt_id, actions_limit=2, actions_offset=4))

    assert slim["outcome_summary"] == full["outcome_summary"]
    assert paged["outcome_summary"] == full["outcome_summary"]
    narrow = [{key: row[key] for key in ("status", "receipt_id", "result_summary")} for row in rows]
    assert hunt_action_outcome_summary([public_hunt_action(row) for row in narrow]) == (
        hunt_action_outcome_summary([public_hunt_action(row) for row in rows])
    )
    summary = full["outcome_summary"]
    assert summary["total_capability_calls"] == len(rows)
    assert summary["rejected_calls"] >= 2 and summary["partial_calls"] == 1
    assert summary["evidence_ids"] == [evidence]
    assert candidate in summary["candidate_ids"]


@pytest.mark.parametrize(
    "include_actions, actions_limit, limit",
    [(False, None, 50), (True, 2, 50), (True, None, 2000)],
)
def test_hunt_read_says_when_credential_and_secret_uses_are_cut(include_actions, actions_limit, limit):
    hunt_id = str(uuid.uuid4())
    connection = _ActionLedgerConnection(hunt_id, [], credential_uses=limit + 5, secret_uses=limit)
    result = asyncio.run(HuntRunService(lambda: _Pool(connection)).get(
        hunt_id, include_actions=include_actions, actions_limit=actions_limit,
    ))
    assert len(result["credential_uses"]) == limit
    assert result["credential_uses_truncated"] is True
    assert len(result["discovered_secret_uses"]) == limit
    assert result["discovered_secret_uses_truncated"] is False


def test_current_finding_count_uses_bounded_live_rows_instead_of_deleted_history():
    hunt_id, live_id = uuid.uuid4(), uuid.uuid4()
    class Connection:
        rows = [{"id": live_id, "total_count": 700}]
        async def fetchrow(self, query, *args): return _row(id=hunt_id)
        async def fetch(self, query, *args):
            if "FROM findings" in query:
                assert "LIMIT 500" in query
                return self.rows
            if "FROM hunt_actions" in query:
                return [{"id": uuid.uuid4(), "capability_name": "findings.create", "status": "completed",
                         "result_summary": {"ok": True, "finding_id": str(uuid.uuid4())}}]
            return []
    conn = Connection()
    service = HuntRunService(lambda: _Pool(conn))
    summary = asyncio.run(service.get(str(hunt_id)))["outcome_summary"]
    assert summary["finding_ids"] == [str(live_id)]
    assert summary["finding_count"] == 700 and summary["finding_ids_truncated"]
    conn.rows = []
    summary = asyncio.run(service.get(str(hunt_id)))["outcome_summary"]
    assert summary["finding_ids"] == [] and summary["finding_count"] == 0
    assert not summary["finding_ids_truncated"]


def test_hunt_record_combines_explicit_trace_debrief_and_redacted_http_archive():
    hunt_id = str(uuid.uuid4())

    class Connection:
        async def fetchrow(self, query, *args):
            if query.startswith("SELECT * FROM hunt_runs"):
                return _row(
                    id=uuid.UUID(hunt_id), status="completed",
                    notes=[{"note": "Review authorization"}],
                    final_debrief={
                        "summary": "Admin token LEAKED_TOKEN_ABC123 exposed",
                        "next_actions": ["mysql -u root -pHunter2"],
                    },
                    context_pack={"ssh_plan": "mysql -u root -pHunter2"},
                )
            if "FROM http_archive_stats" in query:
                return {"attempted": 0, "stored": 0, "failed": 0, "dropped": 0}
            if "AS opaque_tunnels" in query:
                return {"capture_limited": 0, "tunnel_records": 0, "opaque_tunnels": 0}
            raise AssertionError(query)

        async def fetchval(self, query, *args):
            if query.startswith("SELECT COUNT(*) FROM http_transactions"):
                return 0
            if "credential_refs" in query:
                return None
            raise AssertionError(query)

        async def fetch(self, query, *args):
            if "SELECT private_http_result FROM hunt_actions" in query:
                return []
            if "FROM credential_profiles" in query or "FROM credential_profile_versions" in query or "FROM hunt_saved_logins" in query or "FROM hunt_credential_grants" in query:
                return []
            if "FROM hunt_skill_events" in query:
                return []
            if "FROM hunt_actions WHERE hunt_run_id=$1" in query:
                return [{
                    "id": uuid.uuid4(),
                    "capability_name": "http.request",
                    "status": "completed",
                    "input_summary": {"input": {"method": "GET", "path": "/health"}},
                    "result_summary": {"ok": True},
                    "receipt_id": uuid.uuid4(),
                    "started_at": datetime(2026, 8, 25, tzinfo=timezone.utc),
                    "completed_at": datetime(2026, 8, 25, tzinfo=timezone.utc),
                }]
            if "FROM http_transactions t" in query or "FROM http_transactions WHERE" in query:
                return []
            if "AS refused" in query:
                return []
            if "FROM hunt_actions action" in query:
                return []
            if "FROM hunt_coverage_angle_events" in query:
                return []
            if "FROM hunt_credential_uses" in query:
                return [CREDENTIAL_USE_ROW]
            if "FROM discovered_secret_uses u" in query:
                return [SECRET_USE_ROW]
            raise AssertionError(query)

    service = HuntRunService(lambda: _Pool(Connection()))
    record = asyncio.run(service.export_record(hunt_id))
    assert "credential_uses" in record["trace_policy"]["includes"]
    assert record["credential_uses"] == [EXPECTED_CREDENTIAL_USE]
    assert "discovered_secret_uses" in record["trace_policy"]["includes"]
    assert record["discovered_secret_uses"] == [EXPECTED_SECRET_USE]

    assert record["schema_version"] == "hunt-record/v1"
    assert record["trace_policy"]["kind"] == "explicit_decision_trace"
    assert "hidden_model_chain_of_thought" in record["trace_policy"]["excludes"]
    assert record["decision_trace"][0]["decision"]["input"]["path"] == "/health"
    assert "LEAKED_TOKEN_ABC123" not in json.dumps(record)
    assert "Hunter2" not in json.dumps(record)
    assert "context_pack" not in record["hunt"]
    assert record["trace_policy"]["residual_secret_risk"] is True
    assert record["http_archive"]["fidelity"] == "unavailable"
    assert "coverage_events" in record["trace_policy"]["includes"]
    assert record["coverage_ledger"]["schema_version"] == "hunt-coverage-history/v1"
    assert record["coverage_ledger"]["events_truncated"] is False
    # The route serves the same record as bytes rendered from the masking workers' output.
    rendered = json.loads(asyncio.run(service.export_record_json(hunt_id)))
    assert rendered.keys() == record.keys()
    assert rendered["http_archive"] == json.loads(json.dumps(record["http_archive"]))
    assert rendered["trace_policy"] == record["trace_policy"]


def test_hunt_run_service_lists_without_context_or_capability_expansion():
    class Connection:
        async def fetchval(self, query, *args):
            # Counted before paging so a client can report "51-100 of 240" rather than
            # only how many rows this page happened to return.
            assert query.startswith("SELECT COUNT(*)")
            assert "LIMIT" not in query
            return 240

        async def fetch(self, query, *args):
            assert "h.target_id=$1 OR h.device_target_id=$1" in query
            assert "h.status=$2" in query
            assert "LEFT JOIN targets t" in query
            assert "LIMIT $3 OFFSET $4" in query
            assert args[1:] == ("active", 25, 50)
            return [_row()]

    service = HuntRunService(lambda: _Pool(Connection()))
    result = asyncio.run(service.list(
        target_id=str(uuid.uuid4()), status="active", limit=25, offset=50,
    ))

    assert result["count"] == 1
    assert result["total"] == 240
    assert result["offset"] == 50
    assert "context_pack" not in result["hunts"][0]
    assert "capabilities" not in result["hunts"][0]

    for kwargs in (
        {"status": "invented"},
        {"target_kind": "invented"},
        {"budget_profile": "invented"},
        {"sort_by": "objective; DROP TABLE"},
    ):
        with pytest.raises(run_router.HTTPException) as exc:
            asyncio.run(service.list(limit=25, **kwargs))
        assert exc.value.status_code == 400, kwargs


def test_hunt_run_terminal_transitions_are_idempotent_and_state_guarded():
    """Finish once; a same-debrief retry says nothing changed; anything else is refused (D20).

    Soak 2026-10-07 (Hunts 522e2b7b, 343188a8): finish or cancel on a completed Hunt answered
    200 with the record and no sign that nothing had happened.
    """
    hunt_id = str(uuid.uuid4())

    class Connection:
        def __init__(self):
            self.status = "active"
            self.completed_at = None
            self.final_debrief = None
            self.updates = 0
            self.cleared_http_captures = False

        def row(self):
            return _row(
                id=uuid.UUID(hunt_id), status=self.status,
                completed_at=self.completed_at, final_debrief=self.final_debrief,
            )

        async def fetchrow(self, query, *args):
            if query.startswith("SELECT * FROM hunt_runs"):
                return self.row()
            if "FROM hunt_actions" in query:
                assert "FROM budget_reservations" in query
                return {"actions": False, "reservations": False}
            if "UPDATE hunt_runs" in query and "final_debrief=$2" in query:
                self.updates += 1
                self.status = "completed"
                self.completed_at = datetime(2026, 10, 7, tzinfo=timezone.utc)
                self.final_debrief = args[1]
                return self.row()
            if "SET status='cancelled'" in query:
                return None
            raise AssertionError(query)

        async def execute(self, query, *args):
            if "status='awaiting_permission'" in query:
                return "UPDATE 0"  # parked actions settle with the finished Hunt
            if "FOR KEY SHARE OF targets" in query:
                assert args == (uuid.UUID(hunt_id),)
                self.locks.append("target")
                return "SELECT 1"
            assert query == "UPDATE hunt_actions SET private_http_result=NULL WHERE hunt_run_id=$1"
            assert args == (uuid.UUID(hunt_id),)
            self.cleared_http_captures = True

        async def fetch(self, query, *args):
            if query.startswith("UPDATE hypotheses"):
                # The leads the finished Hunt still holds go back on the board, in this transaction.
                assert "WHERE claim_owner = $1" in query and args[0] == f"hunt:{uuid.UUID(hunt_id)}"
                self.released_claims = True
                return []
            # The permission settlement of a finished Hunt: due requests expire (D42), then
            # pending ones are withdrawn.
            assert any(marker in query for marker in (
                "SET status='expired'", "UPDATE hunt_permission_requests SET status='withdrawn'",
            )), query
            return []

    connection = Connection()
    service = HuntRunService(lambda: _Pool(connection))
    finished = asyncio.run(service.finish(
        hunt_id, summary="Done", next_actions=["Review evidence"]
    ))
    assert finished["status"] == "completed"
    assert finished["already_terminal"] is False
    assert connection.cleared_http_captures is True
    assert connection.released_claims is True

    # A retry of the same finish (its response was lost) answers the record and says so.
    retried = asyncio.run(service.finish(
        hunt_id, summary="Done", next_actions=["Review evidence"]
    ))
    assert retried["status"] == "completed"
    assert retried["already_terminal"] is True
    assert connection.updates == 1

    # A different debrief on a completed Hunt is refused rather than silently dropped.
    with pytest.raises(run_router.HTTPException) as refused_finish:
        asyncio.run(service.finish(hunt_id, summary="Another debrief", next_actions=[]))
    assert refused_finish.value.status_code == 409
    assert "already completed" in refused_finish.value.detail
    assert connection.updates == 1

    # Cancelling a completed Hunt is refused; it used to answer 200 as if it had cancelled.
    with pytest.raises(run_router.HTTPException) as refused_cancel:
        asyncio.run(service.cancel(hunt_id))
    assert refused_cancel.value.status_code == 409
    assert "already completed" in refused_cancel.value.detail


def test_finished_budget_exhausted_hunt_is_not_finished_again():
    hunt_id = str(uuid.uuid4())

    class Connection:
        async def fetchrow(self, query, *args):
            assert query.startswith("SELECT * FROM hunt_runs"), query
            return _row(
                id=uuid.UUID(hunt_id), status="budget_exhausted",
                completed_at=datetime(2026, 10, 7, tzinfo=timezone.utc),
                final_debrief=json.dumps({"summary": "First", "next_actions": []}),
            )

    with pytest.raises(run_router.HTTPException) as exc:
        asyncio.run(HuntRunService(lambda: _Pool(Connection())).finish(
            hunt_id, summary="Overwrite", next_actions=[],
        ))
    assert exc.value.status_code == 409


def test_repeated_cancel_says_the_hunt_was_already_cancelled():
    hunt_id = str(uuid.uuid4())

    class Connection:
        async def fetchrow(self, query, *args):
            if "SET status='cancelled'" in query:
                return None
            assert query.startswith("SELECT * FROM hunt_runs"), query
            return _row(id=uuid.UUID(hunt_id), status="cancelled")

        async def fetch(self, query, *args):
            assert "hunt_cancellable_jobs" in query
            return []

    result = asyncio.run(HuntRunService(lambda: _Pool(Connection())).cancel(hunt_id))
    assert result["status"] == "cancelled"
    assert result["already_terminal"] is True


def test_budget_exhausted_hunt_accepts_debrief_without_erasing_stop_reason():
    hunt_id = str(uuid.uuid4())

    class Connection:
        def __init__(self):
            self.cleared_http_captures = False
            self.locks = []

        async def fetchrow(self, query, *args):
            if query.startswith("SELECT * FROM hunt_runs"):
                self.locks.append("hunt")
                return _row(
                    id=uuid.UUID(hunt_id), status="budget_exhausted",
                    stop_reason="budget_exhausted:http_requests",
                )
            if "FROM hunt_actions" in query:
                return {"actions": False, "reservations": False}
            assert "'budget_exhausted'" in query
            assert "COALESCE(stop_reason, 'budget_exhausted')" in query
            persisted_debrief = json.loads(args[1])
            assert persisted_debrief.pop('saved_action') == {'status': 'proposed', 'step_count': 1}
            assert persisted_debrief == {
                "summary": "Budget ended after the useful checks.",
                "next_actions": ["Increase only the HTTP request ceiling."],
            }
            return _row(
                id=uuid.UUID(hunt_id), status="budget_exhausted",
                stop_reason="budget_exhausted:http_requests",
                final_debrief=args[1],
            )

        async def execute(self, query, *args):
            if "status='awaiting_permission'" in query:
                return "UPDATE 0"  # parked actions settle with the finished Hunt
            if "FOR KEY SHARE OF targets" in query:
                assert args == (uuid.UUID(hunt_id),)
                self.locks.append("target")
                return "SELECT 1"
            assert query == "UPDATE hunt_actions SET private_http_result=NULL WHERE hunt_run_id=$1"
            assert args == (uuid.UUID(hunt_id),)
            self.cleared_http_captures = True

        async def fetch(self, query, *args):
            if query.startswith("UPDATE hypotheses"):
                # The leads the finished Hunt still holds go back on the board, in this transaction.
                assert "WHERE claim_owner = $1" in query and args[0] == f"hunt:{uuid.UUID(hunt_id)}"
                self.released_claims = True
                return []
            # The permission settlement of a finished Hunt: due requests expire (D42), then
            # pending ones are withdrawn.
            assert any(marker in query for marker in (
                "SET status='expired'", "UPDATE hunt_permission_requests SET status='withdrawn'",
            )), query
            return []

    connection = Connection()
    retained = []
    async def retain(conn, run):
        assert conn is connection and run['status'] == 'budget_exhausted'
        retained.append(run['id'])
        return {'status': 'proposed', 'step_count': 1}
    result = asyncio.run(HuntRunService(lambda: _Pool(connection), finish_retainer=retain).finish(
        hunt_id,
        summary="Budget ended after the useful checks.",
        next_actions=["Increase only the HTTP request ceiling."],
    ))

    assert result["status"] == "budget_exhausted"
    assert result["stop_reason"] == "budget_exhausted:http_requests"
    assert result["final_debrief"]["summary"].startswith("Budget ended")
    assert connection.cleared_http_captures is True
    assert connection.released_claims is True
    assert retained == [uuid.UUID(hunt_id)]
    # Lock order: the target row (KEY SHARE, all a proposal insert needs), then the Hunt row, as
    # operator retractions and decisions take them; the reverse order could deadlock with them.
    assert connection.locks == ["target", "hunt"]


@pytest.mark.parametrize("source", ["action", "reservation"])
def test_hunt_finish_refuses_in_flight_actions_and_reservations(source):
    hunt_id = str(uuid.uuid4())

    class Connection:
        updated = False

        async def fetchrow(self, query, *_args):
            if query.startswith("SELECT * FROM hunt_runs"):
                assert "FOR UPDATE" in query
                return _row(id=uuid.UUID(hunt_id), status="active")
            if "FROM hunt_actions" in query:
                assert "FROM budget_reservations" in query
                assert "status IN ('reserved','running')" in query
                return {
                    "actions": source == "action",
                    "reservations": source == "reservation",
                }
            if "UPDATE hunt_runs" in query:
                self.updated = True
                return _row(id=uuid.UUID(hunt_id), status="completed")
            raise AssertionError(query)

        async def fetch(self, query, *_args):
            # What still runs, named in the refusal (a held reservation has no action row).
            assert "FROM hunt_actions" in query and "status IN ('reserved','running')" in query
            return [{"id": action_id, "capability_name": "sqli.verify", "status": "running"}] if source == "action" else []

    action_id = uuid.uuid4()
    connection = Connection()
    with pytest.raises(run_router.HTTPException) as exc:
        asyncio.run(HuntRunService(lambda: _Pool(connection)).finish(
            hunt_id, summary="Premature", next_actions=[],
        ))

    assert exc.value.status_code == 409
    assert exc.value.detail.startswith("Hunt has reserved or running actions: ")
    assert (f"sqli.verify {action_id} (running)" if source == "action"
            else "a budget reservation is still held") in exc.value.detail
    assert exc.value.detail.endswith("until in_flight_actions is 0, then finish again")
    assert connection.updated is False


def test_hunt_run_router_owns_the_complete_public_hunt_lifecycle():
    def effective_routes(routes):
        for route in routes:
            included = getattr(route, "original_router", None)
            if included is not None and getattr(included, "routes", None) is not None:
                yield from effective_routes(included.routes)
            else:
                yield route

    routes = list(effective_routes(run_router.router.routes))
    # The literal core catalog must win over the generic skill lookup.
    order = [route.path for route in routes]
    assert order.index("/hunt/skills/core") < order.index("/hunt/skills/{skill_id}")
    paths = {
        (frozenset(route.methods or ()), route.path, route.name)
        for route in routes
    }
    assert paths == {
        (frozenset({"POST"}), "/hunts", "start_hunt"),
        (frozenset({"GET"}), "/hunts/contract", "get_hunt_contract"),
        (frozenset({"GET"}), "/hunts/permission-requests", "list_permission_requests"),
        (frozenset({"GET"}), "/hunt/skills", "list_hunt_skills"),
        (frozenset({"GET"}), "/hunt/skills/core", "list_hunt_skill_core_guides"),
        (frozenset({"GET"}), "/hunt/skills/core/{guide_id}", "get_hunt_skill_core_guide"),
        (frozenset({"GET"}), "/hunt/skills/{skill_id}", "get_hunt_skill"),
        (
            frozenset({"GET"}),
            "/hunts/lifecycle-metrics",
            "get_hunt_lifecycle_metrics",
        ),
        (frozenset({"GET"}), "/hunts/{hunt_id}", "get_hunt"),
        (frozenset({"GET"}), "/hunts/{hunt_id}/checkpoint", "get_hunt_checkpoint"),
        (frozenset({"GET"}), "/hunts/{hunt_id}/coverage", "get_hunt_coverage"),
        (frozenset({"GET"}), "/hunts/{hunt_id}/coverage-angles", "get_hunt_coverage_angles"),
        (frozenset({"POST"}), "/hunts/{hunt_id}/coverage-angles", "record_hunt_coverage_angle"),
        (frozenset({"GET"}), "/hunts/{hunt_id}/record", "export_hunt_record"),
        (frozenset({"POST"}), "/hunts/{hunt_id}/skills/suggestions", "suggest_hunt_skills"),
        (frozenset({"POST"}), "/hunts/{hunt_id}/skills/{skill_id}/read", "read_hunt_skill"),
        (frozenset({"POST"}), "/hunts/{hunt_id}/skills/{skill_id}/bind", "bind_hunt_skill"),
        (frozenset({"DELETE"}), "/hunts/{hunt_id}/skills/{skill_id}", "unbind_hunt_skill"),
        (frozenset({"POST"}), "/hunts/{hunt_id}/skills/{skill_id}/usage", "record_hunt_skill_usage"),
        (frozenset({"GET"}), "/hunts", "list_hunts"),
        (frozenset({"POST"}), "/hunts/{hunt_id}/finish", "finish_hunt"),
        (frozenset({"POST"}), "/hunts/{hunt_id}/cancel", "cancel_hunt"),
        (frozenset({"POST"}), "/hunts/{hunt_id}/resume", "resume_hunt"),
        (frozenset({"POST"}), "/hunts/{hunt_id}/budget-amendments", "amend_hunt_budget"),
        (frozenset({"GET"}), "/hunts/{hunt_id}/budget-amendments", "get_hunt_budget_amendments"),
        # Permission requests: reads and long-poll, a person's decision, revocation. No create.
        (frozenset({"GET"}), "/hunts/{hunt_id}/permission-requests", "list_hunt_permission_requests"),
        (frozenset({"GET"}), "/hunts/{hunt_id}/permission-requests/{request_id}", "get_hunt_permission_request"),
        (frozenset({"POST"}), "/hunts/{hunt_id}/permission-requests/{request_id}/decision",
         "decide_hunt_permission_request"),
        (frozenset({"GET"}), "/hunts/{hunt_id}/permission-grants", "list_hunt_permission_grants"),
        (frozenset({"POST"}), "/hunts/{hunt_id}/permission-grants/{grant_id}/revoke",
         "revoke_hunt_permission_grant"),
        (frozenset({"GET"}), "/hunts/{hunt_id}/preauthorization", "get_hunt_preauthorization"),
        (frozenset({"GET"}), "/hunts/{hunt_id}/permission-events", "list_hunt_permission_events"),
        (
            frozenset({"POST"}),
            "/hunts/{hunt_id}/authorization-investigations",
            "investigate_authorization",
        ),
        (
            frozenset({"GET"}),
            "/hunts/{hunt_id}/authorization-investigations/{proposal_id}",
            "read_authorization_investigation",
        ),
        (
            frozenset({"POST"}),
            "/hunts/{hunt_id}/authorization-investigations/{proposal_id}/approve",
            "approve_authorization_investigation",
        ),
        (
            frozenset({"POST"}),
            "/hunts/{hunt_id}/authorization-investigations/{proposal_id}/skip",
            "skip_authorization_investigation",
        ),
        (
            frozenset({"GET"}),
            "/hunts/{hunt_id}/authorization-investigations/{proposal_id}/reproduction",
            "authorization_reproduction",
        ),
    }


# --- handoff ids: a start a person sends is found again by its id, never as "the newest" --------

HANDOFF = "6f1c2a3b-4d5e-4f60-8a71-b2c3d4e5f607"


def test_a_start_keeps_its_handoff_id_and_refuses_one_that_is_no_id():
    from api.hunt.start_contract import (
        HuntStartContractError, hunt_start_public_contract, normalize_hunt_start_payload,
    )

    start = {"schema_version": "hunt-start/v2", "target_id": "t-1", "target_kind": "web", "policy": {}}
    contract = normalize_hunt_start_payload({**start, "handoff_id": HANDOFF.upper()})
    assert contract.handoff_id == HANDOFF and contract.public_dict()["handoff_id"] == HANDOFF
    assert "handoff_id" not in normalize_hunt_start_payload(start).public_dict()
    for hostile in ("newest", "' OR 1=1 --", 7, HANDOFF + "0"):
        with pytest.raises(HuntStartContractError, match="handoff_id"):
            normalize_hunt_start_payload({**start, "handoff_id": hostile})
    assert hunt_start_public_contract()["handoff"]["field"] == "handoff_id"
    assert run_router.HuntStartV2Request.model_validate({**start, "handoff_id": HANDOFF}).handoff_id == HANDOFF


def test_hunts_are_listed_by_the_handoff_id_their_start_carried():
    class Connection:
        def __init__(self):
            self.queries = []

        async def fetchval(self, query, *args):
            self.queries.append((query, args))
            return 1

        async def fetch(self, query, *args):
            self.queries.append((query, args))
            return [_row()]

    connection = Connection()
    service = HuntRunService(lambda: _Pool(connection))
    asyncio.run(service.list(handoff_id=HANDOFF.upper(), limit=5))
    for query, args in connection.queries:
        assert "h.context_pack->'hunt_start_contract'->>'handoff_id'=$1" in query
        assert args[0] == HANDOFF
    with pytest.raises(run_router.HTTPException) as refused:
        asyncio.run(service.list(handoff_id="' OR 1=1 --"))
    assert refused.value.status_code == 400
