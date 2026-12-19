"""Planner slots without a database: naming, claim owners, the request binding and the MCP header.

A slot is attribution and lead-claim ownership, never authority (docs/hunt-parallel-planners-rfc.md).
"""
import asyncio
import json
from datetime import datetime, timedelta, timezone

import pytest

from api.hunt.activity import ActivityQueryError, slot_filter
from api.hunt.engine_context import engine_work
from api.hunt.hunt_hypotheses import hunt_view, page_row
from api.hunt.planner_slots import (
    ENGINE, LEAD, PlannerSlotError, PlannerSlotMiddleware, action_slot, claim_owner, current_slot, owner_hunt,
    owner_slot, parse_slot, planner_slot, record_action_slot, slot_from_scope,
)

HUNT = "11111111-1111-4111-8111-111111111111"
OWNER = f"hunt:{HUNT}"


def test_slot_names_are_closed_and_engine_is_reserved():
    assert parse_slot("s1") == "s1" and parse_slot(" AuthZ_2 ") == "authz_2" and parse_slot("lead") == LEAD
    for bad in ("", "1s", "-x", "a" * 33, "a b", "a/b", "ünï", 7, None):
        with pytest.raises(PlannerSlotError):
            parse_slot(bad)
    with pytest.raises(PlannerSlotError, match="reserved"):
        parse_slot("engine")


def test_the_lead_keeps_the_hunts_own_claim_owner_and_a_sub_planner_gets_its_own():
    assert claim_owner(HUNT, LEAD) == OWNER
    assert claim_owner(HUNT, "s1") == f"{OWNER}/s1"
    assert claim_owner(HUNT) == OWNER  # no slot bound: the lead
    with planner_slot("s2"):
        assert current_slot() == "s2" and claim_owner(HUNT) == f"{OWNER}/s2"
    assert current_slot() == LEAD
    assert owner_hunt(f"{OWNER}/s1") == OWNER and owner_hunt(OWNER) == OWNER and owner_hunt("operator:x") is None
    assert owner_slot(f"{OWNER}/s1") == "s1" and owner_slot(OWNER) == LEAD and owner_slot(None) is None


def test_engine_work_is_the_engines_whatever_slot_the_request_named():
    with planner_slot("s1"):
        assert action_slot() == "s1"
        with engine_work():
            assert action_slot() == ENGINE
    assert action_slot() == LEAD


def test_an_ingress_asserted_slot_wins_over_a_header_and_a_bad_name_is_refused():
    header = [(b"x-shakerscan-planner-slot", b"s2")]
    assert slot_from_scope({"headers": header}) == "s2"
    assert slot_from_scope({"headers": header, "shakerscan.planner_slot": "s7"}) == "s7"
    assert slot_from_scope({"headers": []}) is None
    with pytest.raises(PlannerSlotError):
        slot_from_scope({"headers": [(b"X-ShakerScan-Planner-Slot", b"engine")]})


def test_the_middleware_binds_the_slot_for_hunt_requests_only_and_refuses_a_bad_name():
    seen = []

    async def app(scope, receive, send):
        seen.append((scope["path"], current_slot()))

    middleware = PlannerSlotMiddleware(app)
    sent = []

    async def send(message):
        sent.append(message)

    async def run():
        headers = [(b"x-shakerscan-planner-slot", b"s1")]
        await middleware({"type": "http", "path": "/hunts/x/query", "headers": headers}, None, send)
        await middleware({"type": "http", "path": "/scans", "headers": headers}, None, send)
        await middleware({"type": "http", "path": "/hunts/x/query",
                          "headers": [(b"x-shakerscan-planner-slot", b"bad slot")]}, None, send)
    asyncio.run(run())
    # Bound for the Hunt route, left alone elsewhere, and the bad name never reaches the app.
    assert seen == [("/hunts/x/query", "s1"), ("/scans", LEAD)]
    assert sent[0]["status"] == 422
    assert json.loads(sent[1]["body"])["detail"]["error"] == "invalid_planner_slot"
    assert current_slot() == LEAD


def test_only_a_sub_planner_slot_is_written_on_an_action():
    class Conn:
        def __init__(self):
            self.writes = []

        async def execute(self, sql, *args):
            self.writes.append((sql, args))

    async def run():
        conn = Conn()
        await record_action_slot(conn, "a1")  # the lead: nothing to write
        with planner_slot("s1"):
            with engine_work():
                await record_action_slot(conn, "a2")  # the engine keeps its own marker
            await record_action_slot(conn, "a3")
        return conn.writes
    writes = asyncio.run(run())
    assert [args for _, args in writes] == [("a3", "s1")]


def test_activity_takes_a_planner_slot_filter():
    assert slot_filter({}) is None and slot_filter({"planner_slot": "s1"}) == "s1"
    assert slot_filter({"planner_slot": "engine"}) == ENGINE
    with pytest.raises(ActivityQueryError):
        slot_filter({"planner_slot": "no good"})


def _claimed(owner):
    return {"id": "22222222-2222-4222-8222-222222222222", "family": "bola", "title": "t", "status": "claimed",
            "version": 3, "confidence": 0.4, "severity_guess": "high", "source": "ai_planner", "dedupe_key": "k",
            "metadata_json": {}, "endorsements": [], "next_test_action": {}, "claim_owner": owner,
            "claim_lease_expires_at": datetime.now(timezone.utc) + timedelta(minutes=5),
            "updated_at": datetime.now(timezone.utc)}


def test_a_hunt_sees_which_of_its_slots_holds_a_lead_and_others_see_only_the_hunt():
    row = _claimed(f"{OWNER}/s1")
    holder = hunt_view(row, owner=OWNER, claimer=f"{OWNER}/s1")["claim"]
    assert holder["held_by_this_hunt"] is True and holder["held_by_this_slot"] is True and holder["slot"] == "s1"
    sibling = hunt_view(row, owner=OWNER, claimer=f"{OWNER}/s2")["claim"]
    assert sibling["held_by_this_hunt"] is True and sibling["held_by_this_slot"] is False
    lead = hunt_view(row, owner=OWNER)["claim"]
    assert lead["held_by_this_slot"] is False and lead["owner"] == OWNER
    stranger = hunt_view(row, owner="hunt:33333333-3333-4333-8333-333333333333")["claim"]
    assert stranger["owner"] == OWNER and stranger["held_by_this_hunt"] is False and "slot" not in stranger
    assert page_row(row)["claim_owner"] == OWNER


def test_the_mcp_server_sends_its_slot_on_hunt_calls_only():
    from scripts import shakerscan_mcp as mcp
    assert mcp.planner_slot_from_env({}) is None and mcp.planner_slot_from_env({"SHAKERSCAN_PLANNER_SLOT": "lead"}) is None
    assert mcp.planner_slot_from_env({"SHAKERSCAN_PLANNER_SLOT": "S1"}) == "s1"
    for bad in ("engine", "a b", "x" * 40):
        with pytest.raises(ValueError):
            mcp.planner_slot_from_env({"SHAKERSCAN_PLANNER_SLOT": bad})

    client = mcp.ArsenalClient("http://127.0.0.1:8080", planner_slot="s1")
    sent = []

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self, _n):
            return b"{}"

    class Opener:
        def open(self, request, timeout):
            sent.append((request.full_url, request.get_header("X-shakerscan-planner-slot")))
            return Response()
    client.opener = Opener()
    client.request_json("POST", "/hunts/abc/query", {"kind": "slots"})
    client.request_json("GET", "/scans")
    assert sent == [("http://127.0.0.1:8080/hunts/abc/query", "s1"), ("http://127.0.0.1:8080/scans", None)]


# Phase 3: slices and fair long-slot shares.

from api.hunt.planner_slices import SliceError, long_share, slice_shortages, validate_slice  # noqa: E402

HUNT_LIMITS = {"agent_actions": 100, "http_requests": 1000, "tool_wall_seconds": 3600}


def test_a_slice_only_divides_the_hunts_budget():
    assert validate_slice({"http_requests": 400}, hunt_limits=HUNT_LIMITS, other_slices={}) == {"http_requests": 400}
    # Together with the other slots' slices, never past the Hunt's ceiling.
    assert validate_slice({"http_requests": 600}, hunt_limits=HUNT_LIMITS,
                          other_slices={"s1": {"http_requests": 400}}) == {"http_requests": 600}
    with pytest.raises(SliceError, match="exceeds this Hunt's 1000"):
        validate_slice({"http_requests": 601}, hunt_limits=HUNT_LIMITS, other_slices={"s1": {"http_requests": 400}})
    # No limits is a slice of principals only; the route needs limits or principals.
    assert validate_slice({}, hunt_limits=HUNT_LIMITS, other_slices={}) == {}
    for bad in ({"made_up": 1}, {"http_requests": -1}, {"http_requests": True}, {"http_requests": 1.5}):
        with pytest.raises(SliceError):
            validate_slice(bad, hunt_limits=HUNT_LIMITS, other_slices={})


def test_a_charge_past_a_slice_dimension_is_a_shortage_and_uncharged_dimensions_are_not():
    limits = {"http_requests": 10, "agent_actions": 2}
    assert slice_shortages(limits, {"http_requests": 4, "agent_actions": 1}, {"http_requests": 6, "agent_actions": 1}) == {}
    assert slice_shortages(limits, {"http_requests": 4}, {"http_requests": 7}) == {
        "http_requests": {"limit": 10, "used": 4, "charge": 7}}
    # A full dimension the call does not charge does not refuse it.
    assert slice_shortages(limits, {"agent_actions": 2}, {"http_requests": 1}) == {}


def test_a_single_planner_has_no_share_and_several_split_what_the_engine_leaves():
    assert long_share(caller="lead", planner_slots_in_flight=["lead", "lead"], allowed=16, engines=0) is None
    assert long_share(caller="s1", planner_slots_in_flight=[], allowed=16, engines=0) is None
    assert long_share(caller="s1", planner_slots_in_flight=["lead"], allowed=16, engines=0) == 8
    assert long_share(caller="s1", planner_slots_in_flight=["lead", "s2"], allowed=16, engines=4) == 4
    # Never below one, whatever the split.
    assert long_share(caller="s9", planner_slots_in_flight=["a", "b", "c", "d"], allowed=2, engines=1) == 1


def test_the_long_slot_gate_refuses_a_slot_past_its_share_and_only_then():
    from api.hunt.agent_job_concurrency import _require_planner_share
    from api.hunt.permission_reasons import HuntRefusal

    def rows(*slots, engine=0):
        return ([{"planner_slot": None if slot == "lead" else slot, "engine_work": None} for slot in slots]
                + [{"planner_slot": None, "engine_work": "true"}] * engine)
    with planner_slot("s1"):
        _require_planner_share(rows("lead", "s1"), allowed=4, engines=0, refusal=HuntRefusal)  # share 2, holds 1
        with pytest.raises(HuntRefusal) as refused:
            _require_planner_share(rows("lead", "s1", "s1"), allowed=4, engines=0, refusal=HuntRefusal)
        assert refused.value.status_code == 429 and refused.value.reason_code == "planner_slot_long_share"
        assert refused.value.detail["planner_slot"] == "s1" and refused.value.detail["long_share"] == 2
    # The lead alone keeps every slot, as before slots existed.
    _require_planner_share(rows("lead", "lead", "lead"), allowed=4, engines=0, refusal=HuntRefusal)


def test_only_the_lead_makes_hunt_wide_decisions():
    from fastapi import HTTPException

    from api.hunt.planner_slots import is_sub_planner, require_lead

    require_lead("finish the Hunt")  # no slot named: the lead
    with planner_slot("s1"):
        assert is_sub_planner()
        with pytest.raises(HTTPException) as refused:
            require_lead("finish the Hunt")
        assert refused.value.status_code == 403
        assert refused.value.detail["error"] == "planner_slot_not_lead" and refused.value.detail["planner_slot"] == "s1"
        with engine_work():
            assert not is_sub_planner()
            require_lead("finish the Hunt")  # the engine's own work is not a sub-planner


class _SlotRow:
    """One hunt_planner_slices row for require_slice, and no slice use."""

    def __init__(self, principals=None, closed_at=None, limits=None):
        self.row = {"limits_json": json.dumps(limits or {}), "principals": principals, "closed_at": closed_at}

    async def fetchrow(self, *_args):
        return self.row

    async def fetch(self, *_args):
        return []


def test_a_slot_keeps_to_its_principals_and_a_closed_slot_admits_nothing():
    from api.hunt.permission_reasons import HuntRefusal
    from api.hunt.planner_slices import call_principals, require_slice, validate_principals

    run = {"id": HUNT}
    assert validate_principals(None) is None
    assert validate_principals(["Primary", "anonymous", "primary"]) == ["primary"]
    assert validate_principals([]) == []
    assert call_principals("http.request", {}, "anonymous") == set()
    assert call_principals("authz.verify", {"primary_principal": "primary"}, "anonymous") == {"primary", "secondary"}

    async def admit(row, principals):
        with planner_slot("s1"):
            await require_slice(row, run, {"agent_actions": 1}, principals)

    # Anonymous work always fits; another identity than the slot's is refused, unrecorded.
    asyncio.run(admit(_SlotRow(principals=["primary"]), set()))
    asyncio.run(admit(_SlotRow(principals=["primary"]), {"primary"}))
    with pytest.raises(HuntRefusal) as outside:
        asyncio.run(admit(_SlotRow(principals=["primary"]), {"primary", "secondary"}))
    assert outside.value.reason_code == "planner_slot_principal_outside_affinity" and not outside.value.recorded
    assert outside.value.detail["call_principals"] == ["primary", "secondary"]
    with pytest.raises(HuntRefusal):
        asyncio.run(admit(_SlotRow(principals=[]), {"service"}))
    asyncio.run(admit(_SlotRow(principals=None), {"service"}))  # no affinity: any principal
    with pytest.raises(HuntRefusal) as closed:
        asyncio.run(admit(_SlotRow(closed_at=datetime.now(timezone.utc)), set()))
    assert closed.value.reason_code == "planner_slot_closed" and closed.value.status_code == 409
    # The lead is never shaped by a slot row.
    asyncio.run(require_slice(_SlotRow(closed_at=datetime.now(timezone.utc)), run, {"agent_actions": 1}, {"x"}))


def test_target_pressure_names_throttling_failure_and_refusal_levels():
    from api.hunt.target_pressure import classify

    assert classify([])["level"] == "none"
    assert classify([(200, False)] * 50 + [(429, False)])["level"] == "high"
    assert classify([(200, False)] * 4 + [(None, True)] * 3 + [(503, False)] * 2)["level"] == "high"
    assert classify([(200, False)] * 40 + [(None, True)] * 4)["level"] == "none"
    refused = classify([(403, False)] * 25 + [(200, False)] * 2)
    assert refused["level"] == "elevated" and refused["refused"] == 25
    # A few authorization refusals are just answers.
    assert classify([(403, False)] * 10 + [(200, False)] * 30)["level"] == "none"
