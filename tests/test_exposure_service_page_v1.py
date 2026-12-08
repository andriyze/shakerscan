"""list/v1 Service Intelligence pages keep each page row with its own inventory.

A connected device is also an active ``targets`` row with the same id (its ``host://`` asset), so
the filtered inventory holds a ``device`` row and a ``web`` row that share a UUID. When both land
on one page, each must keep its own evidence: the device its services, the host target its own.
"""
from __future__ import annotations

from datetime import datetime, timezone
import sys
import uuid

import pytest

from api.exposure import service_store

DEVICE = uuid.UUID("44444444-4444-4444-8444-444444444444")
WEB = uuid.UUID("55555555-5555-4555-8555-555555555555")
NOW = datetime(2026, 10, 19, tzinfo=timezone.utc)
ARGS = dict(target_kind="all", target_id=None, root_domain=None, search="", snapshot={}, matcher=None, registry=None)


def _row(kind, target_id, locator):
    """A page row: the columns ``page_targets_sql`` selects plus the list/v1 keyset aliases."""
    return {"id": target_id, "kind": kind, "label": f"{kind} {locator}", "locator": locator,
            "root_domain": None, "locator_generation": 1 if kind == "device" else None,
            "locator_changed_at": NOW if kind == "device" else None,
            "__list_sort": kind, "__list_id": target_id}


DEVICE_ROW = _row("device", DEVICE, "10.66.0.5")
HOST_ROW = _row("web", DEVICE, "host://10.66.0.5")
WEB_ROW = _row("web", WEB, "https://app.example.test")


class Conn:
    """Answers the page query with ``rows`` (already in page order, as PostgreSQL returns them)."""

    def __init__(self, rows):
        self.rows = rows
        self.page_params = []

    async def fetch(self, sql, *args):
        self.page_params.append(args)
        return list(self.rows)

    async def fetchval(self, sql, *args):
        return NOW if "clock_timestamp" in sql else len(self.rows)


@pytest.fixture(autouse=True)
def _cursor_key():
    contract = sys.modules[service_store.Page.__module__]
    contract.configure_cursor_key(b"k" * 32)
    yield
    contract.configure_cursor_key(None)


@pytest.fixture
def built(monkeypatch):
    """Replace the per-target evidence read with one that reports which row it was built for."""
    calls = []

    async def inventory(conn, target, snapshot, matcher, registry, *, intel_sources=None, **_scoped):
        # The page reads the operator's intel sources once and hands them to every row.
        assert intel_sources is not None
        calls.append((target["kind"], target["id"]))
        services = [{"transport": "tcp", "port": 22}, {"transport": "udp", "port": 161}]
        if target["kind"] != "device":
            services = []
        return {"id": str(target["id"]), "kind": target["kind"], "locator": target["locator"],
                "services": services, "source_count": len(services)}

    monkeypatch.setattr(service_store, "target_inventory", inventory)
    return calls


async def _ranks_from_inventory(conn, targets, snapshot, matcher, sources, *, advisory_id=None, scan_id=None):
    """The estate rank read through the (patched) per-target inventory: what the batched read
    computes, taken from the same inventories these tests script."""
    return [service_store.summary_of(await service_store.target_inventory(
        conn, target, snapshot, matcher, None, intel_sources=sources)) for target in targets]


def _shape(items):
    return [(item["id"], item["kind"], item["locator"], len(item["services"])) for item in items]


# What each row's own inventory looks like: the device carries its two services.
DEVICE_ITEM = (str(DEVICE), "device", "10.66.0.5", 2)
HOST_ITEM = (str(DEVICE), "web", "host://10.66.0.5", 0)
WEB_ITEM = (str(WEB), "web", "https://app.example.test", 0)


@pytest.mark.asyncio
async def test_a_device_and_its_host_target_on_one_page_keep_their_own_inventories(built):
    rows = [DEVICE_ROW, HOST_ROW, WEB_ROW]
    body = await service_store.service_page_v1(
        Conn(rows), service_store.Page(limit=10, count="exact"), **ARGS)
    assert _shape(body["items"]) == [DEVICE_ITEM, HOST_ITEM, WEB_ITEM]
    assert body["total"] == 3 and body["has_more"] is False and body["next_cursor"] is None
    # The legacy offset page over the same rows is the reference: list/v1 returns the same targets.
    legacy = await service_store.service_page(Conn(rows), limit=10, offset=0, **ARGS)
    assert body["items"] == legacy["targets"]


@pytest.mark.asyncio
async def test_target_id_of_a_device_returns_the_device_and_its_host_target(built):
    conn = Conn([DEVICE_ROW, HOST_ROW])
    body = await service_store.service_page_v1(
        conn, service_store.Page(limit=10), **dict(ARGS, target_id=DEVICE))
    assert conn.page_params[0][1] == [DEVICE]  # the filter's $2: an array of target ids
    assert _shape(body["items"]) == [DEVICE_ITEM, HOST_ITEM]


@pytest.mark.asyncio
async def test_descending_page_keeps_each_row_with_its_own_inventory(built):
    rows = [WEB_ROW, HOST_ROW, DEVICE_ROW]  # kind DESC, then id DESC
    body = await service_store.service_page_v1(
        Conn(rows), service_store.Page(limit=10, sort="-kind"), **ARGS)
    assert _shape(body["items"]) == [WEB_ITEM, HOST_ITEM, DEVICE_ITEM]


@pytest.mark.asyncio
async def test_a_full_page_builds_only_its_own_rows_and_continues_after_the_last(built):
    # limit + 1 rows: the extra row only proves has_more and gets no inventory.
    body = await service_store.service_page_v1(
        Conn([DEVICE_ROW, HOST_ROW, WEB_ROW]), service_store.Page(limit=2), **ARGS)
    assert _shape(body["items"]) == [DEVICE_ITEM, HOST_ITEM]
    assert built == [("device", DEVICE), ("web", DEVICE)]
    assert body["has_more"] is True and body["next_cursor"]
    # The cursor resumes after the page's last row, the host target (web, D), not the device.
    plan = service_store.SERVICES_V1.plan(
        service_store.Page(limit=2, cursor=body["next_cursor"]),
        filters={"target_kind": "all", "target_id": None, "root_domain": None, "search": "",
                 "advisory_id": None, "advisory_status": None, "intel": None, "sort": "default",
                 "scan_id": None})
    assert plan.position == ("web", DEVICE)


@pytest.mark.asyncio
@pytest.mark.parametrize("changed", [
    {"advisory_id": "CVE-2026-1000"}, {"advisory_status": ["affected"]}, {"intel": ["kev"]},
    {"sort": "risk"}, {"scan_id": "66666666-6666-4666-8666-666666666666"},
])
async def test_a_cursor_is_bound_to_the_advisory_intel_sort_and_scan_filters(built, changed):
    """Each of these filters changes which targets a page holds, so it is part of the cursor's
    fingerprint: a cursor from one query never resumes a different one."""
    body = await service_store.service_page_v1(
        Conn([DEVICE_ROW, HOST_ROW, WEB_ROW]), service_store.Page(limit=2), **ARGS)
    filters = {"target_kind": "all", "target_id": None, "root_domain": None, "search": "",
               "advisory_id": None, "advisory_status": None, "intel": None, "sort": "default",
               "scan_id": None}
    page = service_store.Page(limit=2, cursor=body["next_cursor"])
    assert service_store.SERVICES_V1.plan(page, filters=filters).position == ("web", DEVICE)
    with pytest.raises(Exception) as refused:
        service_store.SERVICES_V1.plan(page, filters={**filters, **changed})
    assert getattr(refused.value, "status_code", None) == 400


@pytest.mark.asyncio
@pytest.mark.parametrize("query", [{"sort": "risk"}, {"intel": ["kev"]}])
async def test_candidates_read_only_to_rank_or_filter_leave_no_trace_without_include_candidates(monkeypatch, query):
    """``include_candidates=false`` with ``sort=risk`` or ``intel=``: candidates are evaluated to rank
    and filter, then dropped, with the summaries built from them (listener_groups, severity_counts),
    so the page reads like any include_candidates=false page."""
    asked = []

    async def inventory(conn, target, snapshot, matcher, registry, *, intel_sources=None, **scoped):
        asked.append(scoped.get("include_candidates", True))
        kev = target["kind"] == "web" and target["id"] == WEB
        candidates = [{"id": "CVE-2026-1000", "severity": "critical", "known_exploited": {"date_added": "2026-01-01"}}]
        services = [{"id": f"{target['id']}-22", "transport": "tcp", "port": 22, "product": "openssh",
                     "version": "9.0", "presence": "observed_open",
                     "cve_candidates": candidates if kev else [], "candidates_truncated": False,
                     "advisory_changes": [], "advisory_follow_up": [{"product": "openssh", "advisories": 1}] if kev else [],
                     "intelligence_status": "candidates_found" if kev else "no_match_in_snapshot"}]
        groups = service_store.listener_groups(services)
        return {"id": str(target["id"]), "kind": target["kind"], "locator": target["locator"], "services": services,
                "listener_groups": groups, "severity_counts": service_store.severity_counts(groups)}

    monkeypatch.setattr(service_store, "target_inventory", inventory)
    monkeypatch.setattr(service_store, "rank_summaries", _ranks_from_inventory)
    body = await service_store.service_page_v1(
        Conn([DEVICE_ROW, WEB_ROW]), service_store.Page(limit=10), **ARGS, include_candidates=False, **query)
    assert asked and not any(flag is False for flag in asked)  # evaluated to rank/filter
    assert body["items"][0]["id"] == str(WEB)  # the KEV target ranks (or filters) first
    for item in body["items"]:
        for service in item["services"]:
            assert service["cve_candidates"] == [] and service["advisory_follow_up"] == []
            assert service["intelligence_status"] == "omitted"
        assert all(group["candidate_count"] == 0 and group["known_exploited"] == 0
                   for group in item["listener_groups"])
        assert item["severity_counts"]["critical"] == 0


@pytest.mark.asyncio
async def test_exposure_ranks_and_filters_before_paging(monkeypatch):
    rows = [HOST_ROW, WEB_ROW]

    async def inventory(conn, target, snapshot, matcher, registry, **kwargs):
        return {
            "id": str(target["id"]), "kind": target["kind"],
            "services": [{"cve_candidates": [{"known_exploited": target["id"] == WEB}]}],
        }

    monkeypatch.setattr(service_store, "target_inventory", inventory)
    monkeypatch.setattr(service_store, "rank_summaries", _ranks_from_inventory)
    ranked = await service_store.service_page_v1(
        Conn(rows), service_store.Page(limit=1, count="exact"), **ARGS, sort="risk",
    )
    assert [row["id"] for row in ranked["items"]] == [str(WEB)]
    assert ranked["total"] == 2
    next_page = await service_store.service_page_v1(
        Conn(rows), service_store.Page(limit=1, cursor=ranked["next_cursor"]), **ARGS, sort="risk",
    )
    assert [row["id"] for row in next_page["items"]] == [str(DEVICE)]
    filtered = await service_store.service_page(
        Conn(rows), **ARGS, limit=1, offset=0, intel=["kev"],
    )
    assert [row["id"] for row in filtered["targets"]] == [str(WEB)]
    assert filtered["total_targets"] == 1
    assert filtered["has_more"] is False


@pytest.mark.asyncio
async def test_a_descending_ranked_page_reads_lowest_risk_first_and_continues_downwards(monkeypatch):
    """The ranked keyset honours the direction: a ``-risk`` page is the ascending order reversed,
    and its cursor resumes below the last row, not above it."""
    rows = [DEVICE_ROW, HOST_ROW, WEB_ROW]

    async def inventory(conn, target, snapshot, matcher, registry, **kwargs):
        kev = {WEB: 2, DEVICE: 1 if target["kind"] == "device" else 0}[target["id"]]
        return {"id": str(target["id"]), "kind": target["kind"],
                "services": [{"cve_candidates": [{"known_exploited": True}] * kev}]}

    monkeypatch.setattr(service_store, "target_inventory", inventory)
    monkeypatch.setattr(service_store, "rank_summaries", _ranks_from_inventory)
    ascending = await service_store.service_page_v1(Conn(rows), service_store.Page(limit=10), **ARGS, sort="risk")
    order = [(item["kind"], item["id"]) for item in ascending["items"]]
    assert order == [("web", str(WEB)), ("device", str(DEVICE)), ("web", str(DEVICE))]
    seen = []
    cursor = None
    while True:
        body = await service_store.service_page_v1(
            Conn(rows), service_store.Page(limit=1, sort="-risk", cursor=cursor, count="exact"), **ARGS, sort="risk")
        seen += [(item["kind"], item["id"]) for item in body["items"]]
        assert body["total"] == 3
        if not body["has_more"]:
            break
        cursor = body["next_cursor"]
    assert seen == order[::-1]
