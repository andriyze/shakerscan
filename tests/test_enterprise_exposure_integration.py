"""Tests for Enterprise integration improvements:
- GET /exposure/briefings (grouped Zero Wire discovery + opt-in + include_catalog)
- GET /exposure/services estate-scale limit (<=200), include_candidates=false, advisory_status + status_counts, intel filter, sort=risk
- advisory_leads.py long-CVE regex {4,19}, briefed confidence boost (0.45), and briefing_id in endorsement
- health_service_intelligence() snapshot & sources metadata
"""

from __future__ import annotations

import asyncio
from pathlib import Path
import sys
import uuid

from fastapi import FastAPI
import httpx
import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from api.exposure import services_router  # noqa: E402
from api.exposure.advisory_lookup import list_briefings  # noqa: E402
from api.exposure.service_store import _post_process_targets  # noqa: E402
from api.hunt.advisory_leads import CVE_PATTERN, advisory_proposals  # noqa: E402


def _snapshot(*records):
    by_id = {}
    for row in records:
        by_id.setdefault(row["advisory_id"].upper(), []).append(row)
    return {
        "status": "available",
        "generated_at": "2026-12-01T00:00:00Z",
        "snapshot_sha256": "a" * 64,
        "source": "builtin",
        "advisories": list(records),
        "_advisories_by_id": by_id,
    }


def _briefing_record(cve, slug, published, *, product="acme", severity="critical", kev=False, checks=None):
    row = {
        "advisory_id": cve,
        "product": product,
        "severity": severity,
        "title": f"{cve} in {product}",
        "published": published,
        "cvss_score": 9.8 if severity == "critical" else 7.5,
        "range_source": "nvd",
        "briefing": {
            "source": "cloudflare_zero_wire",
            "id": slug,
            "published": published,
            "action": "Patch immediately",
        },
        "checks": [{"id": c} for c in (checks or [])],
    }
    if kev:
        row["known_exploited"] = {"date_added": published, "ransomware": False}
    return row


class _FakeTx:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return False


class _FakeConn:
    def __init__(self, settings=None):
        self.settings = settings or {}

    def transaction(self, **_kwargs):
        return _FakeTx()

    def is_in_transaction(self):
        return False

    async def fetchval(self, _sql, key):
        return self.settings.get(key)


class _FakePool:
    def __init__(self, conn):
        self._conn = conn

    def acquire(self):
        conn = self._conn

        class _Ctx:
            async def __aenter__(self):
                return conn

            async def __aexit__(self, *_args):
                return False

        return _Ctx()


def test_list_briefings_groups_cves_newest_first_and_respects_opt_in():
    snap = _snapshot(
        _briefing_record("CVE-2026-1001", "older-briefing", "2026-11-01", product="nginx", severity="high"),
        _briefing_record("CVE-2026-2002", "newer-briefing", "2026-12-01", product="openssl", severity="critical", kev=True, checks=["cve-2026-2002"]),
        _briefing_record("CVE-2026-2003", "newer-briefing", "2026-12-01", product="openssl", severity="high"),
        {"advisory_id": "CVE-2026-9999", "product": "other", "severity": "medium", "range_source": "nvd"},
    )
    off = list_briefings(snap, {"curated_briefings": False, "vendor_declared_ranges": False})
    assert off["briefings_available"] == 2
    assert off["briefings"] == []
    assert off["withheld_reason"] == "curated_briefings_disabled"

    catalog = list_briefings(snap, {"curated_briefings": False, "vendor_declared_ranges": False}, include_catalog=True)
    assert catalog["briefings_available"] == 2
    assert len(catalog["briefings"]) == 2
    assert catalog["briefings"][0]["id"] == "newer-briefing"
    assert catalog["briefings"][0]["url"] == "https://radar.cloudflare.com/zero-wire/newer-briefing"
    assert [c["id"] for c in catalog["briefings"][0]["cves"]] == ["CVE-2026-2002", "CVE-2026-2003"]
    assert catalog["briefings"][0]["cves"][0]["checks"] == [{"kind": "nuclei_template", "id": "cve-2026-2002"}]
    assert catalog["briefings"][1]["id"] == "older-briefing"

    on = list_briefings(snap, {"curated_briefings": True, "vendor_declared_ranges": False})
    assert on["withheld_reason"] is None
    assert len(on["briefings"]) == 2


def test_list_briefings_merges_snapshot_briefings_catalog_for_cves_outside_advisories():
    snap = _snapshot(
        _briefing_record("CVE-2026-1001", "older-briefing", "2026-11-01", product="nginx", severity="high"),
    )
    snap["briefings"] = [
        {
            "id": "microsoft-iis-forms-authentication-bypass",
            "source": "cloudflare_zero_wire",
            "published": "2026-12-10",
            "action": "Prioritize patching",
            "cves": [{
                "id": "CVE-2026-105519",
                "severity": "high",
                "cvss_score": 8.1,
                "title": "Microsoft Windows Improper Resolution of Path Equivalence Vulnerability",
                "published": "2026-12-10",
                "products": ["internet_information_services"],
                "known_exploited": {"date_added": "2026-12-10", "ransomware": False},
                "epss": {"score": 0.15, "percentile": 0.9},
                "checks": [],
            }],
        },
        {
            "id": "wordpress-7-1-5-template-part-privilege-escalation",
            "source": "cloudflare_zero_wire",
            "published": "2026-11-18",
            "action": "Update affected systems",
            "cves": [],
        },
        # Invalid source / prose injection must be rejected fail-closed.
        {
            "id": "../bad",
            "source": "cloudflare_zero_wire",
            "published": "2026-12-10",
            "cves": [],
        },
    ]
    res = list_briefings(snap, {"curated_briefings": True, "vendor_declared_ranges": False})
    assert res["briefings_available"] == 3
    assert [b["id"] for b in res["briefings"]] == [
        "microsoft-iis-forms-authentication-bypass",
        "wordpress-7-1-5-template-part-privilege-escalation",
        "older-briefing",
    ]
    iis = res["briefings"][0]
    assert iis["url"] == "https://radar.cloudflare.com/zero-wire/microsoft-iis-forms-authentication-bypass"
    assert iis["cves"][0]["id"] == "CVE-2026-105519"
    assert iis["cves"][0]["known_exploited"]["date_added"] == "2026-12-10"
    assert res["briefings"][1]["cves"] == []

    # Day-0 Zero Wire CVE lookup enriches seeded Hunts even before NVD adds bounded CPE ranges.
    from api.exposure.advisory_lookup import lookup_advisory
    looked = lookup_advisory(snap, "CVE-2026-105519", {"curated_briefings": True, "vendor_declared_ranges": False})
    assert looked["in_snapshot"] is False and looked["records"] == []
    assert looked["severity"] == "high" and looked["cvss_score"] == 8.1
    assert looked["known_exploited"]["date_added"] == "2026-12-10"
    assert looked["briefing"]["id"] == "microsoft-iis-forms-authentication-bypass"
    looked_off = lookup_advisory(snap, "CVE-2026-105519", {"curated_briefings": False, "vendor_declared_ranges": False})
    assert looked_off["briefing"] is None


def test_briefing_catalog_numbers_that_are_not_real_scores_are_dropped_not_served():
    """A boolean read as a score of 1.0, and a NaN fails JSON encoding of the whole answer."""
    import json

    from api.exposure.advisory_lookup import lookup_advisory
    snap = _snapshot(_briefing_record("CVE-2026-1001", "older-briefing", "2026-11-01", product="nginx"))
    snap["briefings"] = [{
        "id": "odd-numbers", "source": "cloudflare_zero_wire", "published": "2026-12-10",
        "cves": [
            {"id": "CVE-2026-200001", "cvss_score": True, "epss": {"score": True, "percentile": 0.5}},
            {"id": "CVE-2026-200002", "cvss_score": float("nan"), "epss": {"score": float("nan")}},
            {"id": "CVE-2026-200003", "cvss_score": 9.8, "epss": {"score": 7.5, "percentile": float("inf")}},
            {"id": "CVE-2026-200004", "cvss_score": 9.8, "epss": {"score": 0.4, "percentile": float("inf")}},
        ],
    }]
    sources = {"curated_briefings": True, "vendor_declared_ranges": False}
    res = list_briefings(snap, sources)
    json.dumps(res, allow_nan=False)  # what the API response encoder requires
    by_id = {row["id"]: row for row in res["briefings"][0]["cves"]}
    assert by_id["CVE-2026-200001"]["cvss_score"] is None and by_id["CVE-2026-200001"]["epss"] is None
    assert by_id["CVE-2026-200002"]["cvss_score"] is None and by_id["CVE-2026-200002"]["epss"] is None
    assert by_id["CVE-2026-200003"]["cvss_score"] == 9.8 and by_id["CVE-2026-200003"]["epss"] is None
    assert by_id["CVE-2026-200004"]["epss"] == {"score": 0.4}
    for cve in by_id:
        looked = lookup_advisory(snap, cve, sources)
        json.dumps(looked, allow_nan=False)
        assert looked["cvss_score"] == by_id[cve]["cvss_score"] and looked["epss"] == by_id[cve]["epss"]


@pytest.mark.parametrize("score", [10**400, -(10**400)], ids=["large-positive", "large-negative"])
@pytest.mark.parametrize("field", ["cvss_score", "score", "percentile"])
@pytest.mark.asyncio
async def test_briefing_catalog_drops_integer_scores_that_cannot_be_converted_to_float(score, field, monkeypatch):
    import json

    cve = {"id": "CVE-2026-200005", "cvss_score": 9.8,
           "epss": {"score": 0.4, "percentile": 0.5}}
    (cve if field == "cvss_score" else cve["epss"])[field] = score
    # These are valid JSON integers. An out-of-range score must not break either catalog reader.
    snap = _snapshot()
    snap["briefings"] = json.loads(json.dumps([{
        "id": "oversized-score", "source": "cloudflare_zero_wire", "published": "2026-12-10",
        "cves": [cve],
    }]))
    monkeypatch.setattr(services_router, "load_service_intelligence", lambda: (snap, None))
    app = FastAPI()
    app.state.db_pool = _FakePool(_FakeConn({"intel_curated_briefings_enabled": "true"}))
    app.include_router(services_router.router)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        listed_response = await client.get("/exposure/briefings")
        looked_response = await client.get(f"/exposure/advisories/{cve['id']}")
        assert listed_response.status_code == looked_response.status_code == 200
        listed = listed_response.json()["briefings"][0]["cves"][0]
        looked = looked_response.json()
    for result in (listed, looked):
        json.dumps(result, allow_nan=False)
        assert result["cvss_score"] == (None if field == "cvss_score" else 9.8)
        assert result["epss"] == (
            None if field == "score" else {"score": 0.4} if field == "percentile"
            else {"score": 0.4, "percentile": 0.5})


@pytest.mark.asyncio
async def test_exposure_briefings_route_and_health_summary(monkeypatch):
    snap = _snapshot(_briefing_record("CVE-2026-2002", "zero-wire-demo", "2026-12-01"))
    monkeypatch.setattr(services_router, "load_service_intelligence", lambda: (snap, None))

    app = FastAPI()
    app.state.db_pool = _FakePool(_FakeConn({"intel_curated_briefings_enabled": "true"}))
    app.include_router(services_router.router)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        res = await client.get("/exposure/briefings")
        assert res.status_code == 200
        body = res.json()
        assert body["sources"]["curated_briefings"] is True
        assert body["briefings_available"] == 1
        assert body["briefings"][0]["id"] == "zero-wire-demo"

    health_si = await services_router.health_service_intelligence(app.state.db_pool)
    assert health_si["status"] == "available"
    assert health_si["generated_at"].startswith("2026-12-01T00:00:00")
    assert health_si["sources"]["curated_briefings"] is True


def test_exposure_services_post_filters_advisory_status_intel_and_risk_sort():
    t_clean = {
        "id": "t-clean", "observed": True, "severity_counts": {"critical": 0, "high": 0, "medium": 0},
        "services": [{"cve_candidates": []}],
        "advisory_evaluation": {"status_counts": {"affected": 0, "unresolved": 0, "not_affected": 1}},
    }
    t_unobs = {
        "id": "t-unobs", "observed": False, "severity_counts": {},
        "services": [],
        "advisory_evaluation": {"status_counts": {"affected": 0, "unresolved": 0, "not_affected": 0}},
    }
    t_briefed = {
        "id": "t-briefed", "observed": True, "severity_counts": {"critical": 0, "high": 1, "medium": 0},
        "services": [{"cve_candidates": [{"id": "CVE-2026-2002", "briefing": {"id": "zw-1"}}]}],
        "advisory_evaluation": {"status_counts": {"affected": 0, "unresolved": 1, "not_affected": 0}},
    }
    t_kev = {
        "id": "t-kev", "observed": True, "severity_counts": {"critical": 1, "high": 0, "medium": 0},
        "services": [{"cve_candidates": [{"id": "CVE-2026-1000", "known_exploited": {"date_added": "2026-01-01"}}]}],
        "advisory_evaluation": {"status_counts": {"affected": 1, "unresolved": 0, "not_affected": 0}},
    }

    items, counts = _post_process_targets(
        [t_clean, t_unobs, t_briefed, t_kev],
        advisory_id="CVE-2026-2002",
        advisory_status=["affected", "unresolved"],
        intel=None,
        sort="risk",
    )
    assert counts == {"affected": 1, "unresolved": 1, "not_affected": 1, "not_observed": 1}
    assert [i["id"] for i in items] == ["t-kev", "t-briefed"]

    only_briefed, _ = _post_process_targets(
        [t_clean, t_briefed, t_kev],
        advisory_id=None,
        advisory_status=None,
        intel=["briefed"],
        sort="default",
    )
    assert [i["id"] for i in only_briefed] == ["t-briefed"]

    only_kev, _ = _post_process_targets(
        [t_clean, t_briefed, t_kev],
        advisory_id=None,
        advisory_status=None,
        intel=["kev"],
        sort="default",
    )
    assert [i["id"] for i in only_kev] == ["t-kev"]


def test_seed_advisory_hypothesis_source_and_exposure_route_classes():
    from request_models import HypothesisRequest
    from request_guards import classify_request, INTERACTIVE, HEAVY

    req = HypothesisRequest(
        source="seed_advisory",
        family="known_vulnerability",
        dedupe_key="advisory:cve-2026-2002",
        title="Verify seeded advisory CVE-2026-2002",
    )
    assert req.source == "seed_advisory"

    assert classify_request("GET", "/exposure/briefings").kind == INTERACTIVE
    assert classify_request("GET", "/exposure/intel/status").kind == INTERACTIVE
    assert classify_request("GET", "/exposure/advisories/CVE-2026-2002").kind == INTERACTIVE
    assert classify_request("GET", "/exposure/services").kind == HEAVY
    assert classify_request("GET", "/exposure/graph").kind == HEAVY


@pytest.mark.asyncio
async def test_exposure_services_rejects_advisory_status_without_advisory_id():
    app = FastAPI()
    app.state.db_pool = _FakePool(_FakeConn({}))
    app.include_router(services_router.router)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        res = await client.get("/exposure/services?advisory_status=affected")
        assert res.status_code == 422
        assert "advisory_id" in res.text


def test_advisory_leads_supports_long_cves_and_boosts_briefed_leads():
    assert CVE_PATTERN.fullmatch("CVE-2026-123456789")
    sid = str(uuid.uuid4())
    proposals = advisory_proposals([
        {
            "cve": "CVE-2026-12345678",
            "listener": "tcp/443",
            "service_id": sid,
            "severity": "high",
            "known_exploited": False,
            "briefed": True,
            "briefing_id": "zero-wire-2026-12",
            "briefing_date": "2026-12-01",
            "checks": ["cve-2026-12345678"],
        },
    ])
    assert len(proposals) == 1
    p = proposals[0]
    assert p["confidence"] == 0.45
    assert p["endorsement"]["briefed"] is True
    assert p["endorsement"]["briefing_id"] == "zero-wire-2026-12"
