"""One advisory at a time: the snapshot lookup, the per-CVE listener evaluation and one target's
whole exposure (api/exposure/advisory_lookup.py and its routes). Unit fixtures: synthetic advisory
snapshots, and a scripted connection standing in for PostgreSQL."""
from __future__ import annotations

from contextlib import asynccontextmanager
import copy
import uuid

from fastapi import FastAPI
import httpx
import pytest

from api import request_guards
from api.exposure import advisory_lookup, service_store, services_router
from api.exposure.advisory_lookup import advisory_evaluation, evaluate_service, full_advisories, lookup_advisory
from api.exposure.service_intel import MAX_CANDIDATES, enrich_service, load_service_intelligence
from api.exposure.service_actions import canonical_registry
from api.exposure.service_inventory import build_inventory
from scanner.scanner_tools import device_advisories

DEVICE_ID = "11111111-1111-4111-8111-111111111111"
SCAN_ID = "22222222-2222-4222-8222-222222222222"
OTHER_SCAN = "33333333-3333-4333-8333-333333333333"
DEVICE = {"id": DEVICE_ID, "kind": "device", "label": "edge", "locator": "192.0.2.1", "locator_generation": 1,
          "root_domain": None, "locator_changed_at": None}
OFF = {"vendor_declared_ranges": False, "curated_briefings": False}
ON = {"vendor_declared_ranges": True, "curated_briefings": True}
CPE = "cpe:2.3:a:acme:server:*:*:*:*:*:*:*:*"


def record(cve, **extra):
    return {"cve": cve, "product": "acme server", "cpe": CPE, "severity": "high", "cvss_score": 7.5,
            "published": "2026-01-02", "title": f"{cve} in Acme Server", **extra}


def snapshot(*records):
    return {"status": "available", "generated_at": "2026-11-27T00:00:00Z", "snapshot_sha256": "a" * 64,
            "source": "builtin", "advisories": list(records)}


def component(**extra):
    return {"id": "c1", "role": "service", "base_path": "/", "product": "Acme Server", "product_key": None,
            "advisory_product": "acme server", "product_status": "identified", "version": "2.4.0",
            "version_status": "reported", "distribution": None, "package_version": None,
            "cpes": ["cpe:2.3:a:acme:server:2.4.0:*:*:*:*:*:*:*"],
            "claims": {"version": {"evidence_ref": "scan:s:fingerprint", "observed_at": "2026-11-20T00:00:00+00:00"}},
            **extra}


def listener(*components, **extra):
    return {"id": "svc-1", "transport": "tcp", "port": 8443, "address": "192.0.2.1", "service": "https",
            "identity_basis": "network_fingerprint", "presence": "observed_open", "identity_stale": False,
            "components": list(components),
            "evidence": [{"ref": "scan:s:fingerprint", "scan_id": SCAN_ID, "hunt_id": None, "action_id": "fingerprint",
                          "sha256": "b" * 64, "observed_at": "2026-11-20T00:00:00+00:00"}], **extra}


REGISTRY = canonical_registry()
BOUNDED = record("CVE-2026-1000", version_start_including="2.0", version_end_excluding="2.5")


def evaluate(service, snap, cve="CVE-2026-1000", sources=OFF):
    return advisory_evaluation([service], snap, cve, sources)["listeners"][0]


# --- GET /exposure/advisories/{cve_id} ---------------------------------------------------------------


def test_lookup_returns_every_record_range_and_the_exploitation_context():
    snap = snapshot(BOUNDED, record("CVE-2026-1000", cpe="cpe:2.3:a:acme:agent:*:*:*:*:*:*:*:*", product="acme agent",
                                    version_end_including="1.9", known_exploited={"date_added": "2026-02-01"},
                                    epss={"score": 0.4, "percentile": 0.9}, checks=[{"id": "CVE-2026-1000"}]),
                    record("CVE-2026-2000"))
    body = lookup_advisory(snap, "CVE-2026-1000", OFF)
    assert body["in_snapshot"] is True and body["id"] == "CVE-2026-1000"
    assert body["snapshot"]["snapshot_sha256"] == "a" * 64 and body["snapshot"]["status"] == "available"
    assert body["records"][0] == {
        "product": "acme server", "cpe": CPE, "version": None, "version_start_including": "2.0",
        "version_start_excluding": None, "version_end_including": None, "version_end_excluding": "2.5",
        "versions": [], "versions_count": 0, "range_source": "nvd"}
    assert body["records"][1]["version_end_including"] == "1.9" and len(body["records"]) == 2
    assert body["known_exploited"] == {"date_added": "2026-02-01", "ransomware": False}
    assert body["epss"] == {"score": 0.4, "percentile": 0.9} and body["cvss_score"] == 7.5
    assert body["severity"] == "high" and body["published"] == "2026-01-02"
    assert body["checks"] == [{"kind": "nuclei_template", "id": "CVE-2026-1000"}]


def test_a_cve_outside_the_snapshot_is_reported_not_missing():
    body = lookup_advisory(snapshot(BOUNDED), "CVE-2026-9999", OFF)
    assert body["in_snapshot"] is False and body["records"] == [] and body["snapshot"]["status"] == "available"
    unavailable = lookup_advisory({"status": "digest_mismatch"}, "CVE-2026-1000", OFF)
    assert unavailable["in_snapshot"] is False and unavailable["snapshot"]["status"] == "digest_mismatch"


def test_lookup_applies_the_operator_intelligence_sources():
    briefing = {"source": "cloudflare_zero_wire", "id": "acme-server", "published": "2026-03-01", "action": "Patch"}
    snap = snapshot(BOUNDED, record("CVE-2026-1000", range_source="cna", version_end_excluding="3.0", briefing=briefing))
    off = lookup_advisory(snap, "CVE-2026-1000", OFF)
    assert off["withheld"] == {"vendor_declared_ranges": 1} and [r["range_source"] for r in off["records"]] == ["nvd"]
    assert off["briefing"] is None
    on = lookup_advisory(snap, "CVE-2026-1000", ON)
    assert on["withheld"] == {"vendor_declared_ranges": 0} and {r["range_source"] for r in on["records"]} == {"nvd", "cna"}
    assert on["briefing"]["id"] == "acme-server" and on["briefing"]["url"].endswith("/acme-server")


def test_snapshot_v2_exact_versions_are_listed():
    snap = snapshot(record("CVE-2026-3000", versions=["2.4.0", "2.4.1"]))
    assert lookup_advisory(snap, "CVE-2026-3000", OFF)["records"][0]["versions"] == ["2.4.0", "2.4.1"]
    assert evaluate(listener(component()), snap, "CVE-2026-3000")["status"] == "affected"
    assert evaluate(listener(component(version="2.4.2", cpes=["cpe:2.3:a:acme:server:2.4.2:*:*:*:*:*:*:*"])),
                    snap, "CVE-2026-3000")["not_affected_basis"] == "version_outside_range"


# --- per-listener evaluation ------------------------------------------------------------------------


def test_affected_carries_the_matching_range_component_and_receipt():
    row = evaluate(listener(component()), snapshot(BOUNDED))
    assert row["status"] == "affected" and row["unresolved_reason"] is None
    assert row["version_evaluation"] == "affected" and row["match_type"] == "exact_cpe_version_range"
    assert row["matching_range"] == {"version_start_including": "2.0", "version_end_excluding": "2.5"}
    assert row["component"]["product"] == "Acme Server" and row["component"]["version_status"] == "reported"
    assert row["observation"] == {"kind": "scan", "evidence_ref": "scan:s:fingerprint", "scan_id": SCAN_ID,
                                  "hunt_id": None, "action_id": "fingerprint", "sha256": "b" * 64,
                                  "observed_at": "2026-11-20T00:00:00+00:00"}
    assert row["identity_stale"] is False and row["port"] == 8443


def test_a_claim_whose_receipt_is_gone_keeps_its_own_reference_not_the_latest_evidence():
    gone = component(claims={"version": {"evidence_ref": "hunt:h1:a7", "observed_at": "2026-11-19T00:00:00+00:00"}})
    row = evaluate(listener(gone), snapshot(BOUNDED))
    assert row["status"] == "affected"
    assert row["observation"] == {"kind": "hunt", "evidence_ref": "hunt:h1:a7", "scan_id": None, "hunt_id": None,
                                  "action_id": None, "sha256": None, "observed_at": None}
    odd = component(claims={"product": {"evidence_ref": "other:x"}})
    assert evaluate(listener(odd), snapshot(BOUNDED))["observation"]["kind"] == "unknown"
    # No claim reference at all: the listener's latest receipt is still the fallback.
    bare = component(claims={})
    assert evaluate(listener(bare), snapshot(BOUNDED))["observation"]["evidence_ref"] == "scan:s:fingerprint"


def test_not_affected_names_the_excluding_range():
    fixed = component(version="2.5.1", cpes=["cpe:2.3:a:acme:server:2.5.1:*:*:*:*:*:*:*"])
    row = evaluate(listener(fixed), snapshot(BOUNDED))
    assert row["status"] == "not_affected" and row["not_affected_basis"] == "version_outside_range"
    assert row["version_evaluation"] == "not_affected" and row["matching_range"] is None
    assert row["excluding_ranges"] == [{"version_start_including": "2.0", "version_end_excluding": "2.5"}]


def test_a_listener_whose_observed_components_the_advisory_does_not_name():
    other = component(product="Other", advisory_product="other", cpes=["cpe:2.3:a:other:other:1.0:*:*:*:*:*:*:*"])
    row = evaluate(listener(other), snapshot(BOUNDED))
    assert row["status"] == "not_affected" and row["not_affected_basis"] == "no_observed_component_named"
    assert row["component"] is None and row["components_evaluated"] == 1


@pytest.mark.parametrize(("change", "reason"), [
    ({"product_status": "probable"}, "product_probable"),
    ({"version_status": "inferred_range"}, "version_inferred"),
    ({"version": None, "version_status": "unknown", "cpes": ["cpe:2.3:a:acme:server:*:*:*:*:*:*:*:*"]},
     "version_not_reported"),
    ({"distribution": "ubuntu", "package_version": "2.4.0-1ubuntu1"}, "distribution_package"),
])
def test_unresolved_names_the_missing_evidence(change, reason):
    row = evaluate(listener(component(**change)), snapshot(BOUNDED))
    assert row["status"] == "unresolved" and row["unresolved_reason"] == reason


def test_unresolved_without_identity_snapshot_or_record():
    snap = snapshot(BOUNDED)
    assert evaluate(listener(component(), identity_basis="port_hint"), snap)["unresolved_reason"] == "identity_unknown"
    assert evaluate(listener(), snap)["unresolved_reason"] == "identity_unknown"
    assert evaluate(listener(component()), {"status": "unavailable"})["unresolved_reason"] == "snapshot_unavailable"
    absent = evaluate(listener(component()), snap, "CVE-2026-9999")
    assert absent["status"] == "unresolved" and absent["unresolved_reason"] == "advisory_not_in_snapshot"


def test_any_affected_component_decides_the_listener():
    fixed = component(id="c2", version="2.6", cpes=["cpe:2.3:a:acme:server:2.6:*:*:*:*:*:*:*"])
    row = evaluate(listener(fixed, component()), snapshot(BOUNDED))
    assert row["status"] == "affected" and row["component"]["id"] == "c1" and row["components_evaluated"] == 2


def test_publisher_declared_ranges_are_withheld_as_enrich_service_withholds_them():
    snap = snapshot(record("CVE-2026-1000", range_source="cna", version_end_excluding="2.5"))
    withheld = evaluate(listener(component()), snap, sources=OFF)
    assert withheld["status"] == "unresolved" and withheld["unresolved_reason"] == "vendor_declared_ranges_disabled"
    assert evaluate(listener(component()), snap, sources=ON)["status"] == "affected"
    header = advisory_lookup.advisory_header(snap, "CVE-2026-1000", OFF)
    assert header["evaluated"] is False and header["withheld_reason"] == "vendor_declared_ranges_disabled"
    # enrich_service agrees: off, the CVE is no candidate; on, it is.
    for sources, expected in ((OFF, []), (ON, ["CVE-2026-1000"])):
        service = listener(component())
        enrich_service(service, snap, lambda records, **kw: device_advisories.match_advisories(
            records, **kw, vendor_ranges=True), sources)
        assert [c["id"] for c in service["cve_candidates"]] == expected


def test_a_cve_past_the_candidate_cap_is_still_evaluated():
    """Thirty-one earlier, higher-ranked advisories fill the candidate list; the one asked about is
    the thirty-second and is no candidate, but its own evaluation is complete."""
    crowd = [record(f"CVE-2026-{n:04d}", cvss_score=9.8, version_end_excluding="3.0") for n in range(5000, 5000 + MAX_CANDIDATES + 1)]
    asked = record("CVE-2026-9000", cvss_score=1.0, version_end_excluding="3.0")
    snap = snapshot(*crowd, asked)
    service = listener(component())
    enrich_service(service, snap, device_advisories.match_advisories, OFF)
    assert len(service["cve_candidates"]) == MAX_CANDIDATES
    assert "CVE-2026-9000" not in {c["id"] for c in service["cve_candidates"]}
    row = evaluate(listener(component()), snap, "CVE-2026-9000")
    assert row["status"] == "affected" and row["matching_range"] == {"version_end_excluding": "3.0"}
    full = full_advisories(listener(component()), snap, OFF)
    assert full["status_counts"]["affected"] == MAX_CANDIDATES + 2 and full["advisories"][-1]["id"] == "CVE-2026-9000"


def stored_listener(product, version, cpe):
    row = {"kind": "device_service", "address": "192.0.2.1", "transport": "tcp", "port": 443, "state": "open",
           "service_name": "https", "product": product, "version": version, "cpe": cpe, "detection_method": "probed",
           "field_sources": {"version": "native_protocol_adapters", "cpe": "nmap"}}
    services, _ = build_inventory(DEVICE, [{"ref": "device-service:1", "observed_at": "2026-11-20T00:00:00Z",
                                            "status": "success", "locator_generation": 1, "observations": [row]}])
    return services[0]


@pytest.mark.parametrize("cpe", ["cpe:/o:acme:os:10.0.0", "cpe:2.3:o:acme:os:10.0.0:*:*:*:*:*:*:*"])
def test_platform_and_service_have_independent_versions_and_provenance(cpe):
    service = stored_listener("Acme Server", "1.2.0", cpe)
    components = {c["product"]: c for c in service["components"]}
    assert components["Acme Server"]["cpes"] == []
    assert components["Acme Server"]["claims"]["version"]["provider"] == "native_protocol_adapters"
    platform = components["acme os"]
    assert platform["claims"]["version"]["provider"] == "nmap"
    assert platform["claims"]["version"]["source_field"] == "service.cpe"
    os_identity = {"product": "os", "cpe": "cpe:2.3:o:acme:os:*:*:*:*:*:*:*:*"}
    snap = snapshot(record("CVE-2026-1000", **os_identity, version_end_excluding="2.0"),
                    record("CVE-2026-1001", **os_identity, version_start_including="9.0", version_end_excluding="10.0.1"))
    enrich_service(service, snap, device_advisories.match_advisories)
    candidate, = service["cve_candidates"]
    assert (candidate["id"], candidate["component"]["version"]) == ("CVE-2026-1001", "10.0.0")
    for row in (service, listener(product="Acme Server", version="1.2.0", cpes=[cpe]),
                listener(component(version="1.2.0", cpes=[cpe]))):
        assert evaluate(row, snap)["status"] == "not_affected"
        assert evaluate(row, snap, "CVE-2026-1001")["status"] == "affected"


def test_explicit_hardware_is_not_a_second_operating_system_claim():
    hardware = "cpe:2.3:h:fortinet:fortigate:1:*:*:*:*:*:*:*"
    snap = snapshot(
        record("CVE-2026-1000", product="fortigate", cpe="cpe:/h:fortinet:fortigate", version="1"),
        record("CVE-2026-1001", product="fortios", cpe="cpe:/o:fortinet:fortios", version="1.2.3"),
    )
    for row in (stored_listener("FortiOS", "1.2.3", hardware),
                listener(product="FortiOS", version="1.2.3", cpes=[hardware]),
                listener(component(product="FortiOS", version="1.2.3", cpes=[hardware]))):
        enrich_service(row, snap, device_advisories.match_advisories)
        assert [item["id"] for item in row["cve_candidates"]] == ["CVE-2026-1000"]
        assert [item["id"] for item in full_advisories(row, snap, ON)["advisories"]] == ["CVE-2026-1000"]


@pytest.mark.parametrize("version", ["2.0.0-rc1", "2.0.0-beta.2", "2.0.0~rc1", "2.0.0RC2"])
def test_prerelease_survives_component_and_package_normalization(version):
    service = stored_listener("Acme Server", version, f"cpe:/a:acme:server:{version}")
    snap = snapshot(record("CVE-2026-1000", version_end_excluding="2.0.0"))
    result = evaluate(service, snap)
    assert result["component"]["version"] == version
    assert result["status"] == "affected"
    assert device_advisories.upstream_package_version(f"1:{version}-2ubuntu1") == version


@pytest.mark.parametrize("name", ["igor_sysoev:nginx", "nginx:nginx", "f5:nginx", "f5:nginx_open_source"])
def test_nginx_index_and_full_report_match_direct_advisory_evaluation(name):
    snap, indexed = load_service_intelligence()
    cpe = f"cpe:/a:{name}:1.26.0"
    options = dict(cpe=cpe, product="nginx", version="1.26.0", identity_evidence_tier="network_service_fingerprint")
    expected = device_advisories.match_advisories(snap["advisories"], vendor_ranges=True, **options)
    assert expected and indexed(snap["advisories"], **options) == expected
    service = stored_listener("nginx", "1.26.0", cpe)
    enrich_service(service, snap, indexed, ON)
    ids = {match["advisory_id"] for match in expected}
    assert {row["id"] for row in service["cve_candidates"]} == ids
    assert {row["id"] for row in full_advisories(service, snap, ON)["advisories"] if row["status"] == "affected"} == ids


def test_the_bundled_snapshot_agrees_with_the_candidate_list():
    """Where the capped candidate list is complete, the per-CVE evaluation finds the same CVEs with
    the same applicability, on the real bundled snapshot and the indexed matcher."""
    snap, matcher = load_service_intelligence()
    if snap.get("status") != "available":
        pytest.skip("bundled snapshot unavailable")
    rows = [{"kind": "device_service", "address": "192.0.2.1", "transport": "tcp", "port": port, "state": "open",
             "service_name": "x", "product": product, "version": version, "detection_method": "probed"}
            for port, product, version in ((22, "OpenSSH", "8.9"), (80, "nginx", "1.25.0"), (6379, "Redis", "6.0.0"))]
    services, _ = build_inventory(DEVICE, [{"ref": "device-service:1", "observed_at": "2026-11-20T00:00:00Z",
                                            "status": "success", "locator_generation": 1, "observations": rows}])
    for service in services:
        enriched = copy.deepcopy(service)
        enrich_service(enriched, snap, matcher, ON)
        assert not enriched["candidates_truncated"]
        candidates = {c["id"]: c["applicability_status"] for c in enriched["cve_candidates"]}
        full = full_advisories(service, snap, ON)
        assert candidates and candidates == {a["id"]: a["status"] for a in full["advisories"] if a["status"] != "not_affected"}
        for cve, status in list(candidates.items())[:3]:
            assert evaluate(service, snap, cve, ON)["status"] == status


# --- target pages: unobserved targets, scan_id, the whole-target exposure ---------------------------


class Conn:
    """The statements target_inventory sends for a device, scripted."""

    def __init__(self, observations=(), scan_target=None, settings=None):
        self.observations, self.scan_target, self.settings = list(observations), scan_target, settings or {}
        self.transaction_options = None
        self.local_settings = []

    @asynccontextmanager
    async def transaction(self, **options):
        self.transaction_options = options
        self.in_transaction = True
        try:
            yield self
        finally:
            self.in_transaction = False

    async def execute(self, sql):
        assert self.in_transaction
        assert sql == "SET LOCAL jit = off"
        self.local_settings.append(sql)
        return "SET"

    async def fetch(self, sql, *args):
        if "FROM device_services" in sql:
            return [{"id": n, "scan_id": scan, "transport": "tcp", "port": port, "state": "open", "service_name": "x",
                     "product": "Acme Server", "version": version, "cpe": f"cpe:2.3:a:acme:server:{version}:*:*:*:*:*:*:*",
                     "encrypted": None, "web_origin": None, "first_seen_at": "2026-11-20T00:00:00Z",
                     "last_seen_at": "2026-11-20T00:00:00Z", "observed_address": "192.0.2.1", "detection_method": "probed",
                     "protocol_identity": None, "scanned_locator": "192.0.2.1", "scan_created_at": None,
                     "scan_status": "completed", "observation_generation": 1}
                    for n, (scan, port, version) in enumerate(self.observations)]
        if "FROM inventory_targets" in sql or "FROM (" in sql and "page" in sql:
            return [dict(DEVICE)] if args[1] in (None, [uuid.UUID(DEVICE_ID)]) else []
        return []

    async def fetchval(self, sql, *args):
        if "app_settings" in sql:
            return self.settings.get(args[0])
        return 1

    async def fetchrow(self, sql, *args):
        return self.scan_target


@pytest.fixture(autouse=True)
def no_hunt_sources(monkeypatch):
    async def none(conn, target):
        return [], [], False
    monkeypatch.setattr(service_store, "hunt_service_sources", none)


@pytest.mark.asyncio
async def test_a_target_without_observations_is_listed_as_unobserved():
    inventory = await service_store.target_inventory(Conn(), dict(DEVICE), snapshot(BOUNDED), device_advisories.match_advisories,
                                                     REGISTRY, advisory_id="CVE-2026-1000")
    assert inventory["observed"] is False and inventory["services"] == []
    assert inventory["advisory_evaluation"] == {"advisory_id": "CVE-2026-1000", "listeners": [],
                                                "status_counts": {"affected": 0, "not_affected": 0, "unresolved": 0}}


@pytest.mark.asyncio
async def test_scan_id_keeps_the_listeners_that_scan_observed():
    conn = Conn([(SCAN_ID, 8443, "2.4.0"), (OTHER_SCAN, 9443, "2.6.0")])
    every = await service_store.target_inventory(conn, dict(DEVICE), snapshot(BOUNDED), device_advisories.match_advisories,
                                                 REGISTRY, advisory_id="CVE-2026-1000")
    assert [(r["port"], r["status"]) for r in every["advisory_evaluation"]["listeners"]] == [
        (8443, "affected"), (9443, "not_affected")]
    one = await service_store.target_inventory(conn, dict(DEVICE), snapshot(BOUNDED), device_advisories.match_advisories,
                                               REGISTRY, advisory_id="CVE-2026-1000", scan_id=SCAN_ID)
    assert [r["port"] for r in one["advisory_evaluation"]["listeners"]] == [8443]
    assert one["advisory_evaluation"]["listeners"][0]["observation"]["scan_id"] == SCAN_ID


@pytest.mark.asyncio
async def test_target_exposure_evaluates_every_advisory_and_404s_an_unknown_target():
    crowd = [record(f"CVE-2026-{n:04d}", version_end_excluding="3.0") for n in range(5000, 5040)]
    snap = snapshot(*crowd, record("CVE-2026-8000", version_end_excluding="2.0"))
    body = await service_store.target_exposure(Conn([(SCAN_ID, 8443, "2.4.0")]), target_id=uuid.UUID(DEVICE_ID),
                                               target_kind="all", snapshot=snap, matcher=device_advisories.match_advisories,
                                               registry=REGISTRY)
    service = body["targets"][0]["services"][0]
    assert service["advisories"]["status_counts"] == {"affected": 40, "not_affected": 1, "unresolved": 0}
    assert len(service["cve_candidates"]) == MAX_CANDIDATES and service["candidates_truncated"]
    assert service["advisories"]["advisories"][-1]["excluding_ranges"] == [{"version_end_excluding": "2.0"}]
    missing = await service_store.target_exposure(Conn(), target_id=uuid.uuid4(), target_kind="all", snapshot=snap,
                                                  matcher=None, registry=None)
    assert missing is None


# --- routes ---------------------------------------------------------------------------------------


class Pool:
    def __init__(self, conn):
        self.conn = conn

    @asynccontextmanager
    async def acquire(self):
        yield self.conn


def app_with(monkeypatch, conn, snap):
    app = FastAPI()
    app.include_router(services_router.router)
    app.state.db_pool = Pool(conn)
    monkeypatch.setattr(services_router, "load_service_intelligence", lambda: (snap, device_advisories.match_advisories))
    monkeypatch.setattr(services_router, "canonical_registry", lambda: REGISTRY)
    return app


def client(app):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


@pytest.mark.asyncio
async def test_catalog_pages_distinct_cves_and_respects_source_settings(monkeypatch):
    first, second = "CVE-2026-1000", "CVE-2026-1001"
    snap = snapshot(record(first, known_exploited={"date_added": "2026-02-01"}),
                    record(first, product="Other"), record(second, product="Hidden", range_source="cna"))
    snap["_advisories_by_id"] = {first: snap["advisories"][:2], second: snap["advisories"][2:]}
    path = "/exposure/advisories"
    async with client(app_with(monkeypatch, Conn(settings={"intel_vendor_declared_ranges_enabled": "false"}), snap)) as http:
        page = (await http.get(path, params={"limit": 1})).json()
        assert page["unique_cves"] == page["total"] == 2
        assert page["kev_count"] == 1 and len(page["items"]) == 1
        assert page["items"][0]["id"] == first and page["items"][0]["records"] == 2
        other = (await http.get(path, params={"offset": 1})).json()["items"][0]
        assert other["withheld"] == 1 and other["products"] == [] and not other["title"]
        filters = dict(search="cve-2026", product="OTHER", severity="high",
                       published_from="2026-01-02", published_to="2026-01-02")
        assert (await http.get(path, params=filters)).json()["total"] == 1
        assert (await http.get(path, params={"product": "Hidden"})).json()["total"] == 0
        filters["published_from"] = "2026-01-03"
        assert (await http.get(path, params=filters)).status_code == 422
    async with client(app_with(monkeypatch, Conn(settings={"intel_vendor_declared_ranges_enabled": "true"}), snap)) as http:
        assert (await http.get(path, params={"product": "Hidden"})).json()["total"] == 1


@pytest.mark.asyncio
async def test_lookup_route_validates_the_id_and_reads_the_settings(monkeypatch):
    snap = snapshot(BOUNDED, record("CVE-2026-1000", range_source="cna", version_end_excluding="3.0"))
    conn = Conn(settings={"intel_vendor_declared_ranges_enabled": "true"})
    async with client(app_with(monkeypatch, conn, snap)) as http:
        found = await http.get("/exposure/advisories/CVE-2026-1000")
        assert found.status_code == 200 and len(found.json()["records"]) == 2
        assert conn.transaction_options == {"isolation": "repeatable_read", "readonly": True}
        absent = await http.get("/exposure/advisories/CVE-2026-99999")
        assert absent.status_code == 200 and absent.json()["in_snapshot"] is False
        for bad in ("cve-2026-1000", "CVE-26-1000", "CVE-2026-1", "CVE-2026-1000x", "CVE-2026-" + "1" * 20, "GHSA-xxxx"):
            assert (await http.get(f"/exposure/advisories/{bad}")).status_code == 422, bad
        assert (await http.post("/exposure/advisories/CVE-2026-1000")).status_code == 405
    conn.settings = {}
    async with client(app_with(monkeypatch, conn, snap)) as http:
        assert len((await http.get("/exposure/advisories/CVE-2026-1000")).json()["records"]) == 1


@pytest.mark.asyncio
async def test_services_route_passes_advisory_and_scan_scope(monkeypatch):
    captured = []

    async def page(conn, **options):
        captured.append(options)
        return {"targets": []}
    monkeypatch.setattr(services_router, "service_page", page)
    conn = Conn(scan_target={"target_id": None, "device_target_id": uuid.UUID(DEVICE_ID)})
    async with client(app_with(monkeypatch, conn, snapshot(BOUNDED))) as http:
        ok = await http.get(f"/exposure/services?advisory_id=CVE-2026-1000&scan_id={SCAN_ID}&limit=25")
        assert ok.status_code == 200
        assert conn.local_settings == ["SET LOCAL jit = off"]
        assert captured[-1]["advisory_id"] == "CVE-2026-1000" and captured[-1]["scan_id"] == SCAN_ID
        assert captured[-1]["target_kind"] == "device" and captured[-1]["target_id"] == [uuid.UUID(DEVICE_ID)]
        assert captured[-1]["limit"] == 25
        other = await http.get(f"/exposure/services?scan_id={SCAN_ID}&target_id={uuid.uuid4()}")
        assert other.status_code == 422
        assert (await http.get(f"/exposure/services?scan_id={SCAN_ID}&target_kind=web")).status_code == 422
        for bad in ("advisory_id=CVE-1", "advisory_id=cve-2026-1000", "scan_id=x", "limit=201"):
            assert (await http.get("/exposure/services?" + bad)).status_code == 422, bad
        conn.scan_target = None
        assert (await http.get(f"/exposure/services?scan_id={SCAN_ID}")).status_code == 404
        assert len(captured) == 1


@pytest.mark.asyncio
async def test_services_page_states_what_was_evaluated():
    conn = Conn([(SCAN_ID, 8443, "2.4.0")])
    body = await service_store.service_page(
        conn, target_kind="all", target_id=None, root_domain=None, search="", limit=10, offset=0,
        snapshot=snapshot(BOUNDED), matcher=device_advisories.match_advisories, registry=REGISTRY,
        advisory_id="CVE-2026-1000")
    assert body["advisory"]["id"] == "CVE-2026-1000" and body["advisory"]["evaluated"] is True
    target = body["targets"][0]
    assert target["observed"] is True
    assert target["advisory_evaluation"]["status_counts"] == {"affected": 1, "not_affected": 0, "unresolved": 0}


@pytest.mark.asyncio
async def test_target_exposure_route(monkeypatch):
    conn = Conn([(SCAN_ID, 8443, "2.4.0")])
    async with client(app_with(monkeypatch, conn, snapshot(BOUNDED))) as http:
        body = (await http.get(f"/exposure/targets/{DEVICE_ID}")).json()
        assert conn.local_settings == ["SET LOCAL jit = off"]
        assert body["targets"][0]["services"][0]["advisories"]["status_counts"]["affected"] == 1
        assert (await http.get(f"/exposure/targets/{uuid.uuid4()}")).status_code == 404
        assert (await http.get("/exposure/targets/not-a-uuid")).status_code == 422
        assert (await http.get(f"/exposure/targets/{DEVICE_ID}?target_kind=admin")).status_code == 422
        assert (await http.delete(f"/exposure/targets/{DEVICE_ID}")).status_code == 405


@pytest.mark.asyncio
async def test_unready_database_is_503():
    app = FastAPI()
    app.include_router(services_router.router)
    async with client(app) as http:
        assert (await http.get("/exposure/advisories/CVE-2026-1000")).status_code == 503
        assert (await http.get(f"/exposure/targets/{DEVICE_ID}")).status_code == 503


def test_target_exposure_shares_the_exposure_request_class():
    """One target's uncapped evaluation reads its evidence and evaluates every advisory per
    listener: the same guard class, and so the same read admission, as /exposure/services."""
    path = f"/exposure/targets/{DEVICE_ID}"
    assert request_guards.classify_request("GET", path, "") == request_guards.classify_request("GET", "/exposure/services", "")


def test_advisory_lookup_is_an_interactive_read():
    """One CVE's lookup is one settings read and an indexed snapshot lookup (the snapshot index is
    built once and cached, off the event loop): bounded, so it takes the interactive budget and
    never waits behind the two heavy /exposure slots."""
    rule = request_guards.classify_request("GET", "/exposure/advisories/CVE-2026-1000", "")
    assert rule.kind == request_guards.INTERACTIVE and rule.admission_group is None


def test_evaluate_service_shape_is_stable():
    row = evaluate_service(listener(component()), [], snapshot_status="available", withheld=None)
    assert set(row) >= {"service_id", "status", "unresolved_reason", "not_affected_basis", "version_evaluation",
                        "match_type", "component", "matching_range", "excluding_ranges", "observation", "identity_stale"}
