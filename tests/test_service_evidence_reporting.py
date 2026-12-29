"""Offline regressions for retained device evidence. No scanner or network required."""
from datetime import datetime, timezone
import json

import pytest

from api import family_proof
from api.exposure.advisory_lookup import evaluate_service
from api.exposure.service_intel import MAX_CANDIDATES, enrich_service
from api.exposure.service_inventory import build_inventory
from api.exposure.service_rows import hunt_candidate_rows
from api.exposure.service_sources import device_source
from scanner.scanner_tools import device_advisories
from scanner.scanner_tools.device_evidence import build_device_evidence_graph


def source(**changes):
    row = dict(id="one", last_seen_at="2026-12-20T00:00:00Z", scan_status="success",
               observed_address="192.0.2.1", transport="tcp", port=1234, state="open",
               detection_method="probed", product="Example", version="1.2",
               cpe="cpe:/a:example:example:1.2")
    return device_source({**row, **changes})


def inventory(*sources):
    rows, rejected = build_inventory(
        {"id": "fixture", "kind": "device", "locator": "192.0.2.1"}, list(sources),
        now=datetime(2026, 12, 21, tzinfo=timezone.utc),
    )
    assert rejected == 0 and len(rows) == 1
    return rows[0]


def test_no_returned_advisory_is_not_an_exclusion():
    for authoritative in (False, True):
        evidence = device_advisories.review_evidence(None, authoritative=authoritative)
        result = family_proof.evaluate_family_proof("device_firmware_advisory", evidence)
        assert result["verdict"] == "inconclusive" and not result["refuted_by"]
    match = {"match_type": "exact_cpe_version_range", "version_evaluation": "affected"}
    evidence = device_advisories.review_evidence(match, authoritative=False)
    assert family_proof.evaluate_family_proof("device_firmware_advisory", evidence)["verdict"] == "supported_unverified"
    match["version_evaluation"] = "not_affected"
    evidence = device_advisories.review_evidence(match, authoritative=True)
    assert family_proof.evaluate_family_proof("device_firmware_advisory", evidence)["verdict"] == "refuted"


def test_table_hint_keeps_separate_sanitized_native_claim_without_crediting_table():
    claim = dict(status="identified", protocol="example", product="Real", version="1.0",
                 version_reported="1.0 build", version_basis="reported", raw="DO_NOT_STORE")
    row = inventory(source(detection_method="table", protocol_identity=json.dumps(claim)))
    assert row["identity_basis"] == "port_hint" and row["components"] == []
    assert row["product"] is None and row["version"] is None and row["cpes"] == []
    kept = row["evidence"][0]["adapter_claim"]
    assert (kept["protocol"], kept["product"], kept["version"]) == ("example", "Real", "1.0")
    assert "DO_NOT_STORE" not in json.dumps(row)
    for value in (None, "invalid", {"status": "silent", "product": "Real"}):
        bare = inventory(source(detection_method="table", protocol_identity=value))
        assert "adapter_claim" not in bare["evidence"][0]


def test_separate_provider_credit_and_disagreement_survive_projection():
    row = inventory(source(
        field_sources=json.dumps({"product": "nmap", "version": "native_protocol_adapters",
                                  "cpe": "forged"}),
        protocol_identity={"status": "identified", "product": "Other", "version": "1.2"},
    ))
    evidence = row["evidence"][0]
    assert evidence["conflicting_fields"] == ["product"]
    assert evidence["field_sources"]["cpe"] == "unknown"
    claims = row["components"][0]["claims"]
    assert claims["product"]["provider"] == "nmap"
    assert claims["version"]["provider"] == "native_protocol_adapters"
    assert inventory(source())["components"][0]["claims"]["product"]["provider"] == "unknown"


@pytest.mark.parametrize("product,version,conflicts", [
    ("Other", "1.2", ["product"]),
    ("Example", "2.7", ["version"]),
    ("Other", "2.7", ["product", "version"]),
])
def test_disagreement_does_not_attach_another_claims_package(product, version, conflicts):
    build = f"{product}_{version} Ubuntu-3ubuntu0.6"
    row = inventory(source(
        field_sources={"product": "nmap", "version": "nmap"},
        protocol_identity={"status": "identified", "protocol": "example", "product": product,
                           "version": version, "version_reported": build, "version_basis": "reported"},
    ))
    evidence, = row["evidence"]
    assert evidence["conflicting_fields"] == conflicts
    assert evidence["adapter_claim"]["version_reported"] == build
    assert (row["product"], row["version"], row["protocol"]) == ("Example", "1.2", "example")
    assert row["version_reported"] is None and row["version_basis"] is None
    component, = row["components"]
    assert component["package_version"] is None and component["distribution"] is None
    assert component["claims"]["version"]["provider"] == "nmap"


@pytest.mark.parametrize("product,version,adapter,upstream,build,distribution", [
    ("OpenSSH", "8.9p1 Ubuntu 3ubuntu0.6", "OpenSSH", "8.9p1", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.6", "ubuntu"),
    ("MySQL", "8.0.35-0ubuntu0.22.04.1", "MySQL", "8.0.35", "8.0.35-0ubuntu0.22.04.1", "ubuntu"),
    ("Dropbear sshd", "2022.83", "Dropbear SSH", "2022.83", "dropbear_2022.83", None),
    ("Redis key-value store", "7.0.15", "Redis", "7.0.15", "7.0.15", None),
])
def test_the_same_software_named_two_ways_is_not_a_disagreement(product, version, adapter, upstream, build, distribution):
    row = inventory(source(
        product=product, version=version, cpe=None,
        protocol_identity={"status": "identified", "protocol": "example", "product": adapter,
                           "version": upstream, "version_reported": build, "version_basis": "reported"},
    ))
    assert row["evidence"][0]["conflicting_fields"] == []
    assert row["version_reported"] == build and row["version_basis"] == "reported"
    assert row["components"][0]["distribution"] == distribution


def test_an_agreeing_adapter_keeps_the_backport_warning_on_a_bare_version():
    row = inventory(source(
        product="Example httpd",
        protocol_identity={"status": "identified", "protocol": "example", "product": "Example",
                           "version": "1.2", "version_reported": "Example_1.2 Ubuntu-3ubuntu0.6",
                           "version_basis": "reported"},
    ))
    enrich_service(row, {"status": "available", "advisories": [record(0)]}, device_advisories.match_advisories)
    candidate, = row["cve_candidates"]
    assert candidate["applicability_status"] == "unresolved"
    assert candidate["unresolved_reason"] == "distribution_package"


@pytest.mark.parametrize("version,upstream", [("1.2-1ubuntu1", "1.2-3ubuntu0.6"), ("1.2", "1.20"), ("8.9p1", "8.9p2")])
def test_different_releases_still_disagree(version, upstream):
    row = inventory(source(version=version, protocol_identity={
        "status": "identified", "protocol": "example", "product": "Example", "version": upstream}))
    assert row["evidence"][0]["conflicting_fields"] == ["version"]


def test_port_only_evidence_keeps_presence_and_identity_on_separate_clocks():
    presence = source(id="new", detection_method=None, product="", version="", cpe=None,
                      service_name="unknown", field_sources={"state": "naabu"})
    bare = inventory(presence)
    assert bare["presence"] == "observed_open" and bare["identity_basis"] == "port_hint"
    assert bare["identity_observed_at"] is None and bare["components"] == []
    assert bare["evidence"][0]["field_sources"] == {"state": "naabu"}
    old = source(id="old", last_seen_at="2026-12-01T00:00:00Z", service_name="example",
                 field_sources={"product": "nmap", "version": "nmap", "cpe": "nmap"})
    row = inventory(presence, old)
    assert (row["service"], row["product"], row["version"]) == ("example", "Example", "1.2")
    assert row["freshness"] == "recent" and row["identity_stale"]
    assert row["identity_observed_at"].startswith("2026-12-01")
    assert row["evidence"][-1]["field_sources"] == {"state": "naabu"}
    assert row["components"][0]["claims"]["version"]["provider"] == "nmap"


def test_saved_native_identity_and_advisories_do_not_require_installed_tools(monkeypatch):
    monkeypatch.setenv("PATH", "")
    build = "Example_1.2 Ubuntu-3ubuntu0.6"
    row = inventory(source(
        detection_method=None, cpe=None, service_name="example",
        field_sources={"state": "naabu", "product": "native_protocol_adapters",
                       "version": "native_protocol_adapters"},
        protocol_identity={"status": "identified", "protocol": "example", "product": "Example",
                           "version": "1.2", "version_reported": build, "version_basis": "reported"},
    ))
    assert row["version_reported"] == build and row["version_basis"] == "reported"
    component, = row["components"]
    assert component["package_version"] == build
    assert component["claims"]["version"]["provider"] == "native_protocol_adapters"
    assert row["evidence"][0]["field_sources"]["state"] == "naabu"
    enrich_service(row, {"status": "available", "advisories": [record(0)]}, device_advisories.match_advisories)
    candidate, = row["cve_candidates"]
    assert candidate["id"] == "CVE-2026-1000" and candidate["applicability"] == "candidate"
    assert row["findings"] == []


def test_graph_does_not_default_to_nmap():
    graph = build_device_evidence_graph(
        locator="fixture", identity={"addresses": [{"address": "192.0.2.1"}]},
        services=[{"transport": "tcp", "port": 1234, "discovery_tool": "naabu",
                   "field_sources": {"version": "native_protocol_adapters"}}],
        inconclusive_observations=[], web_origins=[], tool_receipts=[], safety_receipt={},
    )
    by_kind = {item["kind"]: item for item in graph["observations"]}
    assert by_kind["interface_identity"]["source"] == "unknown"
    assert by_kind["service_state"]["source"] == "naabu"
    assert by_kind["service_state"]["attributes"]["field_sources"]["version"] == "native_protocol_adapters"


def record(index):
    return {"advisory_id": f"CVE-2026-{1000 + index}", "product": "Example",
            "cpe": "cpe:/a:example:example", "version_end_excluding": "2.0"}


def test_recent_product_does_not_refresh_version_in_any_advisory_view():
    service = inventory(source(id="old", last_seen_at="2026-12-01T00:00:00Z"),
                        source(id="new", version=None, cpe=None))
    assert not service["identity_stale"]
    records = [record(0)]
    enrich_service(service, {"status": "available", "advisories": records}, device_advisories.match_advisories)
    candidate, = service["cve_candidates"]
    lookup = evaluate_service(service, records, snapshot_status="available", withheld=None)
    for view in (candidate, lookup, hunt_candidate_rows([service])[0]):
        assert view["version_freshness"] == "stale" and view["identity_stale"]
        assert view["version_observed_at"].startswith("2026-12-01")


def test_projection_counts_distinguish_deduplication_limits_and_absent_review():
    service = inventory(source())
    component, = service["components"]
    service["components"].append({**component, "id": "another", "base_path": "/other"})
    size = MAX_CANDIDATES + 1
    snapshot = {"status": "available", "advisories": [record(i) for i in range(size)]}
    enrich_service(service, snapshot, device_advisories.match_advisories)
    assert service["candidates_truncated"] and len(service["cve_candidates"]) == MAX_CANDIDATES
    assert service["candidate_counts"] == {
        "component_matches": size * 2, "distinct_advisories": size, "displayed": MAX_CANDIDATES,
    }
    enrich_service(service, {}, device_advisories.match_advisories)
    assert service["candidate_counts"] is None


def test_component_history_limit_is_explicit():
    service = inventory(*(source(id=str(i), version=f"1.{i}") for i in range(8)))
    component, = service["components"]
    assert component["history_truncated"] and component["evidence_refs_truncated"]
    assert not service["evidence_truncated"]
