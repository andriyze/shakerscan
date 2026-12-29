"""What Nmap reports about a service, and what may be concluded from it.

The ``<service>`` elements are Nmap 7.94 output for local fixture servers; no scan runs here.
"""
from datetime import datetime, timezone

import pytest

from api.capabilities.network import ServiceFingerprintAdapter
from api.exposure.hunt_service_sources import SERVICE_OBSERVATION_KINDS
from api.exposure.service_intel import enrich_service
from api.exposure.service_inventory import build_inventory
from api.exposure.service_sources import device_source
from api.runtime.models import ScanPolicy, TargetBinding
from scanner.scanner_tools import device_advisories, device_posture, web_identity

NOW = datetime(2026, 12, 21, tzinfo=timezone.utc)
APACHE = ('name="http" product="Apache httpd" version="2.4.52" extrainfo="(Ubuntu)"', ["cpe:/a:apache:http_server:2.4.52"])
NGINX = ('name="http" product="nginx" version="1.24.0"', ["cpe:/a:igor_sysoev:nginx:1.24.0", "cpe:/o:linux:linux_kernel"])
MARIADB = ('name="mysql" product="MySQL" version="5.5.5-10.6.12-MariaDB-0ubuntu0.22.04.1"',
           ["cpe:/a:mariadb:mariadb:5.5.5-10.6.12-mariadb-0ubuntu0.22.04.1"])
SAMBA = ('name="netbios-ssn" product="Samba smbd" version="3.X - 4.X" extrainfo="workgroup: WORKGROUP"', ["cpe:/a:samba:samba"])


def xml(attributes="", cpes=(), *, host='<host>', body=None):
    service = f'<service {attributes} method="probed" conf="10">{"".join(f"<cpe>{c}</cpe>" for c in cpes)}</service>'
    ports = f'<ports><port protocol="tcp" portid="1234"><state state="open" reason="syn-ack"/>{service}</port></ports>'
    host = f'{host}<address addr="192.0.2.1" addrtype="ipv4"/>{ports}</host>' if body is None else body
    return f'<nmaprun>{host}<runstats><finished elapsed="1" exit="success"/></runstats></nmaprun>'


def device(service):
    return build_inventory({"id": "f", "kind": "device", "locator": "192.0.2.1"}, [device_source({
        **{key: service.get(key) for key in ("transport", "port", "state", "service_name", "product", "version",
                                             "cpe", "detection_method", "field_sources", "distribution", "extra_info")},
        "id": "1", "last_seen_at": NOW, "observed_address": "192.0.2.1"})], now=NOW)[0][0]


def rows(sample):
    """The same Nmap answer through the device path and the Scan/Hunt capability."""
    text = xml(*sample)
    (service,), *_ = device_posture.parse_nmap_evidence(text)
    parsed = ServiceFingerprintAdapter().parse(text)
    assert parsed.status == "succeeded"
    scanned = build_inventory({"id": "f", "kind": "network", "locator": "192.0.2.1"}, [
        {"ref": "scan:1:a", "observed_at": NOW, "status": "success", "observations": list(parsed.observations)}], now=NOW)[0][0]
    return device(service), scanned


def statuses(row, product, cpe, **bounds):
    advisory = {"advisory_id": "CVE-2026-1000", "product": product, "cpe": f"cpe:2.3:{cpe}:*:*:*:*:*:*:*:*", **bounds}
    enrich_service(row, {"status": "available", "advisories": [advisory]}, device_advisories.match_advisories)
    return [(c["applicability_status"], c["unresolved_reason"]) for c in row["cve_candidates"]]


def test_a_distribution_named_beside_the_version_prevents_an_affected_claim():
    for row in rows(APACHE):
        component, = row["components"]
        assert (component["version"], component["distribution"]) == ("2.4.52", "ubuntu")
        assert statuses(row, "http_server", "a:apache:http_server", version_end_excluding="2.4.60") == [
            ("unresolved", "distribution_package")]


def test_rows_saved_before_the_distribution_was_named_still_yield_it():
    (service,), *_ = device_posture.parse_nmap_evidence(xml(*APACHE))
    del service["distribution"]
    assert device(service)["components"][0]["distribution"] == "ubuntu"


def test_only_the_distribution_name_leaves_the_free_text_field():
    parsed = ServiceFingerprintAdapter().parse(xml(
        'name="ssh" product="OpenSSH" version="9.6" extrainfo="PRIVATE-HOST Ubuntu Linux; protocol 2.0"'))
    assert parsed.observations[-1]["distribution"] == "ubuntu"
    assert "PRIVATE" not in repr(parsed.observations)


def test_a_version_span_is_never_compared_as_a_release():
    bounds = {"version_end_excluding": "4.10"}
    for row in rows(SAMBA):
        assert row["components"][0]["version"] is None
        assert statuses(row, "samba", "a:samba:samba", **bounds) == [("unresolved", "version_not_reported")]
    bare = (SAMBA[0].replace("3.X - 4.X", "4"), ["cpe:/a:samba:samba:4"])
    for row in rows(bare):
        assert statuses(row, "samba", "a:samba:samba", **bounds) == [("unresolved", "version_not_reported")]
    match, = device_advisories.match_advisories(
        [{"cve": "CVE-2026-1", "cpe": "cpe:2.3:a:samba:samba:*:*:*:*:*:*:*:*", **bounds}],
        cpe="cpe:/a:samba:samba", product="Samba smbd", version="3.X - 4.X")
    assert match["version_evaluation"] == "unknown" and match["match_type"] == "exact_cpe_version_unknown"


@pytest.mark.parametrize("text,span", [
    ("2.0.8 or later", True), ("8.3.0 - 8.3.7", True), ("3.X", True),
    ("8.9p1 Ubuntu 3ubuntu0.6", False), ("1.2.3-xenial1", False), ("10.6.12-MariaDB", False), ("", False),
])
def test_version_span(text, span):
    assert web_identity.is_version_span(text) is span


def test_mariadb_replication_prefix_is_not_the_running_release():
    for row in rows(MARIADB):
        component, = row["components"]
        assert (component["product"], component["version"], component["distribution"]) == ("MariaDB", "10.6.12", "ubuntu")
        assert statuses(row, "mariadb", "a:mariadb:mariadb", version_end_excluding="5.6") == []
    older = (MARIADB[0], ["cpe:/a:mysql:mysql:5.5.5-10.6.12-mariadb"])
    for row in rows(older):
        assert statuses(row, "mysql", "a:oracle:mysql", version_end_excluding="5.6") == []
    assert web_identity.network_identity("MySQL", "5.5.5") == ("MySQL", "5.5.5")


def test_a_retired_nmap_cpe_still_finds_the_exact_range():
    for row in rows(NGINX):
        assert statuses(row, "other", "a:f5:nginx", version_end_excluding="1.25.0") == [("affected", None)]


def test_the_application_cpe_is_kept_whatever_its_position():
    (service,), *_ = device_posture.parse_nmap_evidence(xml(APACHE[0], ["cpe:/o:linux:linux_kernel", *APACHE[1]]))
    assert service["cpe"] == APACHE[1][0]


def test_a_product_named_without_a_release_keeps_its_cpe():
    for row in rows(('name="postgresql" product="PostgreSQL DB" version="9.6.0 or later"', ["cpe:/a:postgresql:postgresql"])):
        assert statuses(row, "postgresql", "a:postgresql:postgresql", version_end_excluding="17") == [
            ("unresolved", "version_not_reported")]


@pytest.mark.parametrize("changes,reason", [
    ({"product": "Other"}, "product_probable"), ({"version": "2.4.1"}, "version_inferred"),
])
def test_sources_that_disagree_leave_the_advisory_unresolved(changes, reason):
    row, = build_inventory({"id": "f", "kind": "device", "locator": "192.0.2.1"}, [device_source({
        "id": "1", "last_seen_at": NOW, "observed_address": "192.0.2.1", "transport": "tcp", "port": 80,
        "state": "open", "service_name": "http", "detection_method": "probed", "product": "Apache httpd",
        "version": "2.4.52", "cpe": APACHE[1][0], "protocol_identity": {
            "status": "identified", "protocol": "http", "product": "Apache", "version": "2.4.52",
            "version_reported": "build", "version_basis": "reported", **changes},
    })], now=NOW)[0]
    assert statuses(row, "http_server", "a:apache:http_server", version_end_excluding="2.4.60") == [("unresolved", reason)]


@pytest.mark.parametrize("text,name", [
    ("9.9p1-7.el10", "rhel"), ("(Rocky Linux)", "rhel"), ("(AlmaLinux)", "rhel"), ("protocol 2.0", None),
])
def test_distribution_names(text, name):
    assert web_identity.distribution_of(text) == name


def test_a_backported_distribution_package_is_never_promotable():
    advisory = {"cve": "CVE-2026-1", "cpe": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", "version_end_excluding": "3.0.19"}
    review = {"bundles": [{"bundle": "software_packages", "stdout": "libssl3 3.0.2-0ubuntu1.18\nopenssl 3.0.2\n"}]}
    outcomes = {}
    for record in device_advisories.parse_authenticated_package_inventory(review):
        match, = device_advisories.match_advisories(
            [advisory], cpe=record["cpe"], product=record["product"], version=record["version"],
            identity_evidence_tier=record["identity_evidence_tier"], distribution=record["distribution"])
        outcomes[record["package"]] = (record["distribution"], match["version_evaluation"], match["promotable"])
    assert outcomes == {"libssl3": ("ubuntu", "affected", False), "openssl": (None, "affected", True)}


@pytest.mark.parametrize("raw,upstream", [
    ("1:1.2.11.dfsg-2ubuntu9.2", "1.2.11"), ("7.81.0+dfsg-1", "7.81.0"), ("2020.81+really2019.78-1", "2019.78"),
])
def test_repackaged_versions_reduce_to_upstream(raw, upstream):
    assert device_advisories.upstream_package_version(raw) == upstream


def test_a_pre_release_sorts_before_its_release():
    compare = device_advisories.compare_versions
    assert compare("2.4.0-rc1", "2.4.0") == compare("2.4.0-beta2", "2.4.0-rc1") == -1
    assert compare("1.0.2a", "1.0.2") == compare("9.3p2", "9.3p1") == 1


REFUSED = '<target specification="::1" status="skipped" reason="invalid"/>'
TIMED_OUT = '<host timedout="true"><address addr="192.0.2.1" addrtype="ipv4"/></host>'


@pytest.mark.parametrize("body,reason", [(REFUSED, "nmap_no_host_scanned"), (TIMED_OUT, "nmap_host_timeout")])
def test_a_clean_exit_that_examined_nothing_is_not_a_result(body, reason):
    text = xml(body=body)
    *_, status = device_posture.parse_nmap_evidence(text)
    assert not status["complete"] and reason in status["incomplete_reasons"]
    parsed = ServiceFingerprintAdapter().parse(text)
    assert parsed.status == "partial" and reason in parsed.errors


@pytest.mark.parametrize("address,flag", [("2001:db8::5", True), ("192.0.2.5", False)])
def test_ipv6_targets_are_given_the_ipv6_flag(address, flag):
    prepared = ServiceFingerprintAdapter().prepare(
        target=TargetBinding(target_id="t", target_kind="network", canonical_host=address, allowed_addresses=(address,)),
        args={"ports": [22]}, policy=ScanPolicy(active_testing=True, network_discovery=True, approval_receipt_id="r"))
    assert ("-6" in prepared.commands[0].argv) is flag


@pytest.mark.asyncio
@pytest.mark.parametrize("address,flag", [("2001:db8::5", True), ("192.0.2.5", False)])
async def test_device_stages_use_the_ipv6_flag(monkeypatch, address, flag):
    commands = []

    async def run(command, **_options):
        commands.append(command)
        return xml(), "", 0

    monkeypatch.setattr(device_posture, "run", run)
    scope = ([{"transport": "tcp", "port": 22, "state": "open"}], [], {}, {"complete": True, "stage": "tcp"})
    await device_posture._nmap_scan(address, device_posture.PROFILES["inventory"], prefetched_tcp_scope=scope)
    assert {("-sU" in command) for command in commands} == {True, False}
    assert all(("-6" in command) is flag for command in commands)


def test_hunt_carries_the_distribution_in_its_projection():
    assert "service" in SERVICE_OBSERVATION_KINDS["service.fingerprint"]
    from api.exposure.service_inventory import normalized_observation
    parsed = ServiceFingerprintAdapter().parse(xml(*APACHE))
    item = normalized_observation(parsed.observations[-1])
    again = normalized_observation({"kind": "service", "address": item["address"], "transport": "tcp", "port": 1234,
                                    "state": "open", "service": "http", "product": item["product"], "version": item["version"],
                                    "cpe": item["cpes"], "distribution": item["_distribution"]})
    assert again["components"][0]["distribution"] == "ubuntu"
