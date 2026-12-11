import hashlib
import json
import os
import re
import runpy
import subprocess
import sys

from scanner.scanner_tools import device_advisories


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GENERATOR_PATH = os.path.join(REPO_ROOT, "scripts", "generate_device_advisories.py")

BOUNDED_KEYS = (
    "version", "version_start_including", "version_start_excluding",
    "version_end_including", "version_end_excluding",
)


def _probe_versions(record):
    """Candidate versions that should fall inside the advisory's affected range: the release
    generator's own probes, so the test and the generator's self-check cannot disagree."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "generate_device_advisories",
        os.path.join(os.path.dirname(__file__), "..", "scripts", "generate_device_advisories.py"),
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.probe_versions_for(record)


def test_cpe_version_range_match_requires_authoritative_identity_to_promote():
    matches = device_advisories.match_advisories([
        {
            "cve": "CVE-2026-0001",
            "cpe": "cpe:2.3:o:acme:tv_firmware:*:*:*:*:*:*:*:*",
            "version_start_including": "1.0.0",
            "version_end_excluding": "2.4.0",
            "severity": "high",
        }
    ], cpe="cpe:2.3:o:acme:tv_firmware:2.3.1:*:*:*:*:*:*:*", product=None, version="2.3.1")

    assert len(matches) == 1
    assert matches[0]["advisory_match_complete"] is True
    assert matches[0]["promotable"] is False
    assert matches[0]["proof_basis"] == "advisory_matched_fingerprint_only"
    assert matches[0]["match_type"] == "exact_cpe_version_range"

    authoritative = device_advisories.match_advisories([
        {
            "cve": "CVE-2026-0001",
            "cpe": "cpe:2.3:o:acme:tv_firmware:*:*:*:*:*:*:*:*",
            "version_start_including": "1.0.0",
            "version_end_excluding": "2.4.0",
        }
    ], cpe="cpe:2.3:o:acme:tv_firmware:2.3.1:*:*:*:*:*:*:*", product=None,
       version="2.3.1", identity_evidence_tier="authenticated_firmware_inventory")
    assert authoritative[0]["promotable"] is True
    assert authoritative[0]["authoritative_product_identity"] is True


def test_out_of_range_or_heuristic_product_match_cannot_promote():
    records = [{
        "cve": "CVE-2026-0002",
        "cpe": "cpe:2.3:o:acme:camera:*:*:*:*:*:*:*:*",
        "product": "Acme Camera",
        "version_end_including": "3.0.0",
    }]

    assert device_advisories.match_advisories(
        records,
        cpe="cpe:2.3:o:acme:camera:4.0.0:*:*:*:*:*:*:*",
        product="Acme Camera",
        version="4.0.0",
    ) == []
    heuristic = device_advisories.match_advisories(
        records, cpe=None, product="Acme Camera", version="2.0.0",
    )[0]
    assert heuristic["promotable"] is False
    assert heuristic["proof_basis"] == "signal_only"


def test_cpe_part_is_part_of_exact_identity():
    records = [{
        "cve": "CVE-2026-0003",
        "cpe": "cpe:2.3:o:acme:controller:*:*:*:*:*:*:*:*",
        "version_end_excluding": "2.0",
    }]
    # Same vendor/product/version but an application CPE must never match an OS advisory.
    assert device_advisories.match_advisories(
        records,
        cpe="cpe:2.3:a:acme:controller:1.0:*:*:*:*:*:*:*",
        product=None,
        version="1.0",
    ) == []


def test_escaped_cpe_components_match_but_identity_wildcards_do_not_promote():
    escaped = [{
        "cve": "CVE-2026-0004",
        "cpe": r"cpe:2.3:a:acme:smart\:tv:*:*:*:*:*:*:*:*",
        "version_end_including": "3.0",
    }]
    matches = device_advisories.match_advisories(
        escaped,
        cpe=r"cpe:2.3:a:acme:smart\:tv:2.0:*:*:*:*:*:*:*",
        product=None,
        version="2.0",
        identity_evidence_tier="signed_firmware_manifest",
    )
    assert matches[0]["promotable"] is True

    wildcard_product = [{
        "cve": "CVE-2026-0005",
        "cpe": "cpe:2.3:a:acme:*:*:*:*:*:*:*:*:*",
        "version_end_including": "3.0",
    }]
    assert device_advisories.match_advisories(
        wildcard_product,
        cpe="cpe:2.3:a:acme:smart_tv:2.0:*:*:*:*:*:*:*",
        product=None,
        version="2.0",
    ) == []


def test_cpe_22_and_exact_version_from_advisory_cpe_are_supported():
    matches = device_advisories.match_advisories([{
        "cve": "CVE-2026-0006",
        "cpe": "cpe:/a:acme:smart%3Atv:2.0",
    }], cpe="cpe:/a:acme:smart%3Atv:2.0", product=None, version=None,
       identity_evidence_tier="vendor_attested_inventory")
    assert matches[0]["promotable"] is True
    assert matches[0]["version_range"] == {"version": "2.0"}


def test_unconstrained_wildcard_version_is_signal_only():
    matches = device_advisories.match_advisories([{
        "cve": "CVE-2026-0007",
        "cpe": "cpe:2.3:a:acme:smart_tv:*:*:*:*:*:*:*:*",
    }], cpe="cpe:2.3:a:acme:smart_tv:2.0:*:*:*:*:*:*:*", product=None, version=None)
    assert matches[0]["promotable"] is False
    assert matches[0]["match_type"] == "exact_cpe_version_unknown"


def test_embedded_version_comparison_handles_numeric_segments():
    assert device_advisories.compare_versions("2.10.0", "2.9.9") > 0
    assert device_advisories.compare_versions("1.0", "1.0.0") == 0


def test_snapshot_loader_requires_pinned_digest_and_rejects_mismatch(tmp_path):
    path = tmp_path / "device-advisories.json"
    path.write_text(json.dumps({"generated_at": "2026-08-16T00:00:00Z", "advisories": [{"cve": "CVE-1"}]}))
    digest = hashlib.sha256(path.read_bytes()).hexdigest()

    loaded = device_advisories.load_verified_snapshot(path, digest)
    assert loaded["status"] == "available"
    assert loaded["snapshot_sha256"] == digest
    assert loaded["record_count"] == 1
    assert device_advisories.load_verified_snapshot(path, "0" * 64)["status"] == "integrity_mismatch"
    assert device_advisories.load_verified_snapshot(path, "")["status"] == "untrusted_snapshot"


def test_default_install_uses_the_hash_pinned_bundled_snapshot():
    loaded = device_advisories.load_verified_snapshot(None, None)
    assert loaded["status"] == "available"
    assert loaded["snapshot_sha256"] == device_advisories.BUNDLED_SNAPSHOT_SHA256
    # 2.10: the network and web services the scanner fingerprints, not only embedded products.
    assert loaded["record_count"] >= 10_000
    assert all(re.fullmatch(r"CVE-\d{4}-\d{4,}", item.get("cve", "")) for item in loaded["advisories"])
    # Snapshot v2 keeps titles once per CVE; the loader attaches them to every record.
    assert all(item.get("title") for item in loaded["advisories"])
    products = {item.get("product") for item in loaded["advisories"]}
    assert {"openssh", "http_server", "nginx", "tomcat", "mysql", "openssl"} <= products


def test_bundled_snapshot_hash_and_release_image_defaults_cannot_drift():
    with open(device_advisories.BUNDLED_SNAPSHOT_PATH, "rb") as handle:
        actual = hashlib.sha256(handle.read()).hexdigest()
    assert actual == device_advisories.BUNDLED_SNAPSHOT_SHA256
    dockerfile_path = os.path.join(os.path.dirname(__file__), "..", "scanner", "Dockerfile")
    dockerfile = open(dockerfile_path, encoding="utf-8").read()
    # The image sets no pin: setting one is the operator's freeze, so a bundle cannot override it.
    assert "ENV DEVICE_INTEL_DB_PATH" not in dockerfile
    assert "ENV DEVICE_INTEL_DB_SHA256" not in dockerfile


def test_bundled_snapshot_loads_through_the_real_loader_with_a_real_dataset():
    loaded = device_advisories.load_verified_snapshot(None, None)
    assert loaded["status"] == "available"
    assert loaded["record_count"] >= 15
    products = {str(item.get("product") or "").lower() for item in loaded["advisories"]}
    assert len(products) >= 8
    assert all(str(item.get("cve") or "").startswith("CVE-") for item in loaded["advisories"])


def test_every_bundled_advisory_is_version_bounded_and_promotable():
    loaded = device_advisories.load_verified_snapshot(None, None)
    assert loaded["status"] == "available"
    for record in loaded["advisories"]:
        assert record.get("versions") or any(
            record.get(key) not in (None, "", "*", "-") for key in BOUNDED_KEYS
        ), record
        promoted = False
        for version in _probe_versions(record):
            components = str(record.get("cpe") or "").split(":")
            if len(components) >= 6:
                components[5] = version
            matches = device_advisories.match_advisories(
                [record], cpe=":".join(components), product=None, version=version,
                identity_evidence_tier="authenticated_firmware_inventory",
                vendor_ranges=record.get("range_source") == "cna",
            )
            if matches and matches[0]["promotable"]:
                promoted = True
                break
        assert promoted, f"{record.get('cve')} never promotes for an in-range version"


def test_identity_evidence_tier_never_upgrades_unrecognized_or_banner_metadata():
    assert device_advisories.identity_evidence_tier({
        "cpe": "cpe:2.3:a:acme:tv:1.0:*:*:*:*:*:*:*",
        "confidence": "confirmed",
    }) == {"tier": "network_service_fingerprint", "authoritative": False}
    assert device_advisories.identity_evidence_tier({
        "metadata_json": {"identity_evidence_tier": "made_up_super_confident"},
    })["authoritative"] is False
    assert device_advisories.identity_evidence_tier({
        "identity_evidence_tier": "authenticated_package_inventory",
    }) == {"tier": "authenticated_package_inventory", "authoritative": True}


def test_generator_verify_mode_accepts_the_bundled_snapshot():
    result = subprocess.run(
        [sys.executable, GENERATOR_PATH, "--verify", device_advisories.BUNDLED_SNAPSHOT_PATH],
        capture_output=True, text=True, cwd=REPO_ROOT,
    )
    assert result.returncode == 0, result.stderr
    assert "self-check:" in result.stdout


def test_generator_offline_mode_emits_a_loadable_curated_snapshot(tmp_path):
    output = tmp_path / "device_advisories.json"
    result = subprocess.run(
        [sys.executable, GENERATOR_PATH, "--offline", "--output", str(output), "--self-check"],
        capture_output=True, text=True, cwd=REPO_ROOT,
    )
    assert result.returncode == 0, result.stderr
    snapshot = json.loads(output.read_text(encoding="utf-8"))
    assert snapshot["schema_version"] == "shakerscan-device-advisories/v2"
    assert len(snapshot["advisories"]) >= 5
    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    loaded = device_advisories.load_verified_snapshot(str(output), digest)
    assert loaded["status"] == "available"
    assert loaded["record_count"] == len(snapshot["advisories"])


def test_generator_rejects_non_vulnerable_and_conditional_nvd_cpes():
    generator = runpy.run_path(GENERATOR_PATH)
    iter_matches = generator["iter_cpe_matches"]
    vulnerable_match = {
        "vulnerable": True,
        "criteria": "cpe:2.3:a:acme:tv_admin:1.0:*:*:*:*:*:*:*",
    }
    context_match = {
        "vulnerable": False,
        "criteria": "cpe:2.3:o:acme:tv_os:1.0:*:*:*:*:*:*:*",
    }

    explicit_false = {"configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [context_match]}]}]}
    assert list(iter_matches(explicit_false)) == []

    conditional = {
        "configurations": [{
            "nodes": [{"operator": "AND", "cpeMatch": [vulnerable_match, context_match]}]
        }]
    }
    assert list(iter_matches(conditional)) == []

    unconditional = {"configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [vulnerable_match]}]}]}
    assert list(iter_matches(unconditional)) == [(vulnerable_match["criteria"], vulnerable_match)]


def test_upstream_package_version_strips_epoch_and_revision():
    assert device_advisories.upstream_package_version("1:8.9p1-3ubuntu0.4") == "8.9p1"
    assert device_advisories.upstream_package_version("3.0.11-r0") == "3.0.11"
    assert device_advisories.upstream_package_version("2020.81-1") == "2020.81"
    assert device_advisories.upstream_package_version("") == ""


def test_parse_authenticated_package_inventory_tiers_curated_vs_unmapped():
    host_review = {"status": "ok", "bundles": [{
        "bundle": "software_packages",
        "stdout": (
            "openssl 1.0.1f\n"        # curated -> cpe
            "dropbear - 2016.74\n"    # opkg format, curated -> cpe
            "systemd 252-1\n"         # unmapped -> product only
            "openssl 1.0.1f\n"        # duplicate -> deduped
            "\n"
            "garbage-line-without-version\n"
        ),
    }]}
    records = device_advisories.parse_authenticated_package_inventory(host_review)
    by_pkg = {r["package"]: r for r in records}
    assert set(by_pkg) == {"openssl", "dropbear", "systemd"}
    assert all(r["identity_evidence_tier"] == "authenticated_package_inventory" for r in records)
    assert by_pkg["openssl"]["cpe"].startswith("cpe:2.3:a:openssl:openssl:1.0.1f")
    assert by_pkg["openssl"]["curated_identity"] is True
    assert by_pkg["dropbear"]["version"] == "2016.74" and by_pkg["dropbear"]["cpe"]
    assert by_pkg["systemd"]["cpe"] == "" and by_pkg["systemd"]["curated_identity"] is False


def test_parse_authenticated_package_inventory_ignores_rejected_or_missing_bundle():
    assert device_advisories.parse_authenticated_package_inventory(
        {"status": "rejected", "bundles": []}
    ) == []
    assert device_advisories.parse_authenticated_package_inventory({"bundles": []}) == []
    assert device_advisories.parse_authenticated_package_inventory(None) == []


def test_authenticated_tier_promotes_only_with_curated_cpe():
    records = [{
        "cve": "CVE-2014-0160", "product": "openssl",
        "cpe": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
        "version_end_excluding": "1.0.1g",
    }]
    # Curated CPE + authenticated tier -> promotable.
    curated = device_advisories.match_advisories(
        records, cpe="cpe:2.3:a:openssl:openssl:1.0.1f:*:*:*:*:*:*:*",
        product="openssl", version="1.0.1f",
        identity_evidence_tier="authenticated_package_inventory",
    )
    assert curated and curated[0]["promotable"] is True
    # Same authenticated tier but product-name only (no cpe) -> never promotable.
    heuristic = device_advisories.match_advisories(
        records, cpe=None, product="openssl", version="1.0.1f",
        identity_evidence_tier="authenticated_package_inventory",
    )
    assert all(m["promotable"] is False for m in heuristic)


def test_a_grouped_versions_record_matches_exactly_its_listed_versions():
    record = {"cve": "CVE-2024-1000", "cpe": "cpe:2.3:a:oracle:mysql:*:*:*:*:*:*:*:*",
              "product": "mysql", "versions": ["5.7.10", "5.7.11"], "severity": "high"}
    query = "cpe:2.3:a:oracle:mysql:{}:*:*:*:*:*:*:*"
    listed = device_advisories.match_advisories([record], cpe=query.format("5.7.11"), product=None,
                                                version="5.7.11")
    assert listed and listed[0]["version_evaluation"] == "affected"
    assert listed[0]["match_type"] == "exact_cpe_version_range"
    assert device_advisories.match_advisories([record], cpe=query.format("5.7.12"), product=None,
                                              version="5.7.12") == []


def test_the_loader_attaches_titles_and_reloads_only_a_changed_file(tmp_path):
    path = tmp_path / "snapshot.json"

    def write(title):
        raw = json.dumps({"schema_version": "shakerscan-device-advisories/v2",
                          "titles": {"CVE-2024-1000": title},
                          "advisories": [{"cve": "CVE-2024-1000", "product": "x", "version": "1.0"}]}).encode()
        path.write_bytes(raw)
        return hashlib.sha256(raw).hexdigest()

    first = write("First title")
    loaded = device_advisories.load_verified_snapshot(str(path), first)
    assert loaded["advisories"][0]["title"] == "First title"
    again = device_advisories.load_verified_snapshot(str(path), first)
    # Cached: the parsed records are shared, not re-read and re-parsed; each caller gets its own
    # labelled top-level dict so concurrent source/bundle labels cannot race.
    assert again["advisories"] is loaded["advisories"]
    assert again is not loaded
    second = write("Second, longer title")
    reloaded = device_advisories.load_verified_snapshot(str(path), second)
    assert reloaded["advisories"][0]["title"] == "Second, longer title"
    # The old digest no longer matches the changed file: never served from the cache.
    assert device_advisories.load_verified_snapshot(str(path), first)["status"] == "integrity_mismatch"


def test_the_generator_drops_empty_ranges_and_groups_exact_versions():
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "generate_device_advisories",
        os.path.join(os.path.dirname(__file__), "..", "scripts", "generate_device_advisories.py"),
    )
    generator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generator)
    snapshot = generator.normalize_snapshot({"schema_version": generator.SCHEMA_VERSION, "advisories": [
        {"cve": "CVE-1", "title": "a", "cpe": "cpe:2.3:a:v:p:1.0:*:*:*:*:*:*:*", "product": "p", "version": "1.0"},
        {"cve": "CVE-1", "title": "a", "cpe": "cpe:2.3:a:v:p:1.1:*:*:*:*:*:*:*", "product": "p", "version": "1.1"},
        {"cve": "CVE-2", "title": "b", "cpe": "cpe:2.3:a:v:p:*:*:*:*:*:*:*:*", "product": "p",
         "version_start_including": "1.5", "version_end_excluding": "1.5.0"},
        {"cve": "CVE-3", "title": "c", "cpe": "cpe:2.3:a:v:p:*:*:*:*:*:*:*:*", "product": "p",
         "version_end_excluding": "2.0", "reference": "https://nvd.nist.gov/vuln/detail/CVE-3"},
    ]})
    rows = snapshot["advisories"]
    assert snapshot["titles"] == {"CVE-1": "a", "CVE-3": "c"}
    assert [row["cve"] for row in rows] == ["CVE-3", "CVE-1"]
    assert rows[1]["versions"] == ["1.0", "1.1"] and rows[1]["cpe"] == "cpe:2.3:a:v:p:*:*:*:*:*:*:*:*"
    assert all("title" not in row and "reference" not in row for row in rows)


def test_a_title_whose_record_names_no_product_drops_the_undefined_sentence():
    # CVE-2026-44186 in the bundled snapshot: the record's generated sentence printed "undefined"
    # for the product, and the stored title was cut inside it.
    title = ("Loop with Unreachable Exit Condition ('Infinite Loop') vulnerability in the mod_proxy_ftp "
             "module in Apache HTTP Server.\n\nThis issue affects undefined: fr")
    matches = device_advisories.match_advisories([
        {"cve": "CVE-2026-44186", "title": title, "severity": "high",
         "cpe": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", "version_end_excluding": "2.4.67"},
    ], cpe="cpe:2.3:a:apache:http_server:2.4.10:*:*:*:*:*:*:*", product=None, version="2.4.10")
    assert matches[0]["title"] == (
        "Loop with Unreachable Exit Condition ('Infinite Loop') vulnerability in the mod_proxy_ftp "
        "module in Apache HTTP Server.")
    assert "undefined" not in matches[0]["title"]
    # Other uses of the word are the advisory's own text and stay.
    assert device_advisories.readable_advisory_title("may cause undefined behavior") == "may cause undefined behavior"
    # A title that was only the broken sentence falls back to the advisory id.
    assert device_advisories.readable_advisory_title("This issue affects undefined: from 1 before 2", "CVE-1") == "CVE-1"
