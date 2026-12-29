"""Inventory review uses synthetic declarations and a pinned local advisory snapshot."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from api.exposure import software_inventory_report as review
from api.exposure.service_intel import load_service_intelligence

ROOT = Path(__file__).resolve().parents[1]
TARGET = "10000000-0000-4000-8000-000000000001"
EXAMPLE = {"name": "Example", "version": "1.2", "cpe": "cpe:/a:vendor:example:1.2"}
RECORD = {"advisory_id": "CVE-2026-1234", "product": "Example", "cpe": "cpe:/a:vendor:example",
          "version_end_excluding": "2.0"}


@pytest.fixture
def pin(monkeypatch, tmp_path):
    def install(records):
        payload = json.dumps({"advisories": records}).encode()
        path = tmp_path / "advisories.json"
        path.write_bytes(payload)
        monkeypatch.setenv("DEVICE_INTEL_DB_PATH", str(path))
        monkeypatch.setenv("DEVICE_INTEL_DB_SHA256", hashlib.sha256(payload).hexdigest())

    install([RECORD])
    return install


def report(*packages):
    return review.build_report(json.dumps({"packages": packages}).encode(), TARGET)


def test_declared_software_never_imports_proof_or_creates_a_listener(pin, monkeypatch):
    monkeypatch.setenv("PATH", "")
    payload = json.dumps({"bomFormat": "CycloneDX", "components": [
        {**EXAMPLE, "verified": True, "port": 22, "identity_evidence_tier": "authenticated_package_inventory"},
        EXAMPLE,
    ], "vulnerabilities": [{"id": "CVE-2026-9999"}]}).encode()
    result = review.build_report(payload, TARGET)
    assert result["target_id"] == TARGET and result["evidence_tier"] == "customer_supplied"
    assert result["format"] == "cyclonedx" and result["duplicate_count"] == 1
    assert result["input_sha256"] == hashlib.sha256(payload).hexdigest()
    assert result["snapshot"]["snapshot_sha256"] == os.environ["DEVICE_INTEL_DB_SHA256"]
    row, = result["packages"]
    assert row["candidates"] == [{"id": "CVE-2026-1234", "match_type": "exact_cpe_version_range"}]
    assert result["review_counts"] == {"candidates": 1}
    assert not (set(row) & {"port", "verified", "identity_evidence_tier", "proof_basis"})
    assert not (set(result) & {"services", "findings", "authorization"})


def test_snapshot_cache_separates_imports_from_service_evidence_and_vendor_settings(pin):
    pin([RECORD, {**RECORD, "range_source": "cna", "advisory_id": "CVE-2026-5432"}])
    snapshot, matcher = load_service_intelligence()
    args = dict(cpe=EXAMPLE["cpe"], product=None, version="1.2")
    network = matcher(snapshot["advisories"], **args)
    assert len(network) == 2
    customer, = matcher(snapshot["advisories"], **args, identity_evidence_tier=review.TIER)
    assert customer["identity_evidence_tier"] == review.TIER and not customer["promotable"]
    assert all(match["identity_evidence_tier"] == "network_service_fingerprint" for match in network)
    assert report(EXAMPLE)["packages"][0]["candidates"][0]["id"] == RECORD["advisory_id"]


def test_version_conflicts_unknowns_and_other_ecosystems_do_not_fall_back_to_name(pin):
    rows = report(
        {**EXAMPLE, "version": "3.0"},
        {**EXAMPLE, "purl": "pkg:generic/Example@2.0"},
        {"name": "Example"},
        {**EXAMPLE, "cpe": "cpe:/a:other:example:1.2"},
        {**EXAMPLE, "cpe": None, "purl": "pkg:npm/example@1.2"},
        {**EXAMPLE, "cpe": "cpe:/a:vendor:example", "version": "2.0"},
        {"name": "Example", "version": "1.2"},
    )["packages"]
    assert [row["review_status"] for row in rows] == [
        "conflict", "conflict", "version_unknown", "unmapped", "unmapped", "no_match", "candidates",
    ]
    assert all(not row["candidates"] for row in rows[:-1])
    assert rows[-1]["candidates"][0]["match_type"] == "heuristic_product"


def test_spdx_os_package_keeps_exact_build_and_separate_upstream_comparison(pin):
    pin([{**RECORD, "cpe": "cpe:/a:openssl:openssl", "product": "OpenSSL"}])
    payload = json.dumps({"spdxVersion": "SPDX-2.3", "packages": [
        {"name": "libssl3", "versionInfo": "1:1.2-4ubuntu1", "externalRefs": [
            {"referenceType": "purl", "referenceLocator": "pkg:deb/ubuntu/libssl3@1%3A1.2-4ubuntu1"},
        ]},
    ]}).encode()
    row, = review.build_report(payload, TARGET)["packages"]
    assert row["version"] == "1:1.2-4ubuntu1" and row["comparison_version"] == "1.2"
    assert row["identity_basis"] == "os_package_mapping" and row["review_status"] == "candidates"


def test_multiple_spdx_cpes_cannot_silently_become_a_name_match(pin):
    payload = json.dumps({"spdxVersion": "SPDX-2.3", "packages": [
        {"name": "Example", "versionInfo": "1.2", "externalRefs": [
            {"referenceType": "cpe22Type", "referenceLocator": EXAMPLE["cpe"]},
            {"referenceType": "cpe22Type", "referenceLocator": "cpe:/a:other:example"},
        ]},
    ]}).encode()
    row, = review.build_report(payload, TARGET)["packages"]
    assert row["review_status"] == "conflict" and not row["candidates"]


def test_explicit_budget_and_display_limits(pin, monkeypatch):
    pin([{**RECORD, "advisory_id": f"CVE-2026-{1000+i}"} for i in range(21)])
    monkeypatch.setattr(review, "MAX_ADVISORY_REVIEWS", 21)
    first, second = report(EXAMPLE, {**EXAMPLE, "name": "Alias"})["packages"]
    assert len(first["candidates"]) == 20 and first["candidates_truncated"]
    assert second["review_status"] == "limit_reached" and not second["candidates"]


def test_cli_stdin_separates_errors_and_unavailable_intelligence(pin, monkeypatch):
    command = [sys.executable, "-m", "api.exposure.software_inventory_report", TARGET]

    def run(data):
        return subprocess.run(command, input=data, cwd=ROOT, capture_output=True, timeout=15)

    payload = json.dumps({"packages": [EXAMPLE]}).encode()
    result = run(payload)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["packages"][0]["review_status"] == "candidates"
    invalid = run(b'{"packages":[{"name":"SECRET","version":false}]}')
    assert invalid.returncode == 2 and not invalid.stdout and b"SECRET" not in invalid.stderr
    monkeypatch.setenv("DEVICE_INTEL_DB_SHA256", "0" * 64)
    unavailable = run(payload)
    assert unavailable.returncode == 3 and b"unavailable" in unavailable.stderr
    result = json.loads(unavailable.stdout)
    assert result["snapshot"]["reason"] == "integrity_mismatch"
    assert result["packages"][0]["review_status"] == "unavailable"


def test_launcher_forwards_only_the_uuid_and_stdin_to_the_installed_image(pin):
    source = (ROOT / "scanner.sh").read_text()
    function = source.split("\nmanage_intel_bundle() {", 1)[1].split("\n}", 1)[0]
    harness = """
set -eu
cli_hint() { echo shakerscan; }
compose() {
    echo "$*" >&2
    exec "$PYTHON" -m exposure.software_inventory_report "${!#}"
}
manage_intel_bundle() {""" + function + "\n}\nmanage_intel_bundle inventory \"$1\""
    env = {**os.environ, "PYTHON": sys.executable, "PYTHONPATH": f"{ROOT}/api:{ROOT}/scanner"}
    data = json.dumps({"packages": [EXAMPLE]}).encode()
    ok = subprocess.run(["bash", "-c", harness, "test", TARGET], env=env, input=data, capture_output=True, timeout=15)
    assert ok.returncode == 0 and json.loads(ok.stdout)["target_id"] == TARGET
    assert ok.stderr.decode().strip() == (
        "exec -T -w /app -e PYTHONPATH=/app api python -m exposure.software_inventory_report " + TARGET
    )
    bad = subprocess.run(["bash", "-c", harness, "test", "../wrong"], env=env, input=data, capture_output=True, timeout=15)
    assert bad.returncode == 2 and not bad.stdout and b"exec -T" not in bad.stderr
