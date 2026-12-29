"""Software declarations are data only. Fixtures never perform network requests."""
import json

import pytest

from api.exposure.software_inventory import InventoryError, MAX_BYTES, MAX_PACKAGES, parse_inventory


def parse(doc):
    return parse_inventory(json.dumps(doc).encode())


def test_cyclonedx_root_and_nested_packages_project_only_declared_fields():
    dependency = {"name": "helper", "version": "1.2.0", "purl": "pkg:npm/%40org/helper@1.2.0",
                  "supplier": {"name": "Example", "email": "private@example.test"},
                  "verified": True, "properties": [{"name": "token", "value": "SECRET"}]}
    result = parse({
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"component": {"name": "Root", "components": [dependency]}},
        "components": [dependency, {**dependency, "version": "1.3.0", "purl": None}],
        "vulnerabilities": [{"id": "untrusted"}],
    })
    assert result == {
        "format": "cyclonedx", "duplicate_count": 1,
        "packages": [
            dict(name="Root", version=None, vendor=None, purl=None, cpe=None),
            dict(name="helper", version="1.2.0", vendor="Example", purl=dependency["purl"], cpe=None),
            dict(name="helper", version="1.3.0", vendor="Example", purl=None, cpe=None),
        ],
    }


def test_spdx_external_references_and_missing_information():
    cpe = "cpe:2.3:a:vendor:tool:5.0:*:*:*:*:*:*:*"
    purl = "pkg:deb/debian/tool@1%3A5.0-2?arch=amd64&distro=debian-12"
    refs = [{"referenceType": "purl", "referenceLocator": purl},
            {"referenceType": "cpe23Type", "referenceLocator": cpe}]
    result = parse({"spdxVersion": "SPDX-2.3", "packages": [
        {"name": "tool", "versionInfo": "1:5.0-2", "supplier": "Organization: Vendor (contact@example.test)",
         "externalRefs": refs},
        {"name": "other", "supplier": "NOASSERTION", "versionInfo": "NONE"},
        {"name": "aliases", "externalRefs": refs + [
            {"referenceType": "cpe22Type", "referenceLocator": "cpe:/a:vendor:alias:5.0"}]},
    ]})
    assert result["format"] == "spdx"
    first, unknown, aliases = result["packages"]
    assert first == dict(name="tool", version="1:5.0-2", vendor="Vendor", purl=purl, cpe=cpe)
    assert unknown == dict(name="other", version=None, vendor=None, purl=None, cpe=None)
    assert aliases["cpe"] is None and aliases["ambiguous_cpe"] is True


def test_native_packages_keep_vendor_and_build_and_never_import_proof():
    package = dict(name="Example", version="2.1-3ubuntu0.4", vendor="Acme",
                   purl="pkg:generic/Example", cpe="cpe:/a:acme:example:2.1")
    result = parse({"packages": [{**package, "provenance": "signed", "verified": True},
                                 package, {**package, "vendor": "Other"}]})
    assert result == {"format": "native", "packages": [package, {**package, "vendor": "Other"}],
                      "duplicate_count": 1}


@pytest.mark.parametrize("payload", [
    b"", b"\xff", b"[]", b'{"packages":[{"name":"a","name":"b"}]}',
    b'{"packages":[{"name":"a"}],"ignored":NaN}', b"[" * 5000 + b"]" * 5000,
    b'{"packages":[{"name":"a"}],"ignored":' + b"[" * 34 + b"]" * 34 + b"}",
])
def test_invalid_json_input_raises_a_public_error(payload):
    with pytest.raises(InventoryError):
        parse_inventory(payload)


@pytest.mark.parametrize("doc", [
    {"packages": []}, {"packages": {"name": "no array"}}, {"packages": [1]},
    {"spdxVersion": "SPDX-3.0", "packages": [{"name": "a"}]},
    {"bomFormat": "CycloneDX", "packages": [{"name": "a"}]},
    {"bomFormat": "CycloneDX", "components": [{"name": "a", "components": [None]}]},
    {"spdxVersion": "SPDX-2.2", "packages": [{"name": "a", "externalRefs": [{"referenceType": "purl"}]}]},
])
def test_invalid_document_shapes_are_rejected(doc):
    with pytest.raises(InventoryError):
        parse(doc)


@pytest.mark.parametrize("field", [
    {"name": "   "}, {"name": "ab\u202ecd"}, {"name": "\ud800"}, {"name": "x" * 257},
    {"version": 123}, {"version": "1.2\u0000"}, {"vendor": ["injected"]},
    {"cpe": "cpe:2.3:a:short"}, {"cpe": "cpe:/a:vendor:product:1%0a2"}, {"purl": "https://example.test"},
    {"purl": "pkg:npm/no-version@"}, {"purl": "pkg:generic/%XY"},
    {"purl": "pkg:generic/SECRET:password@example.test/name"},
    {"purl": "pkg:npm/demo?access_token=SECRET"}, {"purl": "pkg:generic/demo?%74oken=SECRET"},
    {"purl": "pkg:generic/demo?arch=amd64%0ASECRET"},
])
def test_bad_fields_fail_the_entire_document_without_echoing_input(field):
    with pytest.raises(InventoryError) as exc:
        parse({"packages": [{"name": "valid"}, {"name": "SECRET", **field}]})
    assert "SECRET" not in str(exc.value)


def test_limits_include_ignored_fields_and_duplicate_packages():
    raw = b'{"packages":[{"name":"a"}]}'.ljust(MAX_BYTES)
    assert parse_inventory(raw)["packages"][0]["name"] == "a"
    with pytest.raises(InventoryError):
        parse_inventory(raw + b" ")
    repeated = [{"name": "a"}] * MAX_PACKAGES
    assert parse({"packages": repeated})["duplicate_count"] == MAX_PACKAGES - 1
    with pytest.raises(InventoryError):
        parse({"bomFormat": "CycloneDX", "metadata": {"component": {"name": "a"}},
               "components": repeated})
