"""Bounded, offline projection of untrusted software declarations. No proof or raw SBOM data."""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import unquote

MAX_BYTES = 2 * 1024 * 1024
MAX_PACKAGES = 2_000
MAX_DEPTH = 32


class InventoryError(ValueError):
    """Safe to show to the uploader. Never include document values in errors."""


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise InventoryError("Duplicate JSON keys are not allowed.")
    return obj


def _invalid_constant(_):
    raise InventoryError("Invalid JSON number.")


def _check_depth(value, depth=0):
    if isinstance(value, (dict, list)):
        if depth >= MAX_DEPTH:
            raise InventoryError("Inventory nesting exceeds 32 levels.")
        for child in value.values() if isinstance(value, dict) else value:
            _check_depth(child, depth + 1)


def _object(value):
    if not isinstance(value, dict):
        raise InventoryError("Expected an inventory object.")
    return value


def _array(value):
    if not isinstance(value, list):
        raise InventoryError("Expected an inventory array.")
    return value


def _label(value, limit=256):
    if value is None or value == "":
        return None
    if not isinstance(value, str) or len(value) > limit or not value.isprintable():
        raise InventoryError("Invalid or oversized package field.")
    return value.strip() or None


def _purl(value):
    """Only retain package identifiers with simple, non-credential qualifiers."""
    value = _label(value, 512)
    if not value:
        return None
    invalid = InventoryError("Invalid or unsupported package URL.")
    if re.search(r"%(?![0-9a-fA-F]{2})", value):
        raise invalid
    try:
        decoded = unquote(value, errors="strict")
    except UnicodeError:
        raise invalid from None
    base, fragment, subpath = decoded.partition("#")
    base, query, qualifiers = base.partition("?")
    kind, _, path = base.partition("/")
    if not re.fullmatch(r"pkg:[a-z][a-z0-9.+-]*", kind):
        raise invalid
    if kind == "pkg:npm" and path.startswith("@") and "/" in path:
        path = path[1:]
    name, separator, version = path.partition("@")
    for segment in name.split("/") + (subpath.split("/") if fragment else []):
        if segment in (".", "..") or not re.fullmatch(r"[A-Za-z0-9._+~-]+", segment):
            raise invalid
    if separator and not re.fullmatch(r"[A-Za-z0-9._+:~-]+", version):
        raise invalid
    if query:
        seen = set()
        for pair in qualifiers.split("&"):
            key, _, val = pair.partition("=")
            if (key in seen or key not in {"arch", "os", "distro", "platform", "goarch", "goos",
                                           "classifier", "extension", "type", "checksum"}
                    or not re.fullmatch(r"[A-Za-z0-9._+:~-]+", val)):
                raise invalid
            seen.add(key)
    return value


def _cpe(value):
    value = _label(value, 512)
    if not value:
        return None
    if not unquote(value).isprintable():
        raise InventoryError("Invalid package CPE.")
    # Formatted names can contain an escaped colon. URI bindings may omit trailing fields.
    if not (re.fullmatch(r"cpe:2\.3:[aho](?::(?:[^:\s\\]|\\\S)+){10}", value)
            or re.fullmatch(r"cpe:/[aho]:[^:\s]+:[^:\s]+(?::[^:\s]*){0,4}", value)):
        raise InventoryError("Invalid package CPE.")
    return value


def _spdx_fields(row):
    version = _label(row.get("versionInfo"), 128)
    vendor = _label(row.get("supplier"))
    if vendor:
        vendor = re.sub(r"^(?:Organization|Person):\s*", "", vendor).split(" (", 1)[0]
    purls, cpes = set(), set()
    for reference in _array(row.get("externalRefs", [])):
        kind = _object(reference).get("referenceType")
        if kind == "purl":
            purls.add(_purl(reference.get("referenceLocator")))
        elif kind in ("cpe22Type", "cpe23Type"):
            cpes.add(_cpe(reference.get("referenceLocator")))
    if None in purls or None in cpes or len(purls) > 1:
        raise InventoryError("Missing or ambiguous package reference.")
    # A package can have multiple candidate CPE aliases. Never pick one arbitrarily.
    unavailable = {"NOASSERTION", "NONE"}
    return (None if version in unavailable else version, None if vendor in unavailable else vendor or None,
            next(iter(purls), None), next(iter(cpes)) if len(cpes) == 1 else None, len(cpes) > 1)


def _components(rows):
    for row in _array(rows):
        yield _object(row)
        yield from _components(row.get("components", []))


def _rows(doc):
    if "bomFormat" in doc:
        if doc["bomFormat"] != "CycloneDX" or "spdxVersion" in doc or "packages" in doc:
            raise InventoryError("Unsupported or ambiguous inventory format.")
        metadata = _object(doc.get("metadata", {}))
        roots = [metadata["component"]] if "component" in metadata else []
        return "cyclonedx", _components(roots + _array(doc.get("components", [])))
    if "spdxVersion" in doc:
        version = doc["spdxVersion"]
        if not isinstance(version, str) or not re.fullmatch(r"SPDX-2\.[0-9]+", version):
            raise InventoryError("Expected SPDX 2 JSON.")
        return "spdx", _array(doc.get("packages"))
    return "native", _array(doc.get("packages"))


def parse_inventory(payload: bytes) -> dict[str, Any]:
    """Return only declared package fields. Count all entries before exact deduplication."""
    if not isinstance(payload, bytes) or len(payload) > MAX_BYTES:
        raise InventoryError("Expected a JSON document of at most 2 MiB.")
    try:
        doc = json.loads(payload.decode("utf-8-sig"), object_pairs_hook=_unique,
                         parse_constant=_invalid_constant)
    except InventoryError:
        raise
    except (ValueError, RecursionError):
        raise InventoryError("Expected valid UTF-8 inventory JSON.") from None
    _check_depth(doc)
    kind, rows = _rows(_object(doc))
    packages = []
    seen = set()
    duplicates = 0
    for count, row in enumerate(rows, 1):
        if count > MAX_PACKAGES:
            raise InventoryError("Inventory exceeds 2,000 packages.")
        name = _label(_object(row).get("name"))
        if not name:
            raise InventoryError("Every package needs a name.")
        ambiguous = False
        if kind == "spdx":
            version, vendor, purl, cpe, ambiguous = _spdx_fields(row)
        else:
            vendor = row.get("vendor")
            if kind == "cyclonedx":
                vendor = (_object(row.get("manufacturer", {})).get("name") or row.get("publisher")
                          or _object(row.get("supplier", {})).get("name"))
            version, vendor = _label(row.get("version"), 128), _label(vendor)
            purl, cpe = _purl(row.get("purl")), _cpe(row.get("cpe"))
        key = (name, version, vendor, purl, cpe, ambiguous)
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        package = dict(name=name, version=version, vendor=vendor, purl=purl, cpe=cpe)
        if ambiguous:
            package["ambiguous_cpe"] = True
        packages.append(package)
    if not packages:
        raise InventoryError("Inventory contains no packages.")
    return {"format": kind, "packages": packages, "duplicate_count": duplicates}
