"""Review a customer-supplied software inventory against the local, pinned snapshot.

The target UUID is a label supplied by the operator. Nothing here looks up a target,
updates its observations, grants scope or treats a declaration as installed software.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import re
import sys
from urllib.parse import unquote
import uuid

try:
    from scanner_tools import device_advisories
except ModuleNotFoundError:  # source checkout
    from scanner.scanner_tools import device_advisories

from .service_intel import CVE_ID, load_service_intelligence, snapshot_summary
from .software_inventory import InventoryError, MAX_BYTES, parse_inventory

SCHEMA = "shakerscan-software-inventory/v1"
TIER = "customer_supplied"
MAX_CANDIDATES = 20
# Bound repeated comparisons of many different versions of one high-volume product.
MAX_ADVISORY_REVIEWS = 100_000


def _identity(package):
    """Keep the exact declaration. Derive a separate comparison key only when unambiguous."""
    purl = unquote(package["purl"] or "")
    distro = purl.startswith(("pkg:deb/", "pkg:apk/", "pkg:rpm/"))
    leaf = re.split(r"[?#]", purl, 1)[0].rsplit("/", 1)[-1]
    purl_name, _, purl_version = leaf.partition("@")
    version = package["version"] or purl_version
    if version and version.upper() in {"UNKNOWN", "NOASSERTION", "NONE", "*", "-"}:
        version = ""
    if distro:
        version = device_advisories.upstream_package_version(version)
    cpe = package["cpe"]
    basis = "declared_cpe" if cpe else "product_name"
    # Only use OS package aliases in their intended context. A similarly named
    # package on another registry does not identify the same upstream product.
    if distro and not cpe:
        mapped = device_advisories.PACKAGE_CPE_IDENTITY.get(purl_name.lower())
        if mapped:
            cpe = f"cpe:/a:{mapped[0]}:{mapped[1]}"
            basis = "os_package_mapping"
    identity = device_advisories._cpe_identity(cpe)
    explicit = identity[3].value if identity else ""
    conflict = (
        package.get("ambiguous_cpe")
        or (purl_version and package["version"] and purl_version != package["version"])
        or (distro and purl_name.lower() != package["name"].lower())
        or (explicit and version and explicit not in {version.lower(), (package["version"] or "").lower()})
    )
    if conflict:
        return None, None, None, "conflict"
    if not version and not package["version"]:
        version = explicit
    if not version or not re.search(r"[0-9]", version):
        return None, None, None, "version_unknown"
    if cpe and (not identity or not all(field.value for field in identity[:3])):
        return None, None, None, "unmapped"
    if purl and not cpe:
        return None, None, None, "unmapped"
    return cpe, version, basis, None


def _review(package, snapshot, matcher, remaining):
    row = {**package, "review_status": "unavailable", "candidates": [], "candidates_truncated": False}
    cpe, version, basis, reason = _identity(package)
    if reason:
        row["review_status"] = reason
        return row, 0
    row.update(comparison_version=version, identity_basis=basis, comparison_cpe=cpe)
    if snapshot.get("status") != "available":
        return row, 0
    index = snapshot["_advisory_index"]
    if cpe:
        key = tuple(part.value for part in device_advisories._cpe_identity(cpe)[:3])
        advisory_ids = index["identities"].get(key)
    else:
        advisory_ids = index["products"].get(package["name"].lower())
    if not advisory_ids:
        row["review_status"] = "unmapped"
        return row, 0
    cost = len(advisory_ids)
    if cost > remaining:
        row["review_status"] = "limit_reached"
        return row, 0
    # An explicit CPE must never fall back to a similarly named product from
    # a different vendor. A name-only match stays visibly heuristic.
    matches = matcher(snapshot["advisories"], cpe=cpe, product=None if cpe else package["name"],
                      version=version, identity_evidence_tier=TIER, limit=200)
    candidates = {}
    for match in matches:
        aid = match["advisory_id"].upper()
        if CVE_ID.fullmatch(aid):
            candidates.setdefault(aid, {"id": aid, "match_type": match["match_type"]})
    row["candidates"] = list(candidates.values())[:MAX_CANDIDATES]
    row["candidates_truncated"] = len(candidates) > MAX_CANDIDATES or len(matches) == 200
    row["review_status"] = "candidates" if candidates else "no_match"
    return row, cost


def build_report(payload: bytes, target_id: str) -> dict:
    try:
        target = str(uuid.UUID(target_id))
    except (ValueError, TypeError, AttributeError):
        raise InventoryError("Expected a target UUID.") from None
    inventory = parse_inventory(payload)
    snapshot, matcher = load_service_intelligence()
    summary = snapshot_summary(snapshot)
    if summary["status"] != "available":
        summary["reason"] = summary["status"]
        summary["status"] = "unavailable"
    packages = []
    remaining = MAX_ADVISORY_REVIEWS
    for package in inventory["packages"]:
        reviewed, cost = _review(package, snapshot, matcher, remaining)
        remaining -= cost
        packages.append(reviewed)
    return {
        "schema": SCHEMA, "target_id": target, "evidence_tier": TIER,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "input_sha256": hashlib.sha256(payload).hexdigest(),
        "format": inventory["format"], "duplicate_count": inventory["duplicate_count"],
        "snapshot": summary, "packages": packages,
        "review_counts": dict(Counter(item["review_status"] for item in packages)),
        "limitations": [
            "The operator supplied the target and package list. Installation and reachability are unverified.",
            "Review candidates against vendor fixes and package backports. An empty list cannot rule out exposure.",
        ],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Read a customer inventory on stdin and write its JSON review.")
    parser.add_argument("target_id", metavar="TARGET_UUID")
    args = parser.parse_args(argv)
    try:
        report = build_report(sys.stdin.buffer.read(MAX_BYTES + 1), args.target_id)
    except InventoryError as exc:
        print(f"Inventory rejected. {exc}", file=sys.stderr)
        return 2
    sys.stdout.buffer.write(json.dumps(report, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n")
    if report["snapshot"]["status"] != "available":
        print("Inventory written without advisory results. The snapshot is unavailable.", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
