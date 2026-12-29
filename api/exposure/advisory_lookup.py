"""One advisory at a time: a CVE's records in the loaded snapshot, and its evaluation per listener.

Everything here reuses the engine's own matcher (``device_advisories.match_advisories``) and
applicability rule (``service_intel.applicability``), run over that one CVE's snapshot records.
Restricting the records instead of the results is what removes the candidate cap: a CVE that
would rank 31st among a listener's candidates is evaluated exactly like the first.

Nothing here fetches a feed or sends traffic. The operator's optional intelligence sources apply
exactly as ``enrich_service`` applies them: without ``vendor_declared_ranges`` a CVE that carries
a publisher-declared range is withheld, and without ``curated_briefings`` no briefing is shown.
"""
from __future__ import annotations

import math
import re
import threading
from typing import Any, Iterable, Mapping

from .service_intel import (
    advisory_freshness,
    CVE_ID, _briefing, _component_queries, _exploitation_context, _versionless, applicability, candidate_priority,
    derived_cpes, snapshot_summary, versionless_derived_cpes,
)
from .service_inventory import text

try:
    from scanner_tools import device_advisories
except ModuleNotFoundError:  # package import
    from scanner.scanner_tools import device_advisories

CVE_ID_PATTERN = r"^CVE-[0-9]{4}-[0-9]{4,19}$"
TIER = "network_service_fingerprint"
RANGE_KEYS = ("version", "version_start_including", "version_start_excluding",
              "version_end_including", "version_end_excluding")
MAX_LISTED_VERSIONS = 500
MAX_RECORDS = 200
# Why a listener could not be evaluated, beyond the applicability reasons (service_intel.FOLLOW_UPS).
WITHHELD = "vendor_declared_ranges_disabled"


def advisory_records(snapshot: Mapping[str, Any], advisory_id: str) -> list[Mapping[str, Any]]:
    """The snapshot records naming ``advisory_id``: the loader's index, else a scan."""
    by_id = snapshot.get("_advisories_by_id")
    if isinstance(by_id, Mapping):
        return list(by_id.get(advisory_id, ()))
    return [row for row in snapshot.get("advisories") or () if isinstance(row, Mapping)
            and str(row.get("advisory_id") or row.get("cve") or "").upper() == advisory_id]


def withheld_reason(records: Iterable[Mapping[str, Any]], sources: Mapping[str, bool] | None) -> str | None:
    """enrich_service leaves out a CVE with any publisher-declared record unless the operator enabled them."""
    if sources and sources.get("vendor_declared_ranges"):
        return None
    return WITHHELD if any(row.get("range_source") == "cna" for row in records) else None


def _range(record: Mapping[str, Any]) -> dict[str, Any]:
    return {key: record.get(key) for key in RANGE_KEYS[1:]} | {"version": record.get("version") or None}


def _record(record: Mapping[str, Any]) -> dict[str, Any]:
    versions = [str(item) for item in record.get("versions") or () if isinstance(item, (str, int, float))]
    return {
        "product": text(record.get("product"), 120) or None, "cpe": text(record.get("cpe"), 300) or None,
        **_range(record),
        # Snapshot v2: the exact versions NVD lists for this product, instead of a bound.
        "versions": versions[:MAX_LISTED_VERSIONS], "versions_count": len(versions),
        "range_source": "cna" if record.get("range_source") == "cna" else "nvd",
    }


def _summary_fields(records: list[Mapping[str, Any]], sources: Mapping[str, bool] | None) -> dict[str, Any]:
    """Title, severity, publication date and exploitation context of one CVE from its records."""
    context = _exploitation_context(records)
    if not (sources and sources.get("curated_briefings")):
        context["briefing"] = None
    severities = [text(row.get("severity"), 30) for row in records if text(row.get("severity"), 30)]
    published = sorted(text(row.get("published"), 40) for row in records if text(row.get("published"), 40))
    title = next((text(row.get("title"), 500) for row in records if text(row.get("title"), 500)), "")
    return {
        "title": device_advisories.readable_advisory_title(
            title, (records[0].get("advisory_id") or records[0].get("cve")) if records else "") or None,
        "severity": severities[0] if severities else "unknown",
        "published": published[0] if published else None,
        "cwe": context.get("cwe"),
        **{key: context[key] for key in ("cvss_score", "known_exploited", "epss", "briefing", "checks")},
    }


def _finite(value: Any, low: float, high: float) -> float | None:
    """A real number inside [low, high]; ``True``/``False``, NaN and infinities are not numbers
    here (a NaN would fail the whole JSON answer, a boolean would read as a score of 1)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    # JSON integers can exceed float's range. Reject out-of-range scores before conversion.
    if not low <= value <= high:
        return None
    number = float(value)
    return number if math.isfinite(number) else None


def _catalog_cve_fields(item: Mapping[str, Any]) -> dict[str, Any]:
    """The bounded public fields of one CVE row in the snapshot's ``briefings`` catalog."""
    raw_kev = item.get("known_exploited")
    raw_epss = item.get("epss")
    score = _finite(raw_epss.get("score"), 0.0, 1.0) if isinstance(raw_epss, Mapping) else None
    percentile = _finite(raw_epss.get("percentile"), 0.0, 1.0) if isinstance(raw_epss, Mapping) else None
    raw_products = item.get("products") if isinstance(item.get("products"), list) else ()
    raw_checks = item.get("checks") if isinstance(item.get("checks"), list) else ()
    return {
        "severity": text(item.get("severity"), 30) or "unknown",
        "title": text(item.get("title"), 500) or None,
        "published": text(item.get("published"), 40) or None,
        "cvss_score": _finite(item.get("cvss_score"), 0.0, 10.0),
        "known_exploited": (
            {"date_added": text(raw_kev.get("date_added"), 20) or None,
             "ransomware": bool(raw_kev.get("ransomware"))}
            if isinstance(raw_kev, Mapping) else None
        ),
        "epss": (
            {"score": score, **({"percentile": percentile} if percentile is not None else {})}
            if score is not None else None
        ),
        "products": sorted({text(p, 120) for p in raw_products if text(p, 120)})[:20],
        "checks": [
            {"kind": "nuclei_template", "id": text(c.get("id"), 120),
             **({"safety": text(c.get("safety"), 20)} if text(c.get("safety"), 20) else {})}
            for c in raw_checks[:10]
            if isinstance(c, Mapping) and re.fullmatch(r"[A-Za-z0-9._-]{1,120}", text(c.get("id"), 120) or "")
        ],
    }


_BRIEFING_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")


def _briefing_tags(raw_entry: Any) -> list[str]:
    if not isinstance(raw_entry, Mapping):
        return []
    raw_tags = raw_entry.get("tags")
    if not isinstance(raw_tags, list):
        return []
    return sorted({
        str(tag).strip().lower()
        for tag in raw_tags[:16]
        if isinstance(tag, str) and _BRIEFING_TAG_RE.fullmatch(tag.strip().lower())
    })[:10]


def lookup_advisory(snapshot: Mapping[str, Any], advisory_id: str,
                    sources: Mapping[str, bool] | None) -> dict[str, Any]:
    """``GET /exposure/advisories/{cve_id}``: what the loaded snapshot holds for one CVE."""
    summary = snapshot_summary(snapshot)
    body: dict[str, Any] = {
        "id": advisory_id,
        "snapshot": {key: summary[key] for key in ("status", "generated_at", "snapshot_sha256", "source", "bundle",
                                                   "record_count")},
        "in_snapshot": False, "records": [], "records_truncated": False,
        "withheld": {"vendor_declared_ranges": 0},
        "title": None, "severity": None, "published": None, "cwe": None, "cvss_score": None, "known_exploited": None,
        "epss": None, "briefing": None, "products": [], "checks": [],
        "limitations": [
            "Absence from this curated offline snapshot is not evidence that a CVE does not exist or does not apply.",
            "A version range is the advisory's claim; it does not establish configuration or backport applicability.",
        ],
    }
    if snapshot.get("status") != "available":
        return body
    records = advisory_records(snapshot, advisory_id)
    body["in_snapshot"] = bool(records)
    use_vendor = bool(sources and sources.get("vendor_declared_ranges"))
    shown = [row for row in records if use_vendor or row.get("range_source") != "cna"]
    body["withheld"]["vendor_declared_ranges"] = len(records) - len(shown)
    body["records"] = [_record(row) for row in shown[:MAX_RECORDS]]
    body["records_truncated"] = len(shown) > MAX_RECORDS
    use_briefings = bool(sources and sources.get("curated_briefings"))
    if shown:
        body.update(_summary_fields(shown, sources))
        body["products"] = sorted({
            str(text(row.get("product"), 120))
            for row in shown
            if text(row.get("product"), 120)
        })[:20]
        if use_briefings and isinstance(body.get("briefing"), Mapping):
            bid = body["briefing"].get("id")
            for raw_entry in snapshot.get("briefings") or ():
                if isinstance(raw_entry, Mapping) and raw_entry.get("id") == bid:
                    tags = _briefing_tags(raw_entry)
                    if tags:
                        body["briefing"] = {**body["briefing"], "tags": tags}
                    break
    else:
        # Day-0 curated briefing CVEs (e.g. a brand-new Zero Wire advisory before NVD publishes
        # bounded CPE ranges) still carry trusted NVD/KEV/EPSS + briefing metadata when curated
        # briefings are enabled and no withheld-only CNA record exists.
        if use_briefings and not records:
            for raw_entry in snapshot.get("briefings") or ():
                valid = _briefing(raw_entry)
                if valid is None:
                    continue
                raw_cves = raw_entry.get("cves") if isinstance(raw_entry, Mapping) else ()
                if not isinstance(raw_cves, list):
                    continue
                match = next(
                    (item for item in raw_cves if isinstance(item, Mapping) and str(item.get("id") or "").upper() == advisory_id),
                    None,
                )
                if match is None:
                    continue
                fields = _catalog_cve_fields(match)
                tags = _briefing_tags(raw_entry)
                briefing_with_tags = {**valid, "tags": tags} if tags else valid
                body.update({
                    "title": fields["title"], "severity": fields["severity"],
                    "published": fields["published"] or valid.get("published"),
                    "cvss_score": fields["cvss_score"], "known_exploited": fields["known_exploited"],
                    "epss": fields["epss"], "briefing": briefing_with_tags,
                    "products": fields["products"],
                    "checks": fields["checks"],
                })
                break
    return body


_catalog_lock = threading.Lock()
_catalog_cache = None


def _catalog_rows(snapshot, vendor_ranges):
    """Keep only the current verified snapshot's display index, separate from matching."""
    global _catalog_cache
    groups = snapshot["_advisories_by_id"]
    with _catalog_lock:
        if _catalog_cache and _catalog_cache[0] is groups and _catalog_cache[1] == vendor_ranges:
            return _catalog_cache[2]
        rows = []
        for cid, records in groups.items():
            visible = [r for r in records if vendor_ranges or r.get("range_source") != "cna"]
            summary = _summary_fields(visible, {}) if visible else {}
            products = sorted({text(r.get("product"), 120) for r in visible if text(r.get("product"), 120)})
            rows.append({
                "id": cid, "title": summary.get("title"), "products": products,
                "severity": str(summary.get("severity") or "unknown").lower(),
                "published": (summary.get("published") or "")[:10] or None,
                "kev": bool(summary.get("known_exploited")),
                "records": len(records), "withheld": len(records) - len(visible),
            })
        rows.sort(key=lambda r: (r["published"] or "", r["id"]), reverse=True)
        _catalog_cache = (groups, vendor_ranges, rows)
        return rows


def catalog_page(snapshot, sources, *, search, product, severity, published_from, published_to, offset, limit):
    """Browse the offline CVE index. Hidden vendor records contribute IDs and counts only."""
    rows = _catalog_rows(snapshot, bool(sources.get("vendor_declared_ranges")))
    query, product = search.strip().casefold(), product.strip().casefold()
    matches = [
        row for row in rows
        if (not query or query in row["id"].casefold() or query in (row["title"] or "").casefold())
        and (not product or any(product in name.casefold() for name in row["products"]))
        and (not severity or row["severity"] == severity)
        and (not published_from or (row["published"] and row["published"] >= published_from))
        and (not published_to or (row["published"] and row["published"] <= published_to))
    ]
    return {
        "snapshot_sha256": snapshot.get("snapshot_sha256"),
        "unique_cves": len(rows), "kev_count": sum(row["kev"] for row in rows),
        "total": len(matches), "offset": offset, "limit": limit,
        "items": [{**row, "products": row["products"][:5], "product_count": len(row["products"])}
                  for row in matches[offset:offset + limit]],
    }


def list_briefings(
    snapshot: Mapping[str, Any],
    sources: Mapping[str, bool] | None,
    *,
    include_catalog: bool = False,
) -> dict[str, Any]:
    """``GET /exposure/briefings``: all active curated briefings in the loaded snapshot.

    Groups snapshot CVEs carrying a validated ``briefing`` block by ``briefing.id`` so callers
    (such as Enterprise's CVE Watch) discover every active briefing in one request without
    maintaining hardcoded seed lists. When ``curated_briefings`` is disabled in operator settings,
    ``briefings`` is withheld unless ``include_catalog=True`` is requested; ``briefings_available``
    and ``sources`` always report snapshot availability and opt-in state honestly.
    """
    summary = snapshot_summary(snapshot)
    enabled_sources = {
        "curated_briefings": bool(sources and sources.get("curated_briefings")),
        "vendor_declared_ranges": bool(sources and sources.get("vendor_declared_ranges")),
        "external_bundle_updates": bool(sources and sources.get("external_bundle_updates")),
    }
    body: dict[str, Any] = {
        "snapshot": {
            key: summary[key]
            for key in ("status", "generated_at", "snapshot_sha256", "source", "bundle", "record_count")
        },
        "sources": enabled_sources,
        "briefings_available": 0,
        "withheld_reason": None,
        "briefings": [],
    }
    if snapshot.get("status") != "available":
        return body

    by_id = snapshot.get("_advisories_by_id")
    if isinstance(by_id, Mapping):
        grouped_records: dict[str, list[Mapping[str, Any]]] = {
            str(cid).upper(): list(rows) for cid, rows in by_id.items() if rows
        }
    else:
        grouped_records = {}
        for row in snapshot.get("advisories") or ():
            if not isinstance(row, Mapping):
                continue
            aid = str(row.get("advisory_id") or row.get("cve") or "").upper()
            if aid:
                grouped_records.setdefault(aid, []).append(row)

    use_vendor = enabled_sources["vendor_declared_ranges"]
    briefings_map: dict[str, dict[str, Any]] = {}
    for cve_id, records in grouped_records.items():
        if not CVE_ID.fullmatch(cve_id):
            continue
        visible = [row for row in records if use_vendor or row.get("range_source") != "cna"]
        if not visible:
            visible = records
        ctx = _exploitation_context(visible)
        briefing = ctx.get("briefing")
        if not isinstance(briefing, Mapping):
            continue
        bid = str(briefing["id"])
        entry = briefings_map.setdefault(
            bid,
            {
                "id": bid,
                "source": briefing.get("source"),
                "published": briefing.get("published"),
                "action": briefing.get("action"),
                "url": briefing.get("url"),
                "cves": [],
            },
        )
        products = sorted({
            str(text(row.get("product"), 120))
            for row in visible
            if text(row.get("product"), 120)
        })[:20]
        fields = _summary_fields(visible, {"curated_briefings": True, "vendor_declared_ranges": use_vendor})
        entry["cves"].append({
            "id": cve_id,
            "severity": fields.get("severity"),
            "title": fields.get("title"),
            "published": fields.get("published"),
            "cvss_score": fields.get("cvss_score"),
            "known_exploited": fields.get("known_exploited"),
            "epss": fields.get("epss"),
            "products": products,
            "checks": fields.get("checks") or [],
        })

    # Merge the snapshot's validated curated-briefings catalog so briefings whose CVEs are not yet
    # in the bounded CPE advisory set (for example brand-new Zero Wire advisories) still appear.
    for raw_entry in snapshot.get("briefings") or ():
        valid = _briefing(raw_entry)
        if valid is None:
            continue
        bid = str(valid["id"])
        entry = briefings_map.setdefault(
            bid,
            {
                "id": bid,
                "source": valid.get("source"),
                "published": valid.get("published"),
                "action": valid.get("action"),
                "url": valid.get("url"),
                "cves": [],
            },
        )
        seen_cves = {str(item.get("id") or "").upper() for item in entry["cves"]}
        raw_cves = raw_entry.get("cves") if isinstance(raw_entry, Mapping) else ()
        if not isinstance(raw_cves, list):
            continue
        for item in raw_cves[:50]:
            if not isinstance(item, Mapping):
                continue
            cid = str(item.get("id") or "").upper()
            if not CVE_ID.fullmatch(cid) or cid in seen_cves:
                continue
            seen_cves.add(cid)
            entry["cves"].append({"id": cid, **_catalog_cve_fields(item)})

    ordered: list[dict[str, Any]] = []
    for entry in briefings_map.values():
        entry["cves"].sort(key=candidate_priority)
        ordered.append(entry)
    ordered.sort(key=lambda item: (str(item.get("published") or ""), str(item.get("id") or "")), reverse=True)

    body["briefings_available"] = len(ordered)
    if enabled_sources["curated_briefings"] or include_catalog:
        body["briefings"] = ordered
    else:
        body["withheld_reason"] = "curated_briefings_disabled"
    return body


def _matches(records: list[Mapping[str, Any]], *, cpe: Any, product: Any, version: Any) -> list[dict[str, Any]]:
    return device_advisories.match_advisories(
        records, cpe=cpe, product=product, version=version, identity_evidence_tier=TIER,
        limit=MAX_RECORDS, vendor_ranges=True,  # withheld_reason has already applied the operator's choice
    )


def evaluate_component(component: Mapping[str, Any], records: list[Mapping[str, Any]]) -> dict[str, Any] | None:
    """One component against one CVE's records, as enrich_service evaluates it; None when the
    advisory does not name this component's product at all."""
    product = component.get("advisory_product") or component.get("product")
    version = component.get("version")
    cpes = (
        list(component.get("cpes") or [])
        or derived_cpes(component.get("product"), version)
        or (versionless_derived_cpes(component.get("product")) if not version else [])
    )
    chosen: dict[str, Any] | None = None
    for cpe in cpes or [None]:
        for match in _matches(records, cpe=cpe, product=product, version=version):
            # The same preference enrich_service applies: an exact CPE range match wins.
            if chosen is None or match.get("match_type") == "exact_cpe_version_range":
                chosen = match
    if chosen is not None:
        status, reason = applicability(component, chosen)
        return {"status": status, "unresolved_reason": reason, "not_affected_basis": None,
                "version_evaluation": text(chosen.get("version_evaluation"), 30) or "unknown",
                "match_type": text(chosen.get("match_type"), 80) or "unknown",
                "confidence": text(chosen.get("confidence"), 30) or "unknown",
                "matching_range": dict(chosen.get("version_range") or {}), "excluding_ranges": []}
    named = [match for cpe in cpes or [None]
             for match in _matches(records, cpe=_versionless(cpe), product=product, version=None)]
    if not named:
        return None
    ranges = list({repr(sorted(item.items())): item for item in
                   (dict(match.get("version_range") or {}) for match in named)}.values())
    reported = component.get("version_status") == "reported" and version and component.get("product_status") == "identified"
    if reported:
        status, reason, basis = "not_affected", None, "version_outside_range"
    else:
        status, reason = applicability(component, {})
        basis = None
    return {"status": status, "unresolved_reason": reason, "not_affected_basis": basis,
            "version_evaluation": "not_affected" if reported else "unknown",
            "match_type": "version_outside_range" if reported else "product_named",
            "confidence": "high" if reported else "low", "matching_range": None, "excluding_ranges": ranges}


def _observation(service: Mapping[str, Any], component: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """The receipt the decisive identity came from: the component's version (else product)
    claim, else the listener's latest evidence. A claim whose receipt is no longer on the
    listener keeps its own reference; unrelated evidence is never cited in its place."""
    claims = (component or {}).get("claims") or {}
    ref = ((claims.get("version") or {}).get("evidence_ref") or (claims.get("product") or {}).get("evidence_ref"))
    evidence = list(service.get("evidence") or ())
    if ref:
        chosen = next((item for item in evidence if item.get("ref") == ref), None)
        if chosen is None:
            prefix = str(ref).split(":", 1)[0]
            kind = {"hunt": "hunt", "scan": "scan", "device-service": "device_service"}.get(prefix, "unknown")
            return {"kind": kind, "evidence_ref": str(ref), "scan_id": None, "hunt_id": None,
                    "action_id": None, "sha256": None, "observed_at": None}
    else:
        chosen = evidence[-1] if evidence else None
    if chosen is None:
        return None
    reference = str(chosen.get("ref") or "")
    kind = ("hunt" if chosen.get("hunt_id") else "device_service" if reference.startswith("device-service:")
            else "scan" if chosen.get("scan_id") else "unknown")
    return {"kind": kind, "evidence_ref": reference or None, "scan_id": chosen.get("scan_id"),
            "hunt_id": chosen.get("hunt_id"), "action_id": chosen.get("action_id"),
            "sha256": chosen.get("sha256"), "observed_at": chosen.get("observed_at")}


_RANK = {"affected": 0, "unresolved": 1, "not_affected": 2}


def evaluate_service(service: Mapping[str, Any], records: list[Mapping[str, Any]], *,
                     snapshot_status: str, withheld: str | None) -> dict[str, Any]:
    """One listener against one CVE. A listener is affected when any observed component is,
    unresolved when any cannot be decided, and otherwise not affected."""
    row: dict[str, Any] = {
        "service_id": service.get("id"), "transport": service.get("transport"), "port": service.get("port"),
        "address": service.get("address"), "application_origin": service.get("application_origin"),
        "service": service.get("service"), "presence": service.get("presence"),
        "identity_basis": service.get("identity_basis"), "identity_stale": bool(service.get("identity_stale")),
        "status": "unresolved", "unresolved_reason": None, "not_affected_basis": None,
        "version_evaluation": "unknown", "match_type": None, "confidence": None, "component": None,
        "matching_range": None, "excluding_ranges": [], "components_evaluated": 0,
    }
    queries = [] if service.get("identity_basis") == "port_hint" else _component_queries(service)
    reason = ("snapshot_unavailable" if snapshot_status != "available" else "advisory_not_in_snapshot"
              if not records else withheld if withheld else None if queries else "identity_unknown")
    if reason:
        row.update(unresolved_reason=reason, observation=_observation(service, None))
        return row
    results = [(component, evaluate_component(component, records)) for component in queries]
    row["components_evaluated"] = len(results)
    decided = sorted(((c, r) for c, r in results if r), key=lambda item: _RANK[item[1]["status"]])
    if not decided:
        row.update(status="not_affected", not_affected_basis="no_observed_component_named",
                   version_evaluation="not_applicable", observation=_observation(service, None))
        return row
    component, result = decided[0]
    row.update(result)
    row.update(advisory_freshness(service, component))
    row["component"] = {
        "id": component.get("id"), "role": component.get("role"), "base_path": component.get("base_path"),
        "product": text(component.get("product"), 120) or None, "product_status": component.get("product_status"),
        "version": component.get("version"), "version_status": component.get("version_status"),
        "package_version": component.get("package_version"), "distribution": component.get("distribution"),
    }
    row["observation"] = _observation(service, component)
    return row


def status_counts(rows: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    counts = {"affected": 0, "not_affected": 0, "unresolved": 0}
    for row in rows:
        counts[row["status"]] += 1
    return counts


def advisory_evaluation(services: list[Mapping[str, Any]], snapshot: Mapping[str, Any], advisory_id: str,
                        sources: Mapping[str, bool] | None) -> dict[str, Any]:
    """Every listener of one target against one CVE."""
    records = advisory_records(snapshot, advisory_id) if snapshot.get("status") == "available" else []
    withheld = withheld_reason(records, sources)
    listeners = [evaluate_service(service, records, snapshot_status=str(snapshot.get("status") or ""),
                                  withheld=withheld) for service in services]
    return {"advisory_id": advisory_id, "status_counts": status_counts(listeners), "listeners": listeners}


def advisory_header(snapshot: Mapping[str, Any], advisory_id: str, sources: Mapping[str, bool] | None) -> dict[str, Any]:
    """The page-level statement of what was evaluated: the CVE, whether the snapshot holds it,
    and whether the operator's settings withheld it."""
    available = snapshot.get("status") == "available"
    records = advisory_records(snapshot, advisory_id) if available else []
    withheld = withheld_reason(records, sources)
    return {"id": advisory_id, "in_snapshot": bool(records), "evaluated": available and bool(records) and not withheld,
            "withheld_reason": withheld, **(_summary_fields(records, sources) if records and not withheld else {})}


def related_advisory_ids(snapshot: Mapping[str, Any], service: Mapping[str, Any]) -> list[str]:
    """Every CVE whose snapshot records name a product or exact CPE this listener's components
    carry: the same candidate selection the loader's index makes, without a limit."""
    index = snapshot.get("_advisory_index")
    if not isinstance(index, Mapping):
        index = build_index(snapshot)
    found: set[str] = set()
    for component in _component_queries(service):
        product = str(component.get("advisory_product") or component.get("product") or "").strip().lower()
        found.update(index["products"].get(product, ()))
        version = component.get("version")
        cpes = (
            list(component.get("cpes") or [])
            or derived_cpes(component.get("product"), version)
            or (versionless_derived_cpes(component.get("product")) if not version else [])
        )
        for cpe in cpes:
            identity = device_advisories._cpe_identity(cpe)
            if identity:
                found.update(index["identities"].get(tuple(part.value for part in identity[:3]), ()))
    return sorted(aid for aid in found if CVE_ID.fullmatch(aid))


def build_index(snapshot: Mapping[str, Any]) -> dict[str, dict[Any, set[str]]]:
    products: dict[str, set[str]] = {}
    identities: dict[tuple[str, ...], set[str]] = {}
    for row in snapshot.get("advisories") or ():
        if not isinstance(row, Mapping):
            continue
        aid = str(row.get("advisory_id") or row.get("cve") or "").upper()
        if not CVE_ID.fullmatch(aid):
            continue
        products.setdefault(str(row.get("product") or "").strip().lower(), set()).add(aid)
        identity = device_advisories._cpe_identity(row.get("cpe"))
        if identity and all(not part.wildcard and not part.not_applicable for part in identity[:3]):
            identities.setdefault(tuple(part.value for part in identity[:3]), set()).add(aid)
    return {"products": products, "identities": identities}


def full_advisories(service: Mapping[str, Any], snapshot: Mapping[str, Any],
                    sources: Mapping[str, bool] | None) -> dict[str, Any]:
    """Every advisory naming one listener's components, each evaluated on its own: no cap."""
    out: dict[str, Any] = {"status_counts": {"affected": 0, "not_affected": 0, "unresolved": 0},
                           "withheld": {"vendor_declared_ranges": 0}, "advisories": []}
    if snapshot.get("status") != "available" or service.get("identity_basis") == "port_hint":
        return out
    rows = []
    for aid in related_advisory_ids(snapshot, service):
        records = advisory_records(snapshot, aid)
        if withheld_reason(records, sources):
            out["withheld"]["vendor_declared_ranges"] += 1
            continue
        evaluated = evaluate_service(service, records, snapshot_status="available", withheld=None)
        if evaluated["not_affected_basis"] == "no_observed_component_named":
            continue  # indexed by a product name alone that the matcher does not accept
        fields = _summary_fields(records, sources)
        range_source = "cna" if any(row.get("range_source") == "cna" for row in records) else "nvd"
        rows.append({"id": aid, **fields, "range_source": range_source,
                     **{key: evaluated[key] for key in (
                         "status", "unresolved_reason", "not_affected_basis", "version_evaluation", "match_type",
                         "component", "matching_range", "excluding_ranges", "observation")}})
    order = {"affected": 0, "unresolved": 1, "not_affected": 2}
    rows.sort(key=lambda row: (order[row["status"]], *candidate_priority(row)))
    out["advisories"] = rows
    out["status_counts"] = status_counts(rows)
    return out


__all__ = ["CVE_ID_PATTERN", "advisory_evaluation", "advisory_header", "advisory_records", "evaluate_component",
           "evaluate_service", "full_advisories", "lookup_advisory", "related_advisory_ids", "withheld_reason"]
