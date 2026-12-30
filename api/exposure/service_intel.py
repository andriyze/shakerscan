"""Offline service intelligence. Advisory matches are candidates, never proof.

The existing pinned snapshot and matcher remain the source of applicability
logic. Loading this module neither accesses the network nor executes a tool.
"""
from __future__ import annotations

import os
from functools import lru_cache
import re
import threading
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

from .service_components import platform_components
from .service_inventory import text, timestamp

try:
    from scanner_tools.corporate_identity import derived_cpes as corporate_cpes, product_for_label
except ModuleNotFoundError:  # package import
    from scanner.scanner_tools.corporate_identity import derived_cpes as corporate_cpes, product_for_label

CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}\Z")
MAX_CANDIDATES = 30


def reference_url(value: Any) -> str | None:
    """References are links, not execution instructions or fetch destinations."""
    if not isinstance(value, str) or len(value) > 2000:
        return None
    if any(ord(c) < 33 for c in value) or "\\" in value:
        return None
    try:
        url = urlsplit(value)
        if url.scheme not in {"https", "http"} or not url.hostname or url.username is not None or url.password is not None:
            return None
        if url.port is not None and not 1 <= url.port <= 65535:
            return None
    except ValueError:
        return None
    return value


# The index built for the snapshot content last loaded. ``device_advisories.load_verified_snapshot``
# returns a fresh top-level shallow copy per call (``_labelled``) sharing the immutable cached
# ``advisories``/``briefings`` lists, so keying by content identity rather than top-level dict
# identity ensures an unchanged snapshot is indexed once per process instead of per request.
_INDEXED: dict[str, tuple[tuple[Any, ...], dict[str, Any], Callable[..., Any]]] = {}
_INDEX_LOCK = threading.Lock()


def invalidate_service_intelligence_cache() -> None:
    with _INDEX_LOCK:
        _INDEXED.pop("current", None)


def _snapshot_index_key(snapshot: Mapping[str, Any]) -> tuple[Any, ...]:
    advisories = snapshot.get("advisories")
    briefings = snapshot.get("briefings")
    bundle = snapshot.get("bundle") if isinstance(snapshot.get("bundle"), Mapping) else {}
    return (
        id(advisories),
        len(advisories) if isinstance(advisories, list) else -1,
        id(briefings),
        len(briefings) if isinstance(briefings, list) else -1,
        snapshot.get("status"),
        snapshot.get("snapshot_sha256"),
        snapshot.get("source"),
        bundle.get("status"),
        bundle.get("bundle_version"),
    )


def load_service_intelligence() -> tuple[dict[str, Any], Callable[..., Any]]:
    """Reuse the device intelligence trust boundary; never fetch a live feed."""
    try:
        from scanner_tools import device_advisories
    except ModuleNotFoundError:
        from scanner.scanner_tools import device_advisories
    with _INDEX_LOCK:
        snapshot = device_advisories.load_verified_snapshot(
            os.environ.get("DEVICE_INTEL_DB_PATH"), os.environ.get("DEVICE_INTEL_DB_SHA256"),
        )
        key = _snapshot_index_key(snapshot)
        cached = _INDEXED.get("current")
        if (
            cached is not None
            and cached[0] == key
            and cached[1].get("advisories") is snapshot.get("advisories")
            and cached[1].get("briefings") is snapshot.get("briefings")
        ):
            return cached[1], cached[2]
        # Build a request-local candidate index once. Matching the entire custom
        # snapshot for every visible listener would turn one page into O(S * CVEs).
        records = [row for row in snapshot.get("advisories", []) if isinstance(row, Mapping)]
        products: dict[str, list[int]] = {}
        identities: dict[tuple[str, ...], list[int]] = {}
        references: dict[str, list[Mapping[str, Any]]] = {}
        for index, row in enumerate(records):
            products.setdefault(str(row.get("product") or "").strip().lower(), []).append(index)
            identity = device_advisories._cpe_identity(row.get("cpe"))
            if identity and all(not part.wildcard and not part.not_applicable for part in identity[:3]):
                identities.setdefault(tuple(part.value for part in identity[:3]), []).append(index)
            aid = str(row.get("advisory_id") or row.get("cve") or "").upper()
            if CVE_ID.fullmatch(aid):
                references.setdefault(aid, []).append(row)
        snapshot["_advisories_by_id"] = references
        # KEV and curated-briefing records (a tiny fraction of the snapshot) so enrich_service
        # never loses a high-priority CVE behind >200 older records for a high-volume product.
        snapshot["_priority_advisories"] = [
            row for row in records if row.get("known_exploited") or row.get("briefing")
        ]
        # The same selection by advisory id, for the uncapped per-advisory evaluation (advisory_lookup).
        snapshot["_advisory_index"] = {
            "products": {key: {str(records[i].get("advisory_id") or records[i].get("cve") or "").upper() for i in rows}
                         for key, rows in products.items()},
            "identities": {key: {str(records[i].get("advisory_id") or records[i].get("cve") or "").upper() for i in rows}
                           for key, rows in identities.items()},
        }

        @lru_cache(maxsize=256)
        def lookup(cpe, product, version, limit):
            selected = set(products.get(str(product or "").strip().lower(), ())) if product else set()
            for key in device_advisories.cpe_lookup_keys(cpe):
                selected.update(identities.get(key, ()))
            return device_advisories.match_advisories(
                [records[index] for index in sorted(selected)], cpe=cpe, product=product,
                version=version, identity_evidence_tier="network_service_fingerprint", limit=limit,
                vendor_ranges=True,  # indexed for all; enrich_service applies the operator's choice
            )

        def indexed_matcher(_records, *, cpe, product, version, identity_evidence_tier=None, limit=50):
            return lookup(cpe, product, version, limit)

        if snapshot.get("status") == "available":
            _INDEXED["current"] = (key, snapshot, indexed_matcher)
        return snapshot, indexed_matcher


def snapshot_summary(snapshot: Mapping[str, Any]) -> dict[str, Any]:
    generated = timestamp(snapshot.get("generated_at"))
    return {
        "status": text(snapshot.get("status"), 60) or "unavailable",
        "generated_at": generated.isoformat() if generated else None,
        "snapshot_sha256": text(snapshot.get("snapshot_sha256"), 64) or None,
        "record_count": len(snapshot.get("advisories") or []),
        "coverage": "curated_offline_snapshot",
        # builtin | external_bundle | operator_pinned; bundle says why an installed bundle is not used.
        "source": text(snapshot.get("source"), 40) or "builtin",
        "bundle": _bundle_summary(snapshot.get("bundle")),
        "limitations": [
            "This is a curated offline snapshot, not complete or live CVE coverage.",
            "Version and CPE matches do not establish configuration or distribution backport applicability.",
            "Public exploit references are unexecuted research links, not ShakerScan capabilities.",
        ],
    }


def _bundle_summary(value: Any) -> dict[str, Any]:
    bundle = value if isinstance(value, Mapping) else {}
    version = bundle.get("bundle_version")
    return {
        "status": text(bundle.get("status"), 60) or "absent",
        "bundle_version": version if isinstance(version, int) and not isinstance(version, bool) else None,
        "generated_at": text(bundle.get("generated_at"), 40) or None,
        "key_id": text(bundle.get("key_id"), 16) or None,
    }


def _number(value: Any, low: float, high: float) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value) if low <= value <= high else None


CWE_ID = re.compile(r"CWE-[0-9]{1,6}\Z")
_VERSION_RANGE_TOKEN = re.compile(r"^[0-9A-Za-z._+~-]{1,48}$")


def format_version_range(version_range: Any) -> str | None:
    """Compact human/planner-readable affected version range from a snapshot record."""
    if not isinstance(version_range, Mapping):
        return None

    def _tok(key: str) -> str | None:
        raw = str(version_range.get(key) or "").strip()
        if not raw or raw in {"*", "-"} or not _VERSION_RANGE_TOKEN.fullmatch(raw):
            return None
        return raw

    exact = _tok("version")
    if exact:
        return f"={exact}"
    parts: list[str] = []
    if val := _tok("version_start_including"):
        parts.append(f">={val}")
    elif val := _tok("version_start_excluding"):
        parts.append(f">{val}")
    if val := _tok("version_end_excluding"):
        parts.append(f"<{val}")
    elif val := _tok("version_end_including"):
        parts.append(f"<={val}")
    return ", ".join(parts) if parts else None


def _exploitation_context(records: list[Mapping[str, Any]]) -> dict[str, Any]:
    """Exploitation context from the pinned snapshot: CVSS base score, CISA KEV membership, the
    EPSS likelihood, CWE id, the curated briefing naming the CVE, and the checks the image's own
    templates carry. Metadata, never executed."""
    context: dict[str, Any] = {"cvss_score": None, "known_exploited": None, "epss": None,
                               "briefing": None, "checks": [], "cwe": None,
                               # Whose affected range matched: NVD's analysis, or the CVE publisher's
                               # own declaration while NVD has not analysed the CVE yet.
                               "range_source": "cna" if any(r.get("range_source") == "cna" for r in records) else "nvd"}
    for record in records:
        score = _number(record.get("cvss_score"), 0, 10)
        if score is not None and (context["cvss_score"] is None or score > context["cvss_score"]):
            context["cvss_score"] = score
        if context["cwe"] is None:
            raw_cwe = str(record.get("cwe") or "").strip().upper()
            if CWE_ID.fullmatch(raw_cwe):
                context["cwe"] = raw_cwe
        kev = record.get("known_exploited")
        if isinstance(kev, Mapping) and context["known_exploited"] is None:
            context["known_exploited"] = {"date_added": text(kev.get("date_added"), 10) or None,
                                          "ransomware": kev.get("ransomware") is True}
        if context["briefing"] is None:
            context["briefing"] = _briefing(record.get("briefing"))
        epss = record.get("epss")
        if isinstance(epss, Mapping) and context["epss"] is None:
            probability, percentile = _number(epss.get("score"), 0, 1), _number(epss.get("percentile"), 0, 1)
            if probability is not None:
                context["epss"] = {"score": probability, "percentile": percentile}
        for check in list(record.get("checks") or [])[:5]:
            if isinstance(check, Mapping) and re.fullmatch(r"[A-Za-z0-9._-]{1,120}", str(check.get("id") or "")):
                item = {"kind": "nuclei_template", "id": str(check["id"])}
                if item not in context["checks"]:
                    context["checks"].append(item)
    return context


#: Curated briefing feeds a snapshot may cite, and where each one's briefings live. The link is
#: built here from a validated id; no URL or prose from the feed is carried.
BRIEFING_SOURCES = {"cloudflare_zero_wire": "https://radar.cloudflare.com/zero-wire/"}


def _briefing(value: Any) -> dict[str, Any] | None:
    """A third party's curated briefing naming this CVE: a reason to look at it early, never
    evidence about the target and never part of a score."""
    if not isinstance(value, Mapping) or value.get("source") not in BRIEFING_SOURCES:
        return None
    slug, published, action = value.get("id"), value.get("published"), value.get("action")
    if not isinstance(slug, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,119}", slug):
        return None
    if not isinstance(published, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", published):
        return None
    return {"source": value["source"], "id": slug, "published": published,
            "action": action if isinstance(action, str) and re.fullmatch(r"[A-Za-z][A-Za-z ]{0,59}", action) else None,
            "url": BRIEFING_SOURCES[value["source"]] + slug}


def candidate_priority(row: Mapping[str, Any]) -> tuple[Any, ...]:
    epss = row.get("epss") or {}
    return (0 if row.get("known_exploited") else 1, 0 if row.get("briefing") else 1,
            -(epss.get("score") or 0.0),
            -(row.get("cvss_score") or 0.0), str(row.get("id") or ""))


# Product names fingerprints report without a CPE (httpx/tech detection, some nmap banners) ->
# the NVD CPE part:vendor:product the snapshot keys on. Only unambiguous names; a version is required.
PRODUCT_CPE_ALIASES: dict[str, tuple[str, ...]] = {
    "nginx": ("a:f5:nginx", "a:nginx:nginx", "a:f5:nginx_open_source"),
    "apache": ("a:apache:http_server",),
    "apache httpd": ("a:apache:http_server",),
    "apache http server": ("a:apache:http_server",),
    "microsoft-iis": ("a:microsoft:internet_information_services",),
    "microsoft iis httpd": ("a:microsoft:internet_information_services",),
    "iis": ("a:microsoft:internet_information_services",),
    "openssh": ("a:openbsd:openssh",),
    "apache tomcat": ("a:apache:tomcat",),
    "tomcat": ("a:apache:tomcat",),
    "jetty": ("a:eclipse:jetty",),
    "php": ("a:php:php",),
    "mysql": ("a:oracle:mysql",),
    "mariadb": ("a:mariadb:mariadb",),
    "postgresql": ("a:postgresql:postgresql",),
    "redis": ("a:redis:redis",),
    "elasticsearch": ("a:elastic:elasticsearch",),
    "jenkins": ("a:jenkins:jenkins",),
    "grafana": ("a:grafana:grafana",),
    "exim": ("a:exim:exim",),
    "exim smtpd": ("a:exim:exim",),
    "postfix": ("a:postfix:postfix",),
    "postfix smtpd": ("a:postfix:postfix",),
    "dovecot": ("a:dovecot:dovecot",),
    "samba": ("a:samba:samba",),
    "samba smbd": ("a:samba:samba",),
    "isc bind": ("a:isc:bind",),
    "squid": ("a:squid-cache:squid",),
    "squid http proxy": ("a:squid-cache:squid",),
    "haproxy": ("a:haproxy:haproxy",),
    "lighttpd": ("a:lighttpd:lighttpd",),
    "openssl": ("a:openssl:openssl",),
    "vsftpd": ("a:vsftpd:vsftpd",),
    "proftpd": ("a:proftpd:proftpd",),
    "dnsmasq": ("a:thekelleys:dnsmasq",),
    "fortios": ("o:fortinet:fortios",),
    "fortinet fortios": ("o:fortinet:fortios",),
    "pan-os": ("o:paloaltonetworks:pan-os",),
    "palo alto networks pan-os": ("o:paloaltonetworks:pan-os",),
    "ivanti connect secure": ("a:ivanti:connect_secure",),
    "citrix netscaler application delivery controller": ("a:citrix:netscaler_application_delivery_controller",),
    "citrix netscaler": ("a:citrix:netscaler_application_delivery_controller",),
    "netscaler": ("a:citrix:netscaler_application_delivery_controller",),
    "f5 big-ip": ("a:f5:big-ip_access_policy_manager", "a:f5:big-ip_local_traffic_manager"),
    "big-ip": ("a:f5:big-ip_access_policy_manager", "a:f5:big-ip_local_traffic_manager"),
    "wordpress": ("a:wordpress:wordpress",),
    "next.js": ("a:vercel:next.js",),
    "nextjs": ("a:vercel:next.js",),
    "node.js": ("a:nodejs:node.js",),
    "nodejs": ("a:nodejs:node.js",),
    "ruby": ("a:ruby-lang:ruby",),
    "openjdk": ("a:oracle:openjdk",),
    "envoy": ("a:envoyproxy:envoy",),
    "atlassian confluence server": ("a:atlassian:confluence_server",),
    "atlassian confluence data center": ("a:atlassian:confluence_data_center",),
    "atlassian jira server": ("a:atlassian:jira_server",),
    "atlassian jira data center": ("a:atlassian:jira_data_center",),
    "dropbear sshd": ("a:dropbear_ssh_project:dropbear_ssh",),
}
_VERSION_TEXT = re.compile(r"^[0-9][0-9A-Za-z._+~-]{0,40}$")


def derived_cpes(product: Any, version: Any) -> list[str]:
    """CPEs for a fingerprint that names a known product and a version but carries no CPE."""
    corporate = product_for_label(product)
    if corporate is not None:
        # Catalogue products map an exact version onto their NVD names (or onto none).
        return corporate_cpes(corporate, version)
    name = str(product or "").strip().lower()
    version_text = str(version or "").strip().split()[0] if str(version or "").strip() else ""
    if name not in PRODUCT_CPE_ALIASES or not _VERSION_TEXT.fullmatch(version_text):
        return []
    return [f"cpe:2.3:{alias}:{version_text}:*:*:*:*:*:*:*" for alias in PRODUCT_CPE_ALIASES[name]]


def versionless_derived_cpes(product: Any) -> list[str]:
    """Wildcard-version CPEs for a known product whose banner/fingerprint withheld its version.

    Matches remain ``unresolved`` (``version_not_reported``) so they are never treated as confirmed
    affected versions, while still surfacing current KEV and Zero Wire briefings stored under the
    vendor's canonical NVD CPE (for example ``nginx`` -> ``a:f5:nginx_open_source``).
    """
    corporate = product_for_label(product)
    if corporate is not None and corporate.cpe_products:
        return [f"cpe:2.3:{alias}:*:*:*:*:*:*:*:*" for alias in corporate.cpe_products]
    name = str(product or "").strip().lower()
    if name not in PRODUCT_CPE_ALIASES:
        return []
    return [f"cpe:2.3:{alias}:*:*:*:*:*:*:*:*" for alias in PRODUCT_CPE_ALIASES[name]]


def advisory_cpes(component: Mapping[str, Any]) -> list[str]:
    """The CPEs to match a component with: its own, else those its product name derives.

    The matcher and both candidate indexes expand aliases for explicit CPEs.
    """
    product, version = component.get("product"), component.get("version")
    known = list(component.get("cpes") or [])
    if not known:
        return derived_cpes(product, version) or (versionless_derived_cpes(product) if not version else [])
    return list(dict.fromkeys(known))


APPLICABILITY_STATUSES = ("affected", "not_affected", "unresolved")
# What each unresolved reason still needs; the follow-up names only that missing evidence.
FOLLOW_UPS: dict[str, dict[str, str]] = {
    "product_probable": {"need": "confirm_product", "capability": "web.identify",
                         "detail": "A product recipe or a product-specific response confirms the product."},
    "version_not_reported": {"need": "reported_version", "capability": "web.identify",
                             "detail": "The product has not stated its version; a recipe that reads it, or authenticated inventory, resolves it."},
    "version_inferred": {"need": "reported_version", "capability": "web.identify",
                         "detail": "The version was inferred from a fingerprint or a readme, not stated by the product."},
    "distribution_package": {"need": "package_fix_status", "capability": "ssh.connect",
                             "detail": "A distribution may have backported the fix into this package revision; authenticated package inventory resolves it."},
    "advisory_range_unresolved": {"need": "exact_identity", "capability": None,
                                  "detail": "The advisory names the product, but not a range this identity can be compared with."},
}


def _component_queries(service: Mapping[str, Any]) -> list[dict[str, Any]]:
    """What to match: each named component, or the service's own identity (older records)."""
    components = [c for c in service.get("components") or () if isinstance(c, Mapping) and c.get("product")]
    if components:
        queries = []
        platform_refs = set()
        for component in components:
            claim = (component.get("claims") or {}).get("version") or {}
            if claim.get("source_field") == "service.cpe" and claim.get("evidence_ref"):
                platform_refs.add(claim["evidence_ref"])
        for component in components:
            # Older saved components sometimes attach a platform CPE to the
            # application's version. Keep a current platform claim intact.
            source = ((component.get("claims") or {}).get("version") or {}).get("source_field")
            cpes = component.get("cpes") or []
            # A normalized observation can split one banner and its explicit
            # hardware CPE into two claims. Don't infer a second platform from
            # that same banner. Independent application claims still apply.
            product_claim = (component.get("claims") or {}).get("product") or {}
            if (not cpes and product_claim.get("source_field") == "service.product"
                    and product_claim.get("evidence_ref") in platform_refs
                    and any(cpe.startswith(("cpe:2.3:o:", "cpe:2.3:h:"))
                            for cpe in versionless_derived_cpes(component["product"]))):
                continue
            if source == "service.cpe" or not any(
                str(cpe).startswith(("cpe:/o:", "cpe:/h:", "cpe:2.3:o:", "cpe:2.3:h:")) for cpe in cpes
            ):
                queries.append(dict(component))
                continue
            queries.extend(platform_components(cpes))
            applications = [cpe for cpe in cpes if str(cpe).startswith(("cpe:/a:", "cpe:2.3:a:"))]
            if applications:
                queries.append({**component, "cpes": applications})
        return queries
    if not service.get("product") and not service.get("cpes"):
        return []
    # Legacy listeners lack component claims. An explicit platform CPE can name
    # only its own release, even if the service banner also states a version.
    cpes = list(service.get("cpes") or ())
    platforms = platform_components(cpes)
    applications = [cpe for cpe in cpes if str(cpe).startswith(("cpe:/a:", "cpe:2.3:a:"))]
    if platforms and not applications:
        return platforms
    version = service.get("version")
    return [*platforms, {
        "id": None, "role": "service", "base_path": "/", "product": service.get("product"),
        "product_key": None, "product_status": "identified", "version": version,
        "version_status": "reported" if version else "unknown", "distribution": None,
        "cpes": applications, "advisory_product": None, "claims": {},
    }]


def _versionless(cpe: Any) -> str | None:
    """The same CPE with its version wildcarded: every advisory naming the product."""
    if not isinstance(cpe, str):
        return None
    if cpe.startswith("cpe:2.3:"):
        parts = cpe.split(":")
        return ":".join([*parts[:5], "*", *parts[6:]]) if len(parts) >= 6 else cpe
    parts = cpe.split(":")  # cpe:/a:vendor:product:version
    return ":".join(parts[:4]) if len(parts) > 4 else cpe


def advisory_freshness(service: Mapping[str, Any], component: Mapping[str, Any]) -> dict[str, Any]:
    """Do not let a presence or product observation refresh an older build claim."""
    version = (component.get("claims") or {}).get("version") or {}
    freshness = component.get("freshness") or {}
    state = freshness.get("version", "unknown")
    return {
        "version_observed_at": version.get("observed_at"),
        "version_freshness": state,
        "identity_stale": bool(service.get("identity_stale")) or state == "stale"
                          or freshness.get("product") == "stale",
    }


def applicability(component: Mapping[str, Any], match: Mapping[str, Any]) -> tuple[str, str | None]:
    """affected only for an identified product whose upstream version the product reported, with
    no distribution package that may carry a backport, inside an exact CPE range; else unresolved."""
    if component.get("product_status") != "identified":
        return "unresolved", "product_probable"
    if component.get("version_status") == "inferred_range":
        return "unresolved", "version_inferred"
    if component.get("version_status") != "reported" or not component.get("version"):
        return "unresolved", "version_not_reported"
    if component.get("distribution"):
        return "unresolved", "distribution_package"
    if match.get("match_type") == "exact_cpe_version_range" and match.get("version_evaluation") == "affected":
        return "affected", None
    return "unresolved", "advisory_range_unresolved"


def _published_after(records: list[Mapping[str, Any]], observed: Any) -> bool:
    """Whether the advisory entered the snapshot after this identity was last observed."""
    seen = timestamp(observed)
    if seen is None:
        return False
    for record in records:
        published = timestamp(record.get("published"))
        if published is not None and published > seen:
            return True
    return False


def enrich_service(service: dict[str, Any], snapshot: Mapping[str, Any], matcher: Callable[..., Any],
                   sources: Mapping[str, bool] | None = None) -> None:
    """Attach separate applicability, reference and local-validation dimensions.

    ``sources`` is the operator's opt-in for optional intelligence (``intel_sources``): without
    ``vendor_declared_ranges`` an advisory matched only through its publisher's own range is left
    out, and without ``curated_briefings`` no candidate carries or is ranked by a briefing.

    The retained inventory is matched against the snapshot loaded now, so a changed advisory
    bundle is applied to every listener already observed without new traffic. Each candidate
    names the component it was matched for and an applicability of its own; a component whose
    version the product reported also lists the advisories its version is outside of.
    """
    service["cve_candidates"] = []
    service["intelligence_status"] = "identity_unknown"
    service["candidates_truncated"] = False
    # None means no evaluation. Counts describe returned matches, not the whole snapshot.
    service["candidate_counts"] = None
    service["advisory_follow_up"] = []
    service["advisory_changes"] = []
    if snapshot.get("status") != "available":
        service["intelligence_status"] = "snapshot_unavailable"
        return
    if service.get("identity_basis") == "port_hint":
        return
    queries = _component_queries(service)
    if not queries:
        return
    records = snapshot.get("advisories", [])
    by_id = snapshot.get("_advisories_by_id")
    if by_id is None:
        by_id = {}
        for row in records:
            if not isinstance(row, Mapping):
                continue
            aid = str(row.get("advisory_id") or row.get("cve") or "").upper()
            if CVE_ID.fullmatch(aid):
                by_id.setdefault(aid, []).append(row)
    use_vendor_ranges = bool(sources and sources.get("vendor_declared_ranges"))
    use_briefings = bool(sources and sources.get("curated_briefings"))
    found: dict[str, dict[str, Any]] = {}
    component_hits = 0
    follow: dict[tuple[Any, ...], dict[str, Any]] = {}
    by_component = {item["id"]: item for item in service.get("components") or () if isinstance(item, dict) and item.get("id")}
    for component in queries:
        product = component.get("advisory_product") or component.get("product")
        version = component.get("version")
        cpes = advisory_cpes(component)
        component_matches: dict[str, dict[str, Any]] = {}
        priority_records = snapshot.get("_priority_advisories")
        for cpe in cpes or [None]:
            # Even authenticated identity is not proof of affected build/configuration
            # here. Findings and their verifier contract remain a separate source.
            matched_rows = list(matcher(
                records, cpe=cpe, product=product, version=version,
                identity_evidence_tier="network_service_fingerprint", limit=200,
            ))
            if len(matched_rows) >= 200 and isinstance(priority_records, list) and priority_records:
                try:
                    from scanner_tools import device_advisories as _da
                except ModuleNotFoundError:
                    from scanner.scanner_tools import device_advisories as _da
                matched_rows.extend(_da.match_advisories(
                    priority_records, cpe=cpe, product=product, version=version,
                    identity_evidence_tier="network_service_fingerprint", limit=200,
                    vendor_ranges=use_vendor_ranges,
                ))
            for match in matched_rows:
                aid = str(match.get("advisory_id") or "").upper()
                if not use_vendor_ranges and any(row.get("range_source") == "cna" for row in by_id.get(aid, [])):
                    continue
                if CVE_ID.fullmatch(aid) and (aid not in component_matches or match.get("match_type") == "exact_cpe_version_range"):
                    component_matches[aid] = match
        not_affected: set[str] = set()
        if component.get("version_status") == "reported" and version and component.get("product_status") == "identified":
            for cpe in cpes or [None]:
                for match in matcher(records, cpe=_versionless(cpe), product=product, version=None,
                                     identity_evidence_tier="network_service_fingerprint", limit=200):
                    aid = str(match.get("advisory_id") or "").upper()
                    if CVE_ID.fullmatch(aid) and aid not in component_matches:
                        not_affected.add(aid)
        component_hits += len(component_matches)
        target = by_component.get(component.get("id"))
        if target is not None:
            target["advisories_not_affected"] = {"count": len(not_affected), "ids": sorted(not_affected)[:20]}
        version_observed = ((component.get("claims") or {}).get("version") or {}).get("observed_at") \
            or ((component.get("claims") or {}).get("product") or {}).get("observed_at")
        for aid, match in component_matches.items():
            status, reason = applicability(component, match)
            references: dict[str, dict[str, str]] = {}
            for record in by_id.get(aid, []):
                # Only explicitly typed references from the trusted snapshot.
                # A vendor advisory URL is not mislabeled as an exploit.
                for ref in list(record.get("exploit_references") or [])[:20]:
                    if not isinstance(ref, Mapping):
                        continue
                    url = reference_url(ref.get("url"))
                    if url:
                        references[url] = {
                            "url": url, "source": text(ref.get("source"), 120) or "pinned snapshot",
                            "kind": text(ref.get("kind"), 60) or "public_reference",
                            "review_status": "not_reviewed_for_execution",
                        }
            context = _exploitation_context(by_id.get(aid, []))
            if not use_briefings:
                context["briefing"] = None
            newly = _published_after(by_id.get(aid, []), version_observed)
            candidate = {
                "id": aid, "title": text(match.get("title"), 500) or aid,
                "severity": text(match.get("severity"), 30) or "unknown",
                "advisory_url": reference_url(match.get("reference")) or f"https://nvd.nist.gov/vuln/detail/{aid}",
                "match_type": text(match.get("match_type"), 80) or "unknown",
                "confidence": text(match.get("confidence"), 30) or "unknown",
                "applicability": "candidate",
                "applicability_status": status, "unresolved_reason": reason,
                "component_id": component.get("id"),
                "component": {"role": component.get("role"), "product": text(component.get("product"), 120),
                              "base_path": component.get("base_path"), "version": component.get("version"),
                              "package_version": component.get("package_version")},
                "new_since_observation": newly,
                "version_evaluation": text(match.get("version_evaluation"), 30) or "unknown",
                "version_range": dict(match.get("version_range") or {}) if isinstance(match.get("version_range"), Mapping) else {},
                "affected_versions": format_version_range(match.get("version_range")),
                "local_validation": "no_linked_validation",
                "exploit_references": list(references.values())[:10],
                **context,
                **advisory_freshness(service, component),
                "prerequisites": ["Confirm exact product/build", "Check affected configuration and vendor backports"],
            }
            prior = found.get(aid)
            if prior is None or (status == "affected" and prior["applicability_status"] != "affected") or (
                    prior["applicability_status"] == status and candidate["match_type"] == "exact_cpe_version_range"):
                found[aid] = candidate
            if reason:
                need = FOLLOW_UPS[reason]
                key = (component.get("id"), need["need"])
                entry = follow.setdefault(key, {
                    "component_id": component.get("id"), "role": component.get("role"),
                    "product": text(component.get("product"), 120), "base_path": component.get("base_path"),
                    **need, "advisories": 0,
                })
                entry["advisories"] += 1
            if newly and status == "affected":
                service["advisory_changes"].append({"kind": "newly_applicable", "advisory_id": aid,
                                                    "component_id": component.get("id")})
    service["candidates_truncated"] = len(found) > MAX_CANDIDATES
    service["candidate_counts"] = {
        "component_matches": component_hits, "distinct_advisories": len(found),
        "displayed": min(len(found), MAX_CANDIDATES),
    }
    # What to look at first: known exploited in the wild, then named in a curated briefing, then
    # exploitation likelihood, then severity; the cap keeps those, never an alphabetical slice.
    service["cve_candidates"] = sorted(found.values(), key=candidate_priority)[:MAX_CANDIDATES]
    # Re-evaluation queues only what is missing: one item per component and missing evidence.
    service["advisory_follow_up"] = sorted(follow.values(), key=lambda item: (-item["advisories"], str(item["product"])))[:10]
    service["advisory_changes"] = service["advisory_changes"][:20]
    service["intelligence_status"] = "candidates_found" if found else "no_match_in_snapshot"
