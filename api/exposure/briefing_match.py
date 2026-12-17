"""Match curated vulnerability briefings (e.g. Cloudflare Radar Zero Wire) to a target's stack.

Read-only and offline. Only runs when the operator enabled ``curated_briefings``.
Matches use either:
  1. Service advisory candidates already carrying a validated ``briefing`` block, or
  2. Unambiguous software/stack identifiers (nginx, wordpress, next.js, iis, asp.net, php,
     ruby, java/openjdk, node.js, openssh, citrix netscaler, f5 big-ip, envoy, etc.) observed
     on the target's services/components against the snapshot's validated ``briefings`` catalog.

Generic tags (``rce``, ``web-server``, ``memory-corruption``, ``http-2``, ``runtime``) are NEVER
matched on their own so unrelated briefings never create noise. Every matched briefing is a
prioritization lead: ``is_proof`` and ``authority_granted`` are always ``False``, and no raw
banner text or feed prose enters the output.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Iterable, Mapping

from .advisory_lookup import _briefing_tags, _catalog_cve_fields, advisory_records, list_briefings
from .service_intel import (
    CVE_ID,
    CWE_ID,
    _briefing,
    _exploitation_context,
    candidate_priority,
    format_version_range,
)
from .service_inventory import text

try:
    from scanner_tools import device_advisories
except ModuleNotFoundError:  # pragma: no cover - package import layout
    from scanner.scanner_tools import device_advisories

SCHEMA_VERSION = "hunt-advisory-briefings/v1"
MAX_MATCHED_BRIEFINGS = 5
MAX_CVES_PER_BRIEFING = 5
TITLE_LIMIT = 160
ROLE = (
    "Curated vulnerability briefings (such as Cloudflare Radar Zero Wire) from the loaded signed "
    "intelligence snapshot that match software observed on this target. Use them as high-signal "
    "leads: confirm the exact product/version or run bundled checks before drawing conclusions. "
    "A briefing is never proof and grants no authority or scope."
)


@dataclass(frozen=True)
class StackRule:
    """Canonical software identity matched strictly against validated briefing metadata."""
    canonical: str
    observed_names: frozenset[str]
    briefing_tags: frozenset[str] = frozenset()
    briefing_products: frozenset[str] = frozenset()
    slug_prefixes: tuple[str, ...] = ()


# Unambiguous product/stack rules only. Generic labels (http, ssl, web-server, rce, cms,
# gateway, appliance, runtime) are intentionally excluded to avoid noisy false matches.
STACK_RULES: tuple[StackRule, ...] = (
    StackRule(
        canonical="nginx",
        observed_names=frozenset({"nginx", "nginx open source", "nginx plus", "openresty"}),
        briefing_tags=frozenset({"nginx"}),
        briefing_products=frozenset({"nginx", "nginx_open_source", "nginx_plus"}),
        slug_prefixes=("nginx",),
    ),
    StackRule(
        canonical="wordpress",
        observed_names=frozenset({"wordpress"}),
        briefing_tags=frozenset({"wordpress"}),
        briefing_products=frozenset({"wordpress"}),
        slug_prefixes=("wordpress-",),
    ),
    StackRule(
        canonical="next.js",
        observed_names=frozenset({"next.js", "nextjs"}),
        briefing_tags=frozenset({"next-js", "nextjs"}),
        briefing_products=frozenset({"next.js", "nextjs"}),
        slug_prefixes=("nextjs-", "next-js-"),
    ),
    StackRule(
        canonical="microsoft-iis",
        observed_names=frozenset({"microsoft-iis", "microsoft iis", "microsoft iis httpd", "iis"}),
        briefing_tags=frozenset({"iis"}),
        briefing_products=frozenset({"internet_information_services", "iis"}),
        slug_prefixes=("microsoft-iis-", "iis"),
    ),
    StackRule(
        canonical="asp.net",
        observed_names=frozenset({"asp.net", "aspnet", "microsoft asp.net", ".net", ".net framework"}),
        briefing_tags=frozenset({"asp-net", "aspnet", "dotnet"}),
        briefing_products=frozenset({"asp.net", "dotnet_framework"}),
        slug_prefixes=("dotnet-", "aspnet-"),
    ),
    StackRule(
        canonical="php",
        observed_names=frozenset({"php"}),
        briefing_tags=frozenset({"php"}),
        briefing_products=frozenset({"php"}),
        slug_prefixes=("php-", "php2"),
    ),
    StackRule(
        canonical="ruby",
        observed_names=frozenset({"ruby", "ruby on rails", "rails", "puma", "passenger"}),
        briefing_tags=frozenset({"ruby", "rails"}),
        briefing_products=frozenset({"ruby", "rails"}),
        slug_prefixes=("ruby",),
    ),
    StackRule(
        canonical="node.js",
        observed_names=frozenset({"node.js", "nodejs", "express", "express.js"}),
        briefing_tags=frozenset({"node-js", "nodejs"}),
        briefing_products=frozenset({"node.js", "nodejs"}),
        slug_prefixes=("node2", "nodejs-"),
    ),
    StackRule(
        canonical="java",
        observed_names=frozenset({"java", "openjdk", "jdk", "jre", "apache tomcat", "tomcat", "jetty", "spring", "spring boot"}),
        briefing_tags=frozenset({"java", "openjdk"}),
        briefing_products=frozenset({"openjdk", "jdk", "java", "build_of_openjdk"}),
        slug_prefixes=("java", "openjdk-"),
    ),
    StackRule(
        canonical="openssh",
        observed_names=frozenset({"openssh", "openssh sshd"}),
        briefing_tags=frozenset({"openssh", "sshhole"}),
        briefing_products=frozenset({"openssh"}),
        slug_prefixes=("openssh-", "sshole"),
    ),
    StackRule(
        canonical="citrix-netscaler",
        observed_names=frozenset({
            "citrix", "citrix gateway", "citrix gateway (netscaler)", "citrix netscaler",
            "citrix netscaler application delivery controller", "netscaler", "netscaler adc",
        }),
        briefing_tags=frozenset({"citrix", "netscaler"}),
        briefing_products=frozenset({"netscaler_application_delivery_controller", "netscaler_gateway", "citrix_adc"}),
        slug_prefixes=("citrix-netscaler-", "netscaler-"),
    ),
    StackRule(
        canonical="f5-big-ip",
        observed_names=frozenset({"f5 big-ip", "f5 bigip", "big-ip", "bigip"}),
        briefing_tags=frozenset({"f5", "big-ip"}),
        briefing_products=frozenset({"big-ip_access_policy_manager", "big-ip_local_traffic_manager", "big-ip"}),
        slug_prefixes=("f5-big-ip-", "big-ip-"),
    ),
    StackRule(
        canonical="envoy",
        observed_names=frozenset({"envoy", "envoy proxy"}),
        briefing_tags=frozenset({"envoy"}),
        briefing_products=frozenset({"envoy"}),
        slug_prefixes=("envoy-",),
    ),
    StackRule(
        canonical="apache-httpd",
        observed_names=frozenset({"apache", "apache httpd", "apache http server"}),
        briefing_tags=frozenset({"apache", "httpd"}),
        briefing_products=frozenset({"http_server", "apache_http_server"}),
        slug_prefixes=("apache-http",),
    ),
    StackRule(
        canonical="fortinet-fortios",
        observed_names=frozenset({"fortios", "fortinet fortios", "fortinet fortigate", "fortinet fortigate ssl vpn"}),
        briefing_tags=frozenset({"fortios", "fortinet", "fortigate"}),
        briefing_products=frozenset({"fortios"}),
        slug_prefixes=("fortinet-", "fortios-"),
    ),
    StackRule(
        canonical="palo-alto-pan-os",
        observed_names=frozenset({"pan-os", "palo alto networks pan-os", "palo alto networks - globalprotect", "palo alto networks globalprotect"}),
        briefing_tags=frozenset({"pan-os", "palo-alto", "globalprotect"}),
        briefing_products=frozenset({"pan-os"}),
        slug_prefixes=("pan-os-", "palo-alto-"),
    ),
    StackRule(
        canonical="ivanti-connect-secure",
        observed_names=frozenset({"ivanti connect secure", "ivanti connect secure (pulse secure)", "pulse secure"}),
        briefing_tags=frozenset({"ivanti", "pulse-secure"}),
        briefing_products=frozenset({"connect_secure"}),
        slug_prefixes=("ivanti-",),
    ),
)

_OBSERVED_TO_RULE: dict[str, StackRule] = {
    alias: rule for rule in STACK_RULES for alias in rule.observed_names
}
_VERSION_SUFFIX_RE = re.compile(r"[:/\s]+[0-9][0-9A-Za-z._+~-]*\Z")


def _normalize_observed_label(raw: Any) -> str:
    value = str(raw or "").strip().lower()
    if not value:
        return ""
    # Strip trailing version tokens like "PHP:8.1.2" or "nginx/1.24.0" or "WordPress 6.5".
    if value in _OBSERVED_TO_RULE:
        return value
    stripped = _VERSION_SUFFIX_RE.sub("", value).strip()
    return stripped or value


def _extract_observed_stack(
    services: Iterable[Mapping[str, Any]],
    technologies: Iterable[str] = (),
) -> tuple[dict[str, StackRule], dict[str, bool]]:
    """Return canonical stack rules observed on the target and whether a version was reported."""
    matched_rules: dict[str, StackRule] = {}
    version_known: dict[str, bool] = {}

    def _note(raw_name: Any, version: Any = None) -> None:
        norm = _normalize_observed_label(raw_name)
        rule = _OBSERVED_TO_RULE.get(norm)
        if rule is None:
            return
        matched_rules[rule.canonical] = rule
        if version and str(version).strip():
            version_known[rule.canonical] = True
        else:
            version_known.setdefault(rule.canonical, False)

    for service in services:
        if not isinstance(service, Mapping):
            continue
        if service.get("identity_basis") == "port_hint":
            continue
        _note(service.get("product"), service.get("version"))
        for comp in service.get("components") or ():
            if isinstance(comp, Mapping):
                _note(comp.get("product"), comp.get("version"))
                _note(comp.get("advisory_product"), comp.get("version"))

    for tech in technologies or ():
        if not isinstance(tech, str):
            continue
        # httpx tech-detect emits "WordPress:6.4.2" or "Next.js"
        has_ver = ":" in tech and bool(tech.split(":", 1)[1].strip())
        _note(tech, tech.split(":", 1)[1].strip() if has_ver else None)

    return matched_rules, version_known


def _briefing_matches_rule(
    briefing_id: str,
    tags: set[str],
    products: set[str],
    rule: StackRule,
) -> bool:
    if tags & rule.briefing_tags:
        # WordPress briefings also carry the "php" tag; do not match WordPress-only briefings
        # onto a generic PHP app unless WordPress itself was observed!
        if rule.canonical == "php" and briefing_id.startswith("wordpress-"):
            return False
        return True
    if products & rule.briefing_products:
        if rule.canonical == "php" and briefing_id.startswith("wordpress-"):
            return False
        return True
    if rule.slug_prefixes and briefing_id.startswith(rule.slug_prefixes):
        return True
    return False


def _short(value: Any, limit: int = TITLE_LIMIT) -> str | None:
    cleaned = " ".join(str(value or "").split())
    if not cleaned:
        return None
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 1] + "…"


def _cve_detail(
    cve_entry: Mapping[str, Any],
    snapshot: Mapping[str, Any],
    sources: Mapping[str, bool] | None,
) -> dict[str, Any]:
    cid = str(cve_entry.get("id") or "").upper()
    records = advisory_records(snapshot, cid) if CVE_ID.fullmatch(cid) else []
    use_vendor = bool(sources and sources.get("vendor_declared_ranges"))
    visible = [row for row in records if use_vendor or row.get("range_source") != "cna"]
    cwe: str | None = None
    affected_ranges: list[str] = []
    if visible:
        ctx = _exploitation_context(visible)
        cwe = ctx.get("cwe")
        for row in visible[:4]:
            formatted = format_version_range(row)
            if formatted and formatted not in affected_ranges:
                affected_ranges.append(formatted)
    else:
        raw_cwe = str(cve_entry.get("cwe") or "").strip().upper()
        if CWE_ID.fullmatch(raw_cwe):
            cwe = raw_cwe
    raw_epss = cve_entry.get("epss")
    epss_score = raw_epss.get("score") if isinstance(raw_epss, Mapping) else (raw_epss if isinstance(raw_epss, (int, float)) else None)
    checks = sorted({
        str(c.get("id") if isinstance(c, Mapping) else c).strip().lower()
        for c in (cve_entry.get("checks") or ())
        if (isinstance(c, Mapping) and c.get("id")) or isinstance(c, str)
    })[:5]
    raw_title = cve_entry.get("title")
    title = _short(device_advisories.readable_advisory_title(raw_title, cid) if raw_title else None, TITLE_LIMIT)
    if title == cid:
        title = None
    return {
        "id": cid,
        "severity": text(cve_entry.get("severity"), 30) or "unknown",
        "cvss_score": cve_entry.get("cvss_score"),
        "known_exploited": bool(cve_entry.get("known_exploited")),
        "epss": float(epss_score) if isinstance(epss_score, (int, float)) and not isinstance(epss_score, bool) else None,
        "cwe": cwe,
        "affected_versions": " | ".join(affected_ranges[:2]) if affected_ranges else None,
        "title": title,
        "checks": checks,
    }


def match_target_briefings(
    snapshot: Mapping[str, Any],
    sources: Mapping[str, bool] | None,
    services: Iterable[Mapping[str, Any]],
    *,
    technologies: Iterable[str] = (),
    limit: int = MAX_MATCHED_BRIEFINGS,
) -> list[dict[str, Any]]:
    """Return up to ``limit`` curated briefings relevant to the target's observed stack/services."""
    if snapshot.get("status") != "available" or not (sources and sources.get("curated_briefings")):
        return []

    service_list = [s for s in services if isinstance(s, Mapping)]
    # 1. Briefings already matched via service cve_candidates
    service_briefing_ids: set[str] = set()
    service_briefing_version_known: dict[str, bool] = {}
    service_briefing_products: dict[str, set[str]] = {}
    for svc in service_list:
        for cand in svc.get("cve_candidates") or ():
            if not isinstance(cand, Mapping):
                continue
            valid = _briefing(cand.get("briefing"))
            if not valid:
                continue
            bid = str(valid["id"])
            service_briefing_ids.add(bid)
            comp = cand.get("component") if isinstance(cand.get("component"), Mapping) else {}
            if comp.get("version") or svc.get("version"):
                service_briefing_version_known[bid] = True
            norm = _normalize_observed_label(comp.get("product") or svc.get("product"))
            if norm in _OBSERVED_TO_RULE:
                service_briefing_products.setdefault(bid, set()).add(_OBSERVED_TO_RULE[norm].canonical)

    # 2. Observed software stack rules
    observed_rules, rule_version_known = _extract_observed_stack(service_list, technologies)
    if not service_briefing_ids and not observed_rules:
        return []

    # Build validated tags map from snapshot["briefings"]
    tags_by_id: dict[str, list[str]] = {}
    for raw_entry in snapshot.get("briefings") or ():
        valid = _briefing(raw_entry)
        if valid:
            tags_by_id[str(valid["id"])] = _briefing_tags(raw_entry)

    # Use list_briefings() to get the unified deduplicated briefing catalog (advisories + catalog)
    catalog = list_briefings(snapshot, sources).get("briefings") or []
    matched: list[dict[str, Any]] = []

    for entry in catalog:
        bid = str(entry.get("id") or "")
        if not bid:
            continue
        tags = tags_by_id.get(bid, [])
        tag_set = set(tags)
        cves = list(entry.get("cves") or [])
        product_set = {
            str(p).strip().lower()
            for c in cves
            for p in (c.get("products") or ())
            if isinstance(p, str) and p.strip()
        }

        from_service = bid in service_briefing_ids
        stack_products: set[str] = set(service_briefing_products.get(bid, ()))
        ver_known = bool(service_briefing_version_known.get(bid, False))
        for canonical, rule in observed_rules.items():
            if _briefing_matches_rule(bid, tag_set, product_set, rule):
                stack_products.add(canonical)
                if rule_version_known.get(canonical):
                    ver_known = True

        if not from_service and not stack_products:
            continue

        sorted_cves = sorted(cves, key=candidate_priority)
        detailed_cves = [_cve_detail(c, snapshot, sources) for c in sorted_cves[:MAX_CVES_PER_BRIEFING]]
        any_kev = any(bool(c.get("known_exploited")) for c in cves)
        max_cvss = max(
            (float(c["cvss_score"]) for c in cves if isinstance(c.get("cvss_score"), (int, float)) and not isinstance(c.get("cvss_score"), bool)),
            default=None,
        )
        epss_scores = [
            float((c.get("epss") or {}).get("score"))
            for c in cves
            if isinstance(c.get("epss"), Mapping) and isinstance((c.get("epss") or {}).get("score"), (int, float))
        ]
        max_epss = max(epss_scores) if epss_scores else None
        all_checks = sorted({
            chk for c in detailed_cves for chk in (c.get("checks") or ())
        })[:8]

        matched.append({
            "id": bid,
            "source": entry.get("source"),
            "published": entry.get("published"),
            "action": entry.get("action"),
            "tags": tags,
            "match_basis": "service_advisory_match" if from_service else "stack_product_match",
            "matched_products": sorted(stack_products),
            "version_known": ver_known,
            "known_exploited": any_kev,
            "max_cvss": max_cvss,
            "max_epss": max_epss,
            "checks": all_checks,
            "cve_count": len(cves),
            "cves": detailed_cves,
        })

    # Newest publication date breaks priority ties cleanly (Python sort is stable).
    matched.sort(key=lambda item: (str(item.get("published") or ""), str(item.get("id") or "")), reverse=True)
    matched.sort(
        key=lambda item: (
            0 if item["known_exploited"] else 1,
            0 if item["match_basis"] == "service_advisory_match" else 1,
            -(item["max_epss"] or 0.0),
            -(item["max_cvss"] or 0.0),
        ),
    )
    return matched[: max(1, min(int(limit), 10))]


def briefing_section_from_matches(
    matches: list[dict[str, Any]],
    *,
    sources: Mapping[str, bool] | None,
    snapshot: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Wrap matched Zero Wire briefings into a bounded Hunt briefing section."""
    enabled = bool(sources and sources.get("curated_briefings"))
    bundle = (snapshot or {}).get("bundle") if isinstance(snapshot, Mapping) else None
    bundle_version = bundle.get("bundle_version") if isinstance(bundle, Mapping) else None
    return {
        "schema_version": SCHEMA_VERSION,
        "enabled": enabled,
        "matched": len(matches),
        "bundle_version": bundle_version,
        "role": ROLE,
        "items": matches,
        "read_with": "POST /hunts/{hunt_id}/query with kind=service_intelligence, filters={view: candidates}",
        "authority_granted": False,
        "is_proof": False,
    }


__all__ = [
    "MAX_MATCHED_BRIEFINGS",
    "SCHEMA_VERSION",
    "STACK_RULES",
    "briefing_section_from_matches",
    "match_target_briefings",
]
