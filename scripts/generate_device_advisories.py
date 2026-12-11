#!/usr/bin/env python3
"""Release-time generator for the shakerscan-device-advisories/v1 snapshot.

Queries the NVD API 2.0 for a curated list of embedded/firmware CPE names and
emits the offline advisory snapshot consumed by
scanner/scanner_tools/device_advisories.py.

Modes:
  * default: query NVD by --cpe prefix (virtualMatchString) and/or --vendor,
    or by explicit --cve CVE-ID list;
  * --from-raw DIR: rebuild from cached raw NVD API responses instead of the
    network (select them with --cve; every *.json in DIR is indexed);
  * --offline: emit only the built-in curated seed below; no network access;
  * --verify PATH: validate an existing snapshot with the real scanner loader
    (hashes the file, no write, no network).

Only unconditional configuration matches explicitly marked vulnerable and carrying
NVD version bounds (or an exact CPE version) are emitted; conditional, negated,
non-vulnerable, and unbounded wildcard matches are skipped.
Matches for products outside the embedded dictionary are skipped too, so a
shared CVE (Heartbleed, etc.) does not drag in vendor appliance noise.

Stdlib only; no API key required (unauthenticated rate limit: ~5 requests per
rolling 30 seconds, hence the default 6 second sleep between requests).
"""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import hashlib
import json
import re
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


NVD_CVES_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
SCHEMA_VERSION = "shakerscan-device-advisories/v2"
SOURCE_LABEL = "NIST National Vulnerability Database CPE configurations"
DESCRIPTION_LIMIT = 500
USER_AGENT = "shakerscan-device-advisory-generator/1.0"
HTTP_BACKOFF_CAP_SECONDS = 120

EMBEDDED_CPE: dict[str, list[str]] = {
    "goahead": ["cpe:2.3:a:embedthis:goahead"],
    "lighttpd": ["cpe:2.3:a:lighttpd:lighttpd"],
    "dnsmasq": ["cpe:2.3:a:thekelleys:dnsmasq"],
    "busybox": ["cpe:2.3:a:busybox:busybox"],
    "dropbear": ["cpe:2.3:a:dropbear_ssh_project:dropbear_ssh"],
    "miniupnpd": ["cpe:2.3:a:miniupnp_project:miniupnpd"],
    "thttpd": ["cpe:2.3:a:acme:thttpd"],
    "boa": ["cpe:2.3:a:boa:boa"],
    "openssl": ["cpe:2.3:a:openssl:openssl"],
    "zlib": ["cpe:2.3:a:zlib:zlib"],
    "libupnp": ["cpe:2.3:a:pupnp:libupnp", "cpe:2.3:a:libupnp_project:libupnp"],
    "gnutls": ["cpe:2.3:a:gnu:gnutls"],
    "wolfssl": ["cpe:2.3:a:wolfssl:wolfssl"],
    "mosquitto": ["cpe:2.3:a:eclipse:mosquitto"],
    "curl": ["cpe:2.3:a:haxx:curl", "cpe:2.3:a:haxx:libcurl"],
    "pcre": ["cpe:2.3:a:pcre:pcre"],
    "expat": ["cpe:2.3:a:libexpat_project:libexpat"],
    "libxml2": ["cpe:2.3:a:xmlsoft:libxml2"],
    "ffmpeg": ["cpe:2.3:a:ffmpeg:ffmpeg"],
    "live555": ["cpe:2.3:a:live555:live555"],
    "gsoap": ["cpe:2.3:a:genivia:gsoap"],
    "civetweb": ["cpe:2.3:a:civetweb_project:civetweb"],
    "mongoose": ["cpe:2.3:a:cesanta:mongoose"],
    "openvpn": ["cpe:2.3:a:openvpn:openvpn"],
    "hostapd": ["cpe:2.3:a:w1.fi:hostapd"],
    "wpa_supplicant": ["cpe:2.3:a:w1.fi:wpa_supplicant"],
    "pure-ftpd": ["cpe:2.3:a:pureftpd:pure-ftpd"],
    "vsftpd": ["cpe:2.3:a:vsftpd:vsftpd"],
    "proftpd": ["cpe:2.3:a:proftpd:proftpd"],
    "ttyd": ["cpe:2.3:a:ttyd_project:ttyd"],
}

# Network and web services the scanner fingerprints (nmap -sV, httpx, tlsx) on ordinary hosts. Each
# entry is the NVD CPE vendor:product a fingerprint of that product carries.
NETWORK_SERVICE_CPE: dict[str, list[str]] = {
    "openssh": ["cpe:2.3:a:openbsd:openssh"],
    "apache-httpd": ["cpe:2.3:a:apache:http_server"],
    "nginx": ["cpe:2.3:a:f5:nginx", "cpe:2.3:a:nginx:nginx", "cpe:2.3:a:f5:nginx_open_source"],
    "iis": ["cpe:2.3:a:microsoft:internet_information_services"],
    "tomcat": ["cpe:2.3:a:apache:tomcat"],
    "jetty": ["cpe:2.3:a:eclipse:jetty"],
    "php": ["cpe:2.3:a:php:php"],
    "mysql": ["cpe:2.3:a:oracle:mysql"],
    "mariadb": ["cpe:2.3:a:mariadb:mariadb"],
    "postgresql": ["cpe:2.3:a:postgresql:postgresql"],
    "redis": ["cpe:2.3:a:redis:redis"],
    "mongodb": ["cpe:2.3:a:mongodb:mongodb"],
    "elasticsearch": ["cpe:2.3:a:elastic:elasticsearch"],
    "kibana": ["cpe:2.3:a:elastic:kibana"],
    "memcached": ["cpe:2.3:a:memcached:memcached"],
    "rabbitmq": ["cpe:2.3:a:vmware:rabbitmq", "cpe:2.3:a:pivotal_software:rabbitmq"],
    "jenkins": ["cpe:2.3:a:jenkins:jenkins"],
    "gitlab": ["cpe:2.3:a:gitlab:gitlab"],
    "grafana": ["cpe:2.3:a:grafana:grafana"],
    "exim": ["cpe:2.3:a:exim:exim"],
    "postfix": ["cpe:2.3:a:postfix:postfix"],
    "dovecot": ["cpe:2.3:a:dovecot:dovecot"],
    "samba": ["cpe:2.3:a:samba:samba"],
    "bind": ["cpe:2.3:a:isc:bind"],
    "unbound": ["cpe:2.3:a:nlnetlabs:unbound"],
    "squid": ["cpe:2.3:a:squid-cache:squid"],
    "haproxy": ["cpe:2.3:a:haproxy:haproxy"],
    "varnish": ["cpe:2.3:a:varnish-software:varnish_cache", "cpe:2.3:a:varnish_cache_project:varnish_cache"],
    "traefik": ["cpe:2.3:a:traefik:traefik"],
    "envoy": ["cpe:2.3:a:envoyproxy:envoy"],
    "openldap": ["cpe:2.3:a:openldap:openldap"],
    "ntp": ["cpe:2.3:a:ntp:ntp"],
    "cups": ["cpe:2.3:a:openprinting:cups", "cpe:2.3:a:apple:cups"],
    "webmin": ["cpe:2.3:a:webmin:webmin"],
    "zimbra": ["cpe:2.3:a:zimbra:collaboration"],
    "confluence": ["cpe:2.3:a:atlassian:confluence_server", "cpe:2.3:a:atlassian:confluence_data_center"],
    "jira": ["cpe:2.3:a:atlassian:jira_server", "cpe:2.3:a:atlassian:jira_data_center"],
    "weblogic": ["cpe:2.3:a:oracle:weblogic_server"],
    "activemq": ["cpe:2.3:a:apache:activemq"],
    "solr": ["cpe:2.3:a:apache:solr"],
    "couchdb": ["cpe:2.3:a:apache:couchdb"],
    "minio": ["cpe:2.3:a:minio:minio"],
    "nodejs": ["cpe:2.3:a:nodejs:node.js"],
    "express": ["cpe:2.3:a:expressjs:express"],
    "gunicorn": ["cpe:2.3:a:gunicorn:gunicorn"],
    "openvpn-as": ["cpe:2.3:a:openvpn:openvpn_access_server"],
    "fortios": ["cpe:2.3:o:fortinet:fortios"],
    "pan-os": ["cpe:2.3:o:paloaltonetworks:pan-os"],
    "ivanti-connect-secure": ["cpe:2.3:a:ivanti:connect_secure"],
    "citrix-adc": ["cpe:2.3:a:citrix:netscaler_application_delivery_controller"],
    "f5-big-ip": ["cpe:2.3:a:f5:big-ip_access_policy_manager", "cpe:2.3:a:f5:big-ip_local_traffic_manager"],
    "wordpress": ["cpe:2.3:a:wordpress:wordpress"],
    "openjdk": ["cpe:2.3:a:oracle:openjdk"],
    "dotnet": ["cpe:2.3:a:microsoft:.net_framework", "cpe:2.3:a:microsoft:asp.net"],
}

# Curated offline seed. Every bound below was verified against the NVD API 2.0
# cve configurations (see docs/connected-device-security.md). Kept deliberately
# small; the bundled snapshot is the authoritative release artifact.
OFFLINE_SEED: list[dict[str, Any]] = [
    {
        "cve": "CVE-2014-0160",
        "title": "The Heartbleed Bug in OpenSSL 1.0.1 through 1.0.1f allows remote attackers to obtain sensitive memory information via crafted TLS heartbeat requests.",
        "severity": "high",
        "cwe": "CWE-125",
        "cpe": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
        "product": "openssl",
        "version_start_including": "1.0.1",
        "version_end_excluding": "1.0.1g",
        "published": "2014-04-07",
        "last_modified": "2024-11-21",
        "reference": "https://nvd.nist.gov/vuln/detail/CVE-2014-0160",
    },
    {
        "cve": "CVE-2017-17562",
        "title": "Embedthis GoAhead before 3.6.5 allows remote code execution via the CGI variable expansion handler when firmware mounts the CGI bin directory.",
        "severity": "high",
        "cpe": "cpe:2.3:a:embedthis:goahead:*:*:*:*:*:*:*:*",
        "product": "goahead",
        "version_end_excluding": "3.6.5",
        "published": "2017-12-12",
        "last_modified": "2021-04-20",
        "reference": "https://nvd.nist.gov/vuln/detail/CVE-2017-17562",
    },
    {
        "cve": "CVE-2018-15599",
        "title": "Dropbear SSH through 2018.76 allows user enumeration because a delay does not occur for nonexistent usernames.",
        "severity": "medium",
        "cwe": "CWE-203",
        "cpe": "cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:*:*:*:*:*:*:*:*",
        "product": "dropbear",
        "version_end_including": "2018.76",
        "published": "2018-08-21",
        "last_modified": "2023-11-07",
        "reference": "https://nvd.nist.gov/vuln/detail/CVE-2018-15599",
    },
    {
        "cve": "CVE-2018-19052",
        "title": "An issue was discovered in mod_alias physical context handling in lighttpd before 1.4.50, leading to path traversal and potential information disclosure.",
        "severity": "high",
        "cpe": "cpe:2.3:a:lighttpd:lighttpd:*:*:*:*:*:*:*:*",
        "product": "lighttpd",
        "version_end_excluding": "1.4.50",
        "published": "2018-11-07",
        "last_modified": "2021-05-14",
        "reference": "https://nvd.nist.gov/vuln/detail/CVE-2018-19052",
    },
    {
        "cve": "CVE-2021-3448",
        "title": "A flaw was found in dnsmasq before 2.85 where the DNSSEC validation code is not properly threaded, allowing an attacker to forge signatures.",
        "severity": "medium",
        "cwe": "CWE-347",
        "cpe": "cpe:2.3:a:thekelleys:dnsmasq:*:*:*:*:*:*:*:*",
        "product": "dnsmasq",
        "version_end_excluding": "2.85",
        "published": "2021-04-08",
        "last_modified": "2023-11-07",
        "reference": "https://nvd.nist.gov/vuln/detail/CVE-2021-3448",
    },
    {
        "cve": "CVE-2022-30065",
        "title": "A heap-use-after-free in BusyBox 1.35.0 awk applet allows code execution via a crafted awk pattern.",
        "severity": "high",
        "cpe": "cpe:2.3:a:busybox:busybox:1.35.0:*:*:*:*:*:*:*",
        "product": "busybox",
        "version": "1.35.0",
        "published": "2022-05-18",
        "last_modified": "2024-08-16",
        "reference": "https://nvd.nist.gov/vuln/detail/CVE-2022-30065",
    },
    {
        "cve": "CVE-2023-38545",
        "title": "A heap buffer overflow in curl's SOCKS5 proxy handshake (libcurl 7.69.0 through 8.3.0) allows arbitrary code execution when a slow proxy delivers oversized hostname chunks.",
        "severity": "critical",
        "cwe": "CWE-787",
        "cpe": "cpe:2.3:a:haxx:libcurl:*:*:*:*:*:*:*:*",
        "product": "libcurl",
        "version_start_including": "7.69.0",
        "version_end_excluding": "8.4.0",
        "published": "2023-10-18",
        "last_modified": "2024-11-21",
        "reference": "https://nvd.nist.gov/vuln/detail/CVE-2023-38545",
    },
]

BOUNDED_KEYS = (
    "version", "version_start_including", "version_start_excluding",
    "version_end_including", "version_end_excluding",
)
RANGE_KEYS = (
    "version_start_including", "version_start_excluding",
    "version_end_including", "version_end_excluding",
)


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def split_cpe23(value: str) -> list[str]:
    components: list[str] = []
    current: list[str] = []
    escaped = False
    for character in value:
        if escaped:
            current.extend(("\\", character))
            escaped = False
        elif character == "\\":
            escaped = True
        elif character == ":":
            components.append("".join(current))
            current = []
        else:
            current.append(character)
    if escaped:
        current.append("\\")
    components.append("".join(current))
    return components


def unescape_cpe_component(value: str) -> str:
    out: list[str] = []
    escaped = False
    for character in value:
        if escaped:
            out.append(character)
            escaped = False
        elif character == "\\":
            escaped = True
        else:
            out.append(character)
    return "".join(out)


def cpe_product_key(criteria: str) -> str:
    components = split_cpe23(criteria)
    if len(components) < 5:
        return ""
    vendor = unescape_cpe_component(components[3]).lower()
    product = unescape_cpe_component(components[4]).lower()
    return f"{vendor}:{product}"


def embedded_product_keys() -> set[str]:
    keys: set[str] = set()
    for cpes in EMBEDDED_CPE.values():
        for cpe in cpes:
            key = cpe_product_key(cpe)
            if key:
                keys.add(key)
    return keys


class NvdError(RuntimeError):
    pass


def nvd_request(query: dict[str, str], sleep_seconds: float, max_retries: int = 5) -> dict:
    url = f"{NVD_CVES_URL}?{urllib.parse.urlencode(query)}"
    last_error = ""
    for attempt in range(max_retries + 1):
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = exc.read(500).decode("utf-8", "replace").strip()
            last_error = f"HTTP {exc.code}: {body}"
            if exc.code in (403, 429) or exc.code >= 500:
                if attempt >= max_retries:
                    break
                backoff = min(HTTP_BACKOFF_CAP_SECONDS, max(sleep_seconds, 6.0) * (2 ** attempt))
                print(f"  NVD {exc.code}; backing off {backoff:.0f}s ({attempt + 1}/{max_retries})", file=sys.stderr)
                time.sleep(backoff)
                continue
            raise NvdError(f"NVD request rejected: {last_error}")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_error = f"{type(exc).__name__}: {exc}"
            if attempt >= max_retries:
                break
            backoff = min(HTTP_BACKOFF_CAP_SECONDS, max(sleep_seconds, 6.0) * (2 ** attempt))
            print(f"  network error ({last_error}); retrying in {backoff:.0f}s", file=sys.stderr)
            time.sleep(backoff)
    raise NvdError(f"NVD request failed after {max_retries + 1} attempts: {last_error}")


def fetch_cves_for_cpe(cpe: str, sleep_seconds: float, max_per_cpe: int) -> list[dict]:
    collected: list[dict] = []
    start_index = 0
    while len(collected) < max_per_cpe:
        query = {
            "virtualMatchString": cpe,
            "startIndex": str(start_index),
            "resultsPerPage": str(min(2000, max(1, max_per_cpe - len(collected)))),
        }
        payload = nvd_request(query, sleep_seconds)
        vulnerabilities = payload.get("vulnerabilities", [])
        if not vulnerabilities:
            break
        collected.extend(vulnerabilities)
        total = int(payload.get("totalResults", len(collected)))
        start_index += int(payload.get("resultsPerPage", len(vulnerabilities)))
        if start_index >= total or start_index >= max_per_cpe:
            break
        time.sleep(sleep_seconds)
    return collected[:max_per_cpe]


def fetch_cve_by_id(cve_id: str, sleep_seconds: float, max_retries: int = 5) -> dict:
    payload = nvd_request({"cveId": cve_id}, sleep_seconds, max_retries)
    vulnerabilities = payload.get("vulnerabilities", [])
    if not vulnerabilities:
        raise NvdError(f"{cve_id}: no NVD record")
    return vulnerabilities[0]


def load_raw_index(directory: str) -> dict[str, dict]:
    """Index cached NVD API 2.0 JSON responses by CVE id."""
    index: dict[str, dict] = {}
    for name in sorted(os.listdir(directory)):
        if not name.endswith(".json"):
            continue
        path = os.path.join(directory, name)
        try:
            with open(path, encoding="utf-8") as handle:
                payload = json.load(handle)
        except (OSError, ValueError) as exc:
            raise NvdError(f"unreadable raw response {path}: {exc}")
        for wrapper in payload.get("vulnerabilities", []) if isinstance(payload, dict) else []:
            cve = wrapper.get("cve", {}) if isinstance(wrapper, dict) else {}
            cve_id = str(cve.get("id") or "")
            if cve_id:
                index.setdefault(cve_id, wrapper)
    return index


def english_description(cve: dict) -> str:
    for description in cve.get("descriptions", []):
        if description.get("lang") == "en":
            return str(description.get("value", ""))
    return ""


def first_cwe(cve: dict) -> str:
    for weakness in cve.get("weaknesses", []):
        for description in weakness.get("description", []):
            value = str(description.get("value", ""))
            if value.startswith("CWE-"):
                return value
    return ""


def severity_from_metrics(cve: dict) -> str:
    metrics_root: Any = cve.get("metrics", {})
    groups: list[Any] = []
    if isinstance(metrics_root, dict):
        groups = [metrics_root]
    elif isinstance(metrics_root, list):
        groups = metrics_root
    for metric_group in groups:
        if not isinstance(metric_group, dict):
            continue
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            metrics = metric_group.get(key, [])
            if metrics:
                severity = metrics[0].get("cvssData", {}).get("baseSeverity")
                if severity:
                    return str(severity).lower()
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        metrics = cve.get(key, [])
        if metrics:
            severity = metrics[0].get("cvssData", {}).get("baseSeverity")
            if severity:
                return str(severity).lower()
    return "unknown"


def cvss_score_from_metrics(cve: dict) -> float | None:
    """The newest CVSS base score NVD lists (v4.0, then v3.1, then v3.0, then v2)."""
    metrics_root: Any = cve.get("metrics", {})
    groups = [metrics_root] if isinstance(metrics_root, dict) else list(metrics_root or [])
    for metric_group in groups:
        if not isinstance(metric_group, dict):
            continue
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            for metric in metric_group.get(key, []) or []:
                score = (metric.get("cvssData") or {}).get("baseScore")
                if isinstance(score, (int, float)) and 0 <= score <= 10:
                    return float(score)
    return None


def _iter_unconditional_vulnerable_matches(node: Any):
    """Yield only CPEs NVD marks vulnerable outside conditional/negated branches.

    An AND node commonly combines a vulnerable product with ``vulnerable:false``
    platform constraints.  The snapshot schema cannot represent that boolean
    configuration safely, so the entire conditional branch is rejected rather
    than flattening it into a false exact-product advisory.
    """
    if not isinstance(node, dict) or node.get("negate") is True:
        return
    if str(node.get("operator") or "OR").upper() == "AND":
        return
    for match in node.get("cpeMatch", []):
        if not isinstance(match, dict) or match.get("vulnerable") is not True:
            continue
        criteria = str(match.get("criteria", "")).strip()
        if criteria.startswith("cpe:2.3:"):
            yield criteria, match
    for child in node.get("nodes", []):
        yield from _iter_unconditional_vulnerable_matches(child)


def iter_cpe_matches(cve: dict):
    for configuration in cve.get("configurations", []):
        if not isinstance(configuration, dict) or configuration.get("negate") is True:
            continue
        if str(configuration.get("operator") or "OR").upper() == "AND":
            continue
        for node in configuration.get("nodes", []):
            yield from _iter_unconditional_vulnerable_matches(node)


def advisory_from_match(cve: dict, criteria: str, match: dict) -> dict | None:
    """Map one NVD 2.0 cpeMatch entry to the snapshot schema.

    Explicit versionStart/End bounds map verbatim to version_start_/version_end_
    fields; a concrete version component in the criteria maps to an exact
    `version` match; wildcard/unbounded matches carry no promotable signal and
    are rejected (None) so they stay out of the snapshot entirely.
    """
    bounds = {
        "version_start_including": match.get("versionStartIncluding"),
        "version_start_excluding": match.get("versionStartExcluding"),
        "version_end_including": match.get("versionEndIncluding"),
        "version_end_excluding": match.get("versionEndExcluding"),
    }
    bounds = {key: value for key, value in bounds.items() if value not in (None, "")}
    components = split_cpe23(criteria)
    if len(components) < 6:
        return None
    product = unescape_cpe_component(components[4])
    version = unescape_cpe_component(components[5])
    entry: dict[str, Any] = {
        "cve": cve.get("id", ""),
        "title": english_description(cve)[:DESCRIPTION_LIMIT],
        "severity": severity_from_metrics(cve),
        "cvss_score": cvss_score_from_metrics(cve),
        "cwe": first_cwe(cve),
        "cpe": criteria,
        "product": product,
    }
    if bounds:
        entry.update(bounds)
    elif version not in ("*", "-", ""):
        entry["version"] = version
    else:
        return None
    entry["published"] = str(cve.get("published", ""))[:10]
    entry["last_modified"] = str(cve.get("lastModified", ""))[:10]
    entry["reference"] = f"https://nvd.nist.gov/vuln/detail/{entry['cve']}"
    return entry


VENDOR_RANGE_SOURCE = "cna"
_PLAIN_VERSION = re.compile(r"\d+(?:\.\d+){1,4}(?:[a-z]\d{0,3})?")


def curated_cpe_prefixes(extra: list[str] | tuple[str, ...] = ()) -> dict[str, str]:
    """``vendor:product`` -> the curated ``cpe:2.3:part:vendor:product`` prefix."""
    prefixes: dict[str, str] = {}
    for cpes in (*EMBEDDED_CPE.values(), *NETWORK_SERVICE_CPE.values(), list(extra)):
        for cpe in cpes:
            key = cpe_product_key(cpe)
            if key:
                prefixes.setdefault(key, ":".join(split_cpe23(cpe)[:5]))
    return prefixes


def _vendor_product_cpe(affected: dict, prefixes: dict[str, str]) -> str | None:
    """The curated product a vendor's affected entry names: by a CPE the vendor gave, else by an
    exact vendor and product name. No fuzzy naming: an unrecognised product is left out."""
    for cpe in affected.get("cpes") or []:
        key = cpe_product_key(str(cpe)) if str(cpe).startswith("cpe:2.3:") else ""
        if key in prefixes:
            return prefixes[key]
    named = "{}:{}".format(str(affected.get("vendor") or "").strip().lower().replace(" ", "_"),
                           str(affected.get("product") or "").strip().lower().replace(" ", "_"))
    return prefixes.get(named)


def vendor_range_entries(cve: dict, prefixes: dict[str, str]) -> list[dict]:
    """Affected ranges the CVE's own publisher (its CNA) declared, for a CVE NVD has not analysed.

    NVD returns them beside its record. They are used only while NVD lists no configuration at
    all; once it does, NVD's analysis is the source. Accepted: an entry whose default status is
    unaffected, with no platform condition, for a curated product, and a version row marked
    affected with one plain dotted upper bound. Git hashes, package (rpm) versions, wildcards,
    free-text ranges and rows carrying status changes are left out rather than guessed at.
    """
    if cve.get("configurations"):
        return []
    entries: list[dict] = []
    for block in cve.get("affected") or []:
        for affected in (block.get("affectedData") or []) if isinstance(block, dict) else []:
            if not isinstance(affected, dict) or affected.get("defaultStatus") != "unaffected" or affected.get("platforms"):
                continue
            prefix = _vendor_product_cpe(affected, prefixes)
            if not prefix:
                continue
            for row in affected.get("versions") or []:
                if not isinstance(row, dict) or row.get("status") != "affected" or row.get("changes"):
                    continue
                if row.get("versionType") not in ("semver", "custom"):
                    continue
                start = str(row.get("version") or "")
                ends = {"version_end_excluding": row.get("lessThan"), "version_end_including": row.get("lessThanOrEqual")}
                ends = {key: str(value) for key, value in ends.items() if value not in (None, "")}
                if len(ends) != 1 or not _PLAIN_VERSION.fullmatch(next(iter(ends.values()))):
                    continue
                if start != "0" and not _PLAIN_VERSION.fullmatch(start):
                    continue
                entries.append({
                    "cve": cve.get("id", ""), "title": english_description(cve)[:DESCRIPTION_LIMIT],
                    "severity": severity_from_metrics(cve), "cvss_score": cvss_score_from_metrics(cve),
                    "cwe": first_cwe(cve), "cpe": prefix + ":*:*:*:*:*:*:*:*",
                    "product": unescape_cpe_component(split_cpe23(prefix)[4]),
                    **({"version_start_including": start} if start != "0" else {}), **ends,
                    "range_source": VENDOR_RANGE_SOURCE,
                    "published": str(cve.get("published", ""))[:10],
                    "last_modified": str(cve.get("lastModified", ""))[:10],
                    "reference": f"https://nvd.nist.gov/vuln/detail/{cve.get('id', '')}",
                })
    return entries


def collect_entries(vulnerabilities: list[dict], allowed_keys: set[str],
                    vendor_prefixes: dict[str, str] | None = None) -> tuple[list[dict], int, int]:
    entries: list[dict] = []
    skipped_unbounded = 0
    skipped_product = 0
    seen_cves: set[str] = set()
    for wrapper in vulnerabilities:
        cve = wrapper.get("cve", {})
        if not cve.get("id"):
            continue
        seen_cves.add(str(cve["id"]))
        for criteria, match in iter_cpe_matches(cve):
            if cpe_product_key(criteria) not in allowed_keys:
                skipped_product += 1
                continue
            entry = advisory_from_match(cve, criteria, match)
            if entry is None:
                skipped_unbounded += 1
                continue
            entries.append(entry)
        if vendor_prefixes:
            entries.extend(vendor_range_entries(cve, vendor_prefixes))
    return entries, skipped_unbounded, skipped_product


def collapse_exact_entries_covered_by_ranges(advisories: list[dict]) -> list[dict]:
    """Drop exact-version duplicates when NVD also lists a bounded range for the same CVE+product."""
    range_keys = {
        (item.get("cve"), cpe_product_key(str(item.get("cpe") or "")))
        for item in advisories
        if any(item.get(key) not in (None, "") for key in RANGE_KEYS)
    }
    kept: list[dict] = []
    for item in advisories:
        key = (item.get("cve"), cpe_product_key(str(item.get("cpe") or "")))
        if item.get("version") and key in range_keys:
            continue
        kept.append(item)
    return kept


def load_kev(path: str | None) -> dict[str, dict]:
    """CISA Known Exploited Vulnerabilities (the catalog JSON) by CVE id."""
    if not path:
        return {}
    with open(path, encoding="utf-8") as handle:
        catalog = json.load(handle)
    known: dict[str, dict] = {}
    for item in catalog.get("vulnerabilities", []) or []:
        cve = str(item.get("cveID") or "").upper()
        if re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
            known[cve] = {"date_added": str(item.get("dateAdded") or "")[:10],
                          "ransomware": str(item.get("knownRansomwareCampaignUse") or "").lower() == "known"}
    return known


def load_kev_details(path: str | None) -> dict[str, dict]:
    """Trusted CISA KEV summary fields (vulnerabilityName, product) for briefing CVEs not in NVD."""
    if not path:
        return {}
    with open(path, encoding="utf-8") as handle:
        catalog = json.load(handle)
    details: dict[str, dict] = {}
    for item in catalog.get("vulnerabilities", []) or []:
        cve = str(item.get("cveID") or "").upper()
        if re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
            title = str(item.get("vulnerabilityName") or "").strip()[:DESCRIPTION_LIMIT]
            product = str(item.get("product") or "").strip()[:120]
            date_added = str(item.get("dateAdded") or "").strip()[:10]
            details[cve] = {
                **({"title": title} if title else {}),
                **({"product": product} if product else {}),
                **({"published": date_added} if date_added else {}),
            }
    return details


def load_epss(path: str | None) -> dict[str, dict]:
    """FIRST EPSS scores (the daily CSV, optionally gzipped) by CVE id."""
    if not path:
        return {}
    opener = gzip.open if path.endswith(".gz") else open
    scores: dict[str, dict] = {}
    with opener(path, "rt", encoding="utf-8") as handle:
        for line in handle:
            if line.startswith("#") or line.startswith("cve,"):
                continue
            parts = line.strip().split(",")
            if len(parts) < 3:
                continue
            try:
                scores[parts[0].upper()] = {"score": round(float(parts[1]), 5), "percentile": round(float(parts[2]), 5)}
            except ValueError:
                continue
    return scores


_TEMPLATE_CVE = re.compile(r"\bcve-id:\s*['\"]?(CVE-\d{4}-\d{4,})", re.IGNORECASE)
_TEMPLATE_ID = re.compile(r"^id:\s*['\"]?([A-Za-z0-9._-]+)", re.MULTILINE)


def load_template_checks(directory: str | None) -> dict[str, list[str]]:
    """nuclei template ids by the CVE each template's classification names."""
    if not directory:
        return {}
    checks: dict[str, list[str]] = {}
    for root, _dirs, files in os.walk(directory):
        for name in files:
            if not name.endswith((".yaml", ".yml")):
                continue
            try:
                with open(os.path.join(root, name), encoding="utf-8", errors="ignore") as handle:
                    text = handle.read(65536)
            except OSError:
                continue
            template = _TEMPLATE_ID.search(text)
            if not template:
                continue
            for cve in {match.upper() for match in _TEMPLATE_CVE.findall(text)}:
                checks.setdefault(cve, []).append(template.group(1))
    return {cve: sorted(set(ids))[:5] for cve, ids in checks.items()}


_TEMPLATE_TAGS = re.compile(r"^\s*tags:\s*['\"]?([A-Za-z0-9_,. -]+)", re.MULTILINE)
_TEMPLATE_CODE_STEP = re.compile(r"^(code|javascript|flow):", re.MULTILINE)
# Keep in step with api/scan/nuclei_template_index.py EXPLOIT_CLASS_TAGS.
EXPLOIT_CLASS_TAGS = frozenset({
    "rce", "lfi", "sqli", "deserialization", "ssti", "xxe", "code-injection", "cmdi", "ssrf",
})


def load_template_safety(directory: str | None) -> dict[str, str]:
    """Safety class per template id: ``exploit`` (exploit-class tags or a code/javascript/flow
    step; a verify Scan runs it only with the state-changing tier) or ``probe``."""
    if not directory:
        return {}
    classes: dict[str, str] = {}
    for root, _dirs, files in os.walk(directory):
        for name in files:
            if not name.endswith((".yaml", ".yml")):
                continue
            try:
                with open(os.path.join(root, name), encoding="utf-8", errors="ignore") as handle:
                    text = handle.read(65536)
            except OSError:
                continue
            template = _TEMPLATE_ID.search(text)
            if not template:
                continue
            tags = {tag.strip().lower() for match in _TEMPLATE_TAGS.findall(text) for tag in match.split(",")}
            exploit = bool(tags & EXPLOIT_CLASS_TAGS) or bool(_TEMPLATE_CODE_STEP.search(text))
            if exploit or template.group(1) not in classes:
                classes[template.group(1)] = "exploit" if exploit else "probe"
    return classes


def load_zero_wire_briefings(path: str | None) -> list[dict]:
    """All validated Cloudflare Radar Zero Wire briefings from a downloaded RSS feed."""
    if not path:
        return []
    scripts = os.path.dirname(os.path.abspath(__file__))
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    import zero_wire_intel
    try:
        return zero_wire_intel.load_briefings(path)
    except zero_wire_intel.FeedError as exc:
        raise SystemExit(f"error reading {path}: {exc}")


def load_zero_wire(path: str | None) -> dict[str, dict]:
    """The newest Cloudflare Radar Zero Wire briefing naming each CVE (a downloaded RSS feed)."""
    if not path:
        return {}
    scripts = os.path.dirname(os.path.abspath(__file__))
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    import zero_wire_intel
    return zero_wire_intel.briefings_by_cve(load_zero_wire_briefings(path))


def _nvd_cve_summary(wrapper: dict) -> dict[str, Any]:
    cve = wrapper.get("cve", {}) if isinstance(wrapper, dict) else {}
    products: set[str] = set()
    for criteria, _ in iter_cpe_matches(cve):
        comps = split_cpe23(criteria)
        if len(comps) >= 5:
            prod = unescape_cpe_component(comps[4]).lower()
            if prod and prod not in {"*", "-"}:
                products.add(prod[:120])
    published = str(cve.get("published") or "")[:10] or None
    title = english_description(cve).strip()[:DESCRIPTION_LIMIT] or None
    return {
        "severity": severity_from_metrics(cve),
        "cvss_score": cvss_score_from_metrics(cve),
        "title": title,
        "published": published,
        "products": sorted(products)[:20],
    }


def build_briefing_catalog(
    briefings: list[dict],
    kev: dict[str, dict],
    kev_details: dict[str, dict],
    epss: dict[str, dict],
    checks: dict[str, list[str]],
    safety: dict[str, str] | None,
    nvd_meta: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Compact, prose-free catalog of every validated Zero Wire briefing for snapshot storage."""
    catalog: list[dict[str, Any]] = []
    for briefing in briefings:
        cve_rows: list[dict[str, Any]] = []
        for raw_cve in briefing.get("cves") or []:
            cve_id = str(raw_cve or "").upper()
            if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
                continue
            nvd = nvd_meta.get(cve_id) or {}
            kdet = kev_details.get(cve_id) or {}
            products = list(nvd.get("products") or ())
            if not products and kdet.get("product"):
                products = [kdet["product"]]
            cve_checks = [
                {"kind": "nuclei_template", "id": template,
                 **({"safety": safety[template]} if safety and template in safety else {})}
                for template in checks.get(cve_id, ())
            ]
            row: dict[str, Any] = {
                "id": cve_id,
                "severity": nvd.get("severity") or "unknown",
                **({"cvss_score": nvd["cvss_score"]} if isinstance(nvd.get("cvss_score"), (int, float)) else {}),
                **({"title": nvd.get("title") or kdet.get("title")} if (nvd.get("title") or kdet.get("title")) else {}),
                **({"published": nvd.get("published") or kdet.get("published")} if (nvd.get("published") or kdet.get("published")) else {}),
                **({"products": products[:20]} if products else {}),
                **({"known_exploited": kev[cve_id]} if cve_id in kev else {}),
                **({"epss": epss[cve_id]} if cve_id in epss else {}),
                **({"checks": cve_checks} if cve_checks else {}),
            }
            cve_rows.append(row)
        catalog.append({
            "id": briefing["id"],
            "source": "cloudflare_zero_wire",
            "published": briefing["published"],
            **({"action": briefing["action"]} if briefing.get("action") else {}),
            **({"tags": list(briefing["tags"])} if briefing.get("tags") else {}),
            "cves": cve_rows,
        })
    return catalog


def enrich(advisories: list[dict], kev: dict[str, dict], epss: dict[str, dict],
           checks: dict[str, list[str]], safety: dict[str, str] | None = None,
           briefings: dict[str, dict] | None = None) -> None:
    """Add exploitation context: known exploited (CISA KEV), likelihood (EPSS), the curated
    briefing naming the CVE and the checks the image's own templates carry for it. Metadata only;
    nothing here is executed."""
    for item in advisories:
        cve = str(item.get("cve") or "").upper()
        if briefings and cve in briefings:
            item["briefing"] = briefings[cve]
        if cve in kev:
            item["known_exploited"] = kev[cve]
        if cve in epss:
            item["epss"] = epss[cve]
        if cve in checks:
            item["checks"] = [
                {"kind": "nuclei_template", "id": template,
                 **({"safety": safety[template]} if safety and template in safety else {})}
                for template in checks[cve]
            ]


def build_snapshot(entries: list[dict]) -> dict:
    deduped: dict[str, dict] = {}
    for entry in entries:
        key = json.dumps(
            [entry.get("cve"), entry.get("cpe"), entry.get("version"),
             entry.get("version_start_including"), entry.get("version_start_excluding"),
             entry.get("version_end_including"), entry.get("version_end_excluding")],
            sort_keys=True,
        )
        deduped.setdefault(key, entry)
    advisories = collapse_exact_entries_covered_by_ranges(list(deduped.values()))
    advisories = sorted(
        advisories,
        key=lambda item: (item.get("cve", ""), item.get("cpe", ""),
                          json.dumps({k: v for k, v in item.items() if k.startswith("version")})),
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": utc_now_iso(),
        "source": SOURCE_LABEL,
        "advisories": advisories,
    }


def empty_range(item: dict, compare) -> bool:
    """A range NVD lists that no version can satisfy (start at or after its end), such as
    ``1.5 <= v < 1.5.0``. The matcher could never apply it; keeping it only adds noise."""
    start = item.get("version_start_including") or item.get("version_start_excluding")
    start_open = bool(item.get("version_start_excluding"))
    end = item.get("version_end_excluding") or item.get("version_end_including")
    end_open = bool(item.get("version_end_excluding"))
    if not start or not end:
        return False
    order = compare(str(start), str(end))
    return order > 0 or (order == 0 and (start_open or end_open))


def normalize_snapshot(snapshot: dict) -> dict:
    """Schema v2: each CVE's title once (``titles``), the exact versions NVD lists for one CVE
    and product grouped into one record (``versions``), and no per-record NVD link (it is the CVE
    id's). Same information; the loader re-attaches titles and the matcher reads ``versions``."""
    titles: dict[str, str] = {}
    ranges: list[dict] = []
    grouped: dict[tuple[str, str], dict] = {}
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
    from scanner.scanner_tools.device_advisories import compare_versions

    dropped = 0
    for item in snapshot["advisories"]:
        if empty_range(item, compare_versions):
            dropped += 1
            continue
        cve = str(item.get("cve") or "")
        titles.setdefault(cve, str(item.get("title") or "")[:200])
        row = {key: value for key, value in item.items() if key not in {"title", "reference"}}
        if row.get("version") and not any(row.get(key) for key in RANGE_KEYS):
            product_cpe = ":".join(str(row.get("cpe") or "").split(":")[:5])
            key = (cve, product_cpe)
            group = grouped.get(key)
            if group is None:
                group = {k: v for k, v in row.items() if k not in {"version", "cpe"}}
                group["cpe"] = product_cpe + ":*:*:*:*:*:*:*:*"
                group["versions"] = []
                grouped[key] = group
            if row["version"] not in group["versions"]:
                group["versions"].append(row["version"])
        else:
            ranges.append(row)
    if dropped:
        print(f"dropped {dropped} empty version range(s) NVD lists", file=sys.stderr)
    return {**{k: v for k, v in snapshot.items() if k not in {"advisories", "titles"}},
            "titles": titles, "advisories": ranges + list(grouped.values())}


def merge_into_base(base_path: str, snapshot: dict) -> dict:
    """Refresh an existing snapshot instead of rebuilding it: keep every record of ``base_path``
    and add the newly collected records for CVEs it does not carry yet. A CVE the base already
    carries keeps the base's records, which came from a product-wide query."""
    with open(base_path, encoding="utf-8") as handle:
        base = json.load(handle)
    if not isinstance(base, dict) or base.get("schema_version") != SCHEMA_VERSION:
        raise SystemExit(f"error: {base_path} is not a {SCHEMA_VERSION} snapshot")
    # A vendor-declared range in the base gives way as soon as NVD has analysed the CVE.
    analysed = {str(item.get("cve") or "") for item in snapshot["advisories"]
                if item.get("range_source") != VENDOR_RANGE_SOURCE}
    kept = [item for item in base.get("advisories") or []
            if not (item.get("range_source") == VENDOR_RANGE_SOURCE and str(item.get("cve") or "") in analysed)]
    carried = {str(item.get("cve") or "") for item in kept}
    added = [item for item in snapshot["advisories"] if str(item.get("cve") or "") not in carried]
    print(f"base carries {len(carried)} CVEs; adding {len({item['cve'] for item in added})} new", file=sys.stderr)
    return {**snapshot, "source": base.get("source") or snapshot["source"],
            "titles": {**snapshot["titles"], **(base.get("titles") or {})},
            "advisories": kept + added}


def write_snapshot(snapshot: dict, output_path: str) -> str:
    directory = os.path.dirname(os.path.abspath(output_path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    raw = (json.dumps(snapshot, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
    with open(output_path, "wb") as handle:
        handle.write(raw)
    return hashlib.sha256(raw).hexdigest()


def probe_versions_for(record: dict) -> list[str]:
    """Return candidate versions that should fall INSIDE the advisory's affected range.

    More than one candidate is needed because the loader's conservative
    comparator treats a numeric base as >= its own alpha-suffixed variants
    (e.g. 1.0.1 vs 1.0.1g), so a range's own start boundary is not always
    in-range under that comparator. Exact-version records probe themselves.
    """
    if record.get("version"):
        return [str(record["version"])]
    if isinstance(record.get("versions"), list) and record["versions"]:
        return [str(record["versions"][0])]
    candidates: list[str] = []
    start_including = record.get("version_start_including")
    if start_including:
        candidates.extend([str(start_including), f"{start_including}a"])
    if record.get("version_start_excluding"):
        # Just above an exclusive start (3.20 -> 3.20.1), then far above it.
        candidates.extend([f"{record['version_start_excluding']}.1", "9999"])
    if record.get("version_end_including"):
        candidates.append(str(record["version_end_including"]))
    if record.get("version_end_including") or record.get("version_end_excluding"):
        candidates.append("0")
    candidates.append("1.0")
    return candidates


def self_check(output_path: str, digest: str) -> None:
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
    from scanner.scanner_tools import device_advisories

    loaded = device_advisories.load_verified_snapshot(output_path, digest)
    if loaded.get("status") != "available":
        raise SystemExit(f"self-check failed: loader returned {loaded}")
    records = loaded["advisories"]
    bounded = 0
    promotable = 0
    for record in records:
        if not record.get("versions") and not any(
            record.get(key) not in (None, "", "*", "-") for key in BOUNDED_KEYS
        ):
            raise SystemExit(f"self-check failed: unbounded record {record.get('cve')}")
        bounded += 1
        query_cpe_template = record.get("cpe", "")
        promoted = False
        for version in probe_versions_for(record):
            query_cpe = query_cpe_template
            components = split_cpe23(query_cpe)
            if len(components) >= 6:
                components[5] = version
                query_cpe = ":".join(components)
            matches = device_advisories.match_advisories(
                [record], cpe=query_cpe, product=None, version=version,
                # The generator validates advisory semantics, not network identity provenance.
                identity_evidence_tier="signed_firmware_manifest",
                # A vendor-declared range matches only for a caller that asks for those.
                vendor_ranges=record.get("range_source") == VENDOR_RANGE_SOURCE,
            )
            if matches and matches[0].get("promotable"):
                promoted = True
                break
        if not promoted:
            raise SystemExit(
                f"self-check failed: {record.get('cve')} is not promotable under the real matcher"
            )
        promotable += 1
    print(f"self-check: loader accepted {len(records)} records; "
          f"{bounded} version-bounded; {promotable} promotable under the real matcher")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cpe", action="append", default=[],
                        help="CPE 2.3 match prefix (e.g. cpe:2.3:a:embedthis:goahead); repeatable")
    parser.add_argument("--cve", action="append", default=[],
                        help="explicit NVD CVE id to include; repeatable (fetched, or selected from --from-raw)")
    parser.add_argument("--vendor", action="append", default=[], choices=sorted(EMBEDDED_CPE),
                        help="expand a built-in embedded product name to its CPE list; repeatable")
    parser.add_argument("--from-raw", metavar="DIR", default=None,
                        help="read raw NVD API 2.0 JSON responses from DIR instead of querying the network")
    parser.add_argument("--output", default=None,
                        help="destination path for the snapshot JSON (required unless --verify)")
    parser.add_argument("--verify", metavar="PATH", default=None,
                        help="validate an existing snapshot with the real scanner loader and exit")
    parser.add_argument("--max-per-cpe", type=int, default=50,
                        help="maximum CVEs collected per CPE query (default 50)")
    parser.add_argument("--sleep", type=float, default=6.0,
                        help="seconds between NVD requests (default 6, unauthenticated limit)")
    parser.add_argument("--offline", action="store_true",
                        help="emit only the built-in curated seed; no network access "
                             "(except --fetch-zero-wire-cves, when given)")
    parser.add_argument("--network-services", action="store_true",
                        help="query every built-in network/web service product (NETWORK_SERVICE_CPE)")
    parser.add_argument("--base", metavar="PATH", default=None,
                        help="existing snapshot to refresh: keep its records, add the new CVEs, and "
                             "re-apply --kev/--epss/--templates/--zero-wire to all of them")
    parser.add_argument("--vendor-ranges", action="store_true",
                        help="for a CVE NVD has not analysed, use the affected ranges its publisher "
                             "declared (marked range_source=cna) until NVD lists a configuration")
    parser.add_argument("--kev", metavar="FILE", default=None,
                        help="CISA KEV catalog JSON to mark known exploited CVEs")
    parser.add_argument("--epss", metavar="FILE", default=None,
                        help="FIRST EPSS CSV (or .csv.gz) to add exploit likelihood")
    parser.add_argument("--zero-wire", metavar="FILE", default=None,
                        help="Cloudflare Radar Zero Wire RSS feed: mark the CVEs a briefing names")
    parser.add_argument("--fetch-zero-wire-cves", action="store_true",
                        help="fetch NVD records (best-effort) for Zero Wire CVEs missing from --base; "
                             "the one network access --offline still allows")
    parser.add_argument("--zero-wire-fetch-budget", type=float, default=480.0, metavar="SECONDS",
                        help="stop fetching Zero Wire CVEs from NVD after this long (default 480)")
    parser.add_argument("--templates", metavar="DIR", default=None,
                        help="nuclei templates directory: name the checks that exist for a CVE")
    parser.add_argument("--self-check", action="store_true",
                        help="validate the written file with the real scanner loader")
    args = parser.parse_args(argv)
    if not args.verify and not args.output:
        parser.error("--output is required unless --verify is used")
    if args.verify and (args.offline or args.from_raw or args.cpe or args.cve or args.vendor):
        parser.error("--verify runs standalone; do not combine it with generation options")
    return args


def resolve_allowed_keys(args: argparse.Namespace) -> set[str]:
    allowed = embedded_product_keys()
    for cpes in NETWORK_SERVICE_CPE.values():
        for cpe in cpes:
            key = cpe_product_key(cpe)
            if key:
                allowed.add(key)
    for cpe in args.cpe:
        key = cpe_product_key(cpe)
        if key:
            allowed.add(key)
    return allowed


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.verify:
        with open(args.verify, "rb") as handle:
            digest = hashlib.sha256(handle.read()).hexdigest()
        self_check(args.verify, digest)
        return 0

    if args.offline:
        entries = [dict(entry) for entry in OFFLINE_SEED]
        skipped_unbounded = 0
        skipped_product = 0
        per_cve_counts: dict[str, int] = {"offline_seed": len(entries)}
        zero_result_cpes: list[str] = []
    else:
        allowed_keys = resolve_allowed_keys(args)
        vendor_prefixes = curated_cpe_prefixes(args.cpe) if args.vendor_ranges else None
        entries = []
        skipped_unbounded = 0
        skipped_product = 0
        zero_result_cpes: list[str] = []
        per_cve_counts: dict[str, int] = {}
        raw_index: dict[str, dict] = {}
        if args.from_raw:
            raw_index = load_raw_index(args.from_raw)

        for index, cve_id in enumerate(args.cve, start=1):
            if index > 1 and not args.from_raw:
                time.sleep(args.sleep)
            print(f"[{index}/{len(args.cve)}] {cve_id}", file=sys.stderr)
            if args.from_raw:
                wrapper = raw_index.get(cve_id)
                if wrapper is None:
                    raise SystemExit(f"error: {cve_id} not present in raw responses under {args.from_raw}")
            else:
                try:
                    wrapper = fetch_cve_by_id(cve_id, args.sleep)
                except NvdError as exc:
                    raise SystemExit(f"error querying {cve_id}: {exc}")
            batch, unbounded, product = collect_entries([wrapper], allowed_keys, vendor_prefixes)
            entries.extend(batch)
            skipped_unbounded += unbounded
            skipped_product += product
            per_cve_counts[cve_id] = len(batch)

        cpes = list(args.cpe)
        if args.network_services:
            for service_cpes in NETWORK_SERVICE_CPE.values():
                for cpe in service_cpes:
                    if cpe not in cpes:
                        cpes.append(cpe)
        for vendor in args.vendor:
            for cpe in EMBEDDED_CPE[vendor]:
                if cpe not in cpes:
                    cpes.append(cpe)
        for index, cpe in enumerate(cpes, start=1):
            if index > 1 or args.cve:
                time.sleep(args.sleep)
            print(f"[{index}/{len(cpes)}] {cpe}", file=sys.stderr)
            try:
                if args.from_raw:
                    vulnerabilities = [
                        raw_index[key] for key in sorted(raw_index)
                        if any(
                            cpe_product_key(criteria) == cpe_product_key(cpe)
                            for criteria, _ in iter_cpe_matches(raw_index[key].get("cve", {}))
                        )
                    ]
                else:
                    vulnerabilities = fetch_cves_for_cpe(cpe, args.sleep, max(1, args.max_per_cpe))
            except NvdError as exc:
                raise SystemExit(f"error querying {cpe}: {exc}")
            batch, unbounded, product = collect_entries(vulnerabilities, allowed_keys, vendor_prefixes)
            entries.extend(batch)
            skipped_unbounded += unbounded
            skipped_product += product
            per_cve_counts[cpe] = len(batch)
            if not vulnerabilities:
                zero_result_cpes.append(cpe)
                print("  zero results; dropping", file=sys.stderr)

    if zero_result_cpes and not args.offline:
        print(f"dropped {len(zero_result_cpes)} CPE(s) with zero NVD results: "
              f"{', '.join(zero_result_cpes)}", file=sys.stderr)

    zero_wire_briefings = load_zero_wire_briefings(args.zero_wire)
    if args.zero_wire and not zero_wire_briefings:
        raise SystemExit(
            f"error: --zero-wire ({args.zero_wire}) yielded 0 briefings; refusing to strip existing briefings "
            "and publish an empty catalog"
        )
    nvd_briefing_meta: dict[str, dict[str, Any]] = {}
    if args.fetch_zero_wire_cves and zero_wire_briefings:
        existing_cves: set[str] = {
            str(item.get("cve") or "").upper()
            for item in entries
            if str(item.get("range_source") or "").lower() != "cna"
        }
        if args.base:
            with open(args.base, encoding="utf-8") as handle:
                base_raw = json.load(handle)
            for item in (base_raw.get("advisories") or []) if isinstance(base_raw, dict) else []:
                if isinstance(item, dict) and item.get("cve"):
                    if str(item.get("range_source") or "").lower() != "cna":
                        existing_cves.add(str(item["cve"]).upper())
        # Preserve newest-briefing-first order (never alphabetical sort, which starves new day-0 CVEs
        # behind old CVEs when the per-run NVD budget is bounded).
        missing_zw_cves: list[str] = []
        seen_zw_cves: set[str] = set()
        for briefing in zero_wire_briefings:
            for cid in (briefing.get("cves") or []):
                upper = str(cid).upper()
                if upper and upper not in existing_cves and upper not in seen_zw_cves:
                    seen_zw_cves.add(upper)
                    missing_zw_cves.append(upper)
        if missing_zw_cves:
            allowed_keys = resolve_allowed_keys(args)
            vendor_prefixes = curated_cpe_prefixes(args.cpe) if args.vendor_ranges else None
            print(f"fetching {len(missing_zw_cves)} Zero Wire CVE(s) missing from base via NVD", file=sys.stderr)
            # Best-effort means bounded: one retry per CVE and one budget for the whole pass, so an
            # NVD outage or throttling cannot run the job into its timeout and lose the day's
            # KEV/EPSS/briefing refresh. CVEs left over keep their briefing entry without NVD detail.
            deadline = time.monotonic() + max(0.0, args.zero_wire_fetch_budget)
            for index, cve_id in enumerate(missing_zw_cves, start=1):
                if time.monotonic() >= deadline:
                    print(f"  Zero Wire NVD budget ({args.zero_wire_fetch_budget:.0f}s) spent; "
                          f"skipped {len(missing_zw_cves) - index + 1} CVE(s)", file=sys.stderr)
                    break
                if index > 1:
                    time.sleep(args.sleep)
                try:
                    wrapper = fetch_cve_by_id(cve_id, args.sleep, max_retries=1)
                except NvdError as exc:
                    print(f"  [{index}/{len(missing_zw_cves)}] {cve_id}: NVD lookup skipped ({exc})", file=sys.stderr)
                    continue
                nvd_briefing_meta[cve_id] = _nvd_cve_summary(wrapper)
                batch, unbounded, product = collect_entries([wrapper], allowed_keys, vendor_prefixes)
                entries.extend(batch)
                skipped_unbounded += unbounded
                skipped_product += product
                per_cve_counts[cve_id] = len(batch)
                print(f"  [{index}/{len(missing_zw_cves)}] {cve_id}: {len(batch)} advisory row(s)", file=sys.stderr)

    print(f"collected {len(entries)} bounded advisories; "
          f"skipped {skipped_unbounded} unbounded and {skipped_product} out-of-scope configuration matches",
          file=sys.stderr)
    snapshot = normalize_snapshot(build_snapshot(entries))
    if args.base:
        snapshot = merge_into_base(args.base, snapshot)
        if args.zero_wire:  # a briefing mark is as current as the feed: none outlives it
            for item in snapshot["advisories"]:
                item.pop("briefing", None)
    kev = load_kev(args.kev)
    kev_details = load_kev_details(args.kev)
    epss = load_epss(args.epss)
    checks = load_template_checks(args.templates)
    safety = load_template_safety(args.templates)
    if zero_wire_briefings:
        scripts_dir = os.path.dirname(os.path.abspath(__file__))
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import zero_wire_intel
        zw_by_cve = zero_wire_intel.briefings_by_cve(zero_wire_briefings)
    else:
        zw_by_cve = {}
    enrich(snapshot["advisories"], kev, epss, checks, safety, zw_by_cve)
    if zero_wire_briefings:
        # Backfill briefing catalog metadata from snapshot advisories/titles for CVEs already in --base
        # so multi-briefing older entries do not degrade to severity "unknown" with empty products.
        titles_map = snapshot.get("titles") if isinstance(snapshot.get("titles"), dict) else {}
        fetched_from_nvd = set(nvd_briefing_meta)
        for adv in snapshot.get("advisories") or []:
            if not isinstance(adv, dict):
                continue
            cid = str(adv.get("cve") or "").upper()
            if not cid or cid in fetched_from_nvd:
                continue
            cpe_parts = str(adv.get("cpe") or "").split(":")
            product = cpe_parts[4].lower() if len(cpe_parts) > 4 and cpe_parts[4] not in ("", "*") else ""
            meta = nvd_briefing_meta.setdefault(cid, {"products": []})
            if not meta.get("severity") and adv.get("severity"):
                meta["severity"] = adv["severity"]
            if meta.get("cvss_score") is None and isinstance(adv.get("cvss_score"), (int, float)):
                meta["cvss_score"] = adv["cvss_score"]
            if not meta.get("title"):
                title = adv.get("title") or titles_map.get(cid)
                if title:
                    meta["title"] = str(title)[:240]
            if not meta.get("published") and adv.get("published"):
                meta["published"] = adv["published"]
            if product and product not in meta["products"]:
                meta["products"].append(product)
        snapshot["briefings"] = build_briefing_catalog(
            zero_wire_briefings, kev, kev_details, epss, checks, safety, nvd_briefing_meta,
        )
    digest = write_snapshot(snapshot, args.output)
    for name, count in per_cve_counts.items():
        print(f"  {count:4d}  {name}", file=sys.stderr)
    print(f"wrote {args.output} ({len(snapshot['advisories'])} advisories)")
    print(f"SHA-256: {digest}")
    print("Operator override:")
    print(f"DEVICE_INTEL_DB_PATH={os.path.abspath(args.output)}")
    print(f"DEVICE_INTEL_DB_SHA256={digest}")
    if args.self_check:
        self_check(args.output, digest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
