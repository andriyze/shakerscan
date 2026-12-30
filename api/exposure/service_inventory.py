"""Read-only service projections. Observations never grant scope or prove a CVE.

Identity includes the owning target, observed address, transport, port and any
positively observed virtual-host origin. Do not collapse these to a root domain.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import ipaddress
import json
import re
from typing import Any, Mapping
from urllib.parse import urlsplit, urlunsplit
import uuid

try:
    from scanner_tools.host_names import HostNameError, canonical_host
except ModuleNotFoundError:  # package import
    from scanner.scanner_tools.host_names import HostNameError, canonical_host
try:
    from scanner_tools.corporate_identity import identities_from_fingerprint
    from scanner_tools import web_identity
except ModuleNotFoundError:  # package import
    from scanner.scanner_tools.corporate_identity import identities_from_fingerprint
    from scanner.scanner_tools import web_identity
try:
    from scanner_tools.service_identity import identity_fields
except ModuleNotFoundError:  # package import
    from scanner.scanner_tools.service_identity import identity_fields
from . import service_components

SCHEMA_VERSION = "service-intelligence/v1"
SERVICE_NAMESPACE = uuid.UUID("e4089322-9875-4dca-a92d-60be1c2694a1")
MAX_EVIDENCE = 12
MAX_HISTORY = 12
STALE_AFTER = timedelta(days=7)
_SERVER_PRODUCT_VERSION = re.compile(
    r'^([A-Za-z][A-Za-z0-9_.-]{0,79})/([0-9][0-9A-Za-z._+~-]{0,40})(?:[ \t].*)?$'
)


def object_value(value: Any) -> dict[str, Any]:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, TypeError):
            return {}
    return dict(value) if isinstance(value, Mapping) else {}


def text(value: Any, limit: int = 200) -> str:
    """Bound untrusted labels, including terminal and bidi control characters."""
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        return ""
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", "", str(value))[:limit]


def http_server_identity(value: Any) -> tuple[str | None, str | None]:
    """Read an explicit Server product/version pair; never infer a missing version."""
    label = text(value) or None
    if (not isinstance(value, str) or len(value) > 200
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        return label, None
    match = _SERVER_PRODUCT_VERSION.fullmatch(value.strip())
    return (match.group(1), match.group(2)) if match else (label, None)


def timestamp(value: Any) -> datetime | None:
    try:
        result = value if isinstance(value, datetime) else datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return result.replace(tzinfo=timezone.utc) if result.tzinfo is None else result.astimezone(timezone.utc)
    except (ValueError, TypeError, OverflowError):
        return None


def origin(value: Any) -> str | None:
    """Canonical exact HTTP origin; never return userinfo, paths or query secrets."""
    try:
        raw = str(value or "")
        if any(ord(c) < 32 for c in raw) or "\\" in raw:
            return None
        parts = urlsplit(raw)
        if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
            return None
        if parts.username is not None or parts.password is not None:
            return None
        host = parts.hostname.lower().rstrip(".")
        try:
            host = canonical_host(host)
        except HostNameError:
            return None
        if any(c.isspace() for c in host) or "%" in host or len(host) > 253:
            return None
        port = parts.port
        if port is not None and not 1 <= port <= 65535:
            return None
        if ":" in host:
            host = f"[{ipaddress.ip_address(host)}]"
        elif not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host) or any(
            not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
            for label in host.split(".")
        ):
            return None
        if port is not None and port != (443 if parts.scheme.lower() == "https" else 80):
            host += f":{port}"
        return urlunsplit((parts.scheme.lower(), host, "", "", ""))
    except (ValueError, TypeError, UnicodeError):
        return None


def address(value: Any) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        return None


def port_number(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return None
    if not re.fullmatch(r"[0-9]{1,5}", str(value)):
        return None
    port = int(value)
    return port if 1 <= port <= 65535 else None


def _cpe_list(value: Any) -> list[str]:
    values = value if isinstance(value, (list, tuple)) else [value]
    return sorted({text(item, 500) for item in values[:16] if isinstance(item, str) and item.startswith(("cpe:2.3:", "cpe:/"))})


# Words a scanner appends to a product name to say what kind of server it is.
_SERVER_WORDS = frozenset({"ssh", "sshd", "smtp", "smtpd", "ftpd", "httpd", "server", "key-value", "store"})


def _product_name(value: Any) -> str:
    words = text(value).casefold().split()
    while len(words) > 1 and words[-1] in _SERVER_WORDS:
        words.pop()
    return " ".join(words)


def _same_version(left: Any, right: Any) -> bool:
    """``8.9p1 Ubuntu 3ubuntu0.6`` and ``8.9p1`` are one release, described at two depths."""
    if text(left).casefold() == text(right).casefold():
        return True
    first, first_package, _ = service_components.web_identity.split_package_version(left)
    second, second_package, _ = service_components.web_identity.split_package_version(right)
    return bool(first and first == second and not (first_package and second_package))


def _device_provenance(row: Mapping[str, Any]) -> dict[str, Any]:
    """Keep provider credit and disagreement local to the retained observation."""
    sources = object_value(row.get("field_sources"))
    fields = {
        key: sources[key] if sources.get(key) in ("nmap", "naabu", "native_protocol_adapters") else "unknown"
        for key in ("state", "service_name", "product", "version", "cpe") if row.get(key)
        and (key != "service_name" or str(row[key]).lower() != "unknown")
    }
    provenance: dict[str, Any] = {"field_sources": fields}
    adapter = object_value(row.get("adapter_claim"))
    if adapter.get("status") == "identified":
        identity = identity_fields(adapter)
        provenance["adapter_claim"] = {
            key: identity[key] for key in ("protocol", "product", "version", "version_reported", "version_basis")
        }
        provenance["conflicting_fields"] = [
            key for key, same in (
                ("product", lambda a, b: _product_name(a) == _product_name(b)), ("version", _same_version),
            ) if row.get(key) and identity[key] and not same(row[key], identity[key])
        ]
    return provenance


def normalized_observation(raw: Mapping[str, Any]) -> dict[str, Any] | None:
    """Allowlisted network and positive HTTP evidence, never port-number guesses."""
    row = dict(raw)
    kind = row.get("kind")
    app_origin = origin(row.get("web_origin"))
    network_address = address(row.get("address"))
    components: list[dict[str, Any]] = []
    names: tuple[str | None, str | None] = (None, None)
    if kind == "request_replay":
        # The requested collection URL does not prove a service was reached.
        # Project only the final URL and connected address from the worker receipt.
        status = row.get("status_code")
        network_address = address(row.get("connected_address"))
        app_origin = origin(row.get("final_url"))
        if (type(status) is not int or not 100 <= status <= 599
                or network_address is None or app_origin is None):
            return None
        parts = urlsplit(app_origin)
        row = {
            "state": "open", "transport": "tcp",
            "port": parts.port or (443 if parts.scheme == "https" else 80),
            "service": parts.scheme, "method": "http_response",
            "encrypted": parts.scheme == "https",
        }
    elif kind in {"http_observation", "http_fingerprint"}:
        request, response = object_value(row.get("request")), object_value(row.get("response"))
        status = response.get("status") if kind == "http_observation" else row.get("status")
        if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
            return None
        # A redirect response does not prove the destination's service was reached.
        app_origin = origin(request.get("origin") if kind == "http_observation" else row.get("url"))
        if app_origin is None:
            return None
        parts = urlsplit(app_origin)
        network_address = address(request.get("pinned_address") or row.get("pinned_address") or row.get("address"))
        product, version = http_server_identity(row.get("webserver"))
        names = _request_names(app_origin)
        if kind == "http_fingerprint":
            # Several components per origin and base path; each keeps its own evidence.
            components = [c for c in map(service_components.sanitized,
                                         web_identity.components_from_fingerprint(row)) if c]
        if kind == "http_fingerprint" and not version:
            # A corporate product whose fingerprint read an exact version names the application
            # behind the listener better than a version-less Server banner does.
            versioned = [item for item in identities_from_fingerprint(row) if item.get("version")]
            if versioned:
                product, version = versioned[0]["product"], versioned[0]["version"]
        row = {
            "state": "open", "transport": "tcp",
            "port": parts.port or (443 if parts.scheme == "https" else 80),
            "service": parts.scheme, "product": product,
            "method": "http_response", "version": version,
            "encrypted": parts.scheme == "https",
        }
    elif kind == "http_component":
        # A product recipe's claims (``web.identify``): the connected address and the request's
        # Host/SNI are part of the claim, the product label comes from the catalogue.
        app_origin = origin(row.get("url"))
        network_address = address(row.get("connected_address"))
        status = row.get("status")
        claim = service_components.sanitized(row)
        if app_origin is None or claim is None or (status is not None and (
                type(status) is not int or not 100 <= status <= 599)):
            return None
        parts = urlsplit(app_origin)
        components = [claim]
        names = _request_names(app_origin)
        row = {
            "state": "open", "transport": "tcp",
            "port": parts.port or (443 if parts.scheme == "https" else 80),
            "service": parts.scheme, "method": "http_response",
            "encrypted": parts.scheme == "https",
        }
    elif kind not in {"service", "open_port", "device_service"}:
        return None
    port = port_number(row.get("port"))
    transport = str(row.get("transport") or "").lower()
    state = str(row.get("state") or ("open" if kind == "open_port" else "unknown")).lower()
    if port is None or transport not in {"tcp", "udp"}:
        return None
    if network_address is None and app_origin is None and kind != "device_service":
        return None
    method = text(row.get("method") or row.get("detection_method"), 40) or None
    service = text(row.get("service") or row.get("service_name"), 80).lower() or "unknown"
    if kind in {"service", "device_service"}:
        product, version = service_components.web_identity.network_identity(row.get("product"), row.get("version"))
        row.update(product=product or None, version=version or None)
    # A discovery-only device row can have no detection method at all. Classify
    # it by the evidence present, regardless of which tool supplied the state.
    state_only = (kind == "device_service" and service == "unknown" and not method
                  and not any(row.get(key) for key in ("protocol", "product", "version", "cpe")))
    if method == "table" or kind == "open_port" or state_only:
        identity_basis = "port_hint"
        service = "unknown"
        row.update(service_name=None, product=None, version=None, cpe=[])
    else:
        identity_basis = "http_response" if method == "http_response" else "network_fingerprint"
    provenance = _device_provenance(row) if kind == "device_service" else {}
    if provenance.get("conflicting_fields"):
        # The adapter's build belongs to its own claim. Keep it in evidence,
        # never on the other product's service row or software component.
        row.update(version_reported=None, version_basis=None, _conflicts=provenance["conflicting_fields"])
    if app_origin:
        parts = urlsplit(app_origin)
        if transport != "tcp" or port != (parts.port or (443 if parts.scheme == "https" else 80)):
            app_origin = None
    confidence = row.get("confidence")
    if isinstance(confidence, bool) or not isinstance(confidence, int) or not 0 <= confidence <= 10:
        confidence = None
    # Protocol, version build and authentication are separate claims (service_identity); a
    # port hint carries none of them, and authentication defaults to "not tested".
    identity = identity_fields(row if identity_basis != "port_hint" else {})
    if kind in {"service", "device_service"} and identity_basis != "port_hint":
        # A retained Hunt projection carries the components its own normalization produced.
        carried = row.get("components") if isinstance(row.get("components"), list) else []
        components = [c for c in map(service_components.sanitized, carried[:24]) if c]
        if identity_basis == "network_fingerprint":
            components = [c for c in (service_components.network_component(row),) if c] + components
        elif components:
            # A projected HTTP receipt keeps its validated origin, never raw Host/SNI fields.
            names = _request_names(app_origin)
    return {
        **provenance,
        "address": network_address, "transport": transport, "port": port,
        "application_origin": app_origin, "state": state,
        "service": service, "product": text(row.get("product")) or None,
        "version": text(row.get("version"), 120) or None,
        "cpes": _cpe_list(row.get("cpe")),
        "identity_basis": identity_basis, "detection_method": method,
        "detection_confidence": confidence,
        "encrypted": row.get("encrypted") if isinstance(row.get("encrypted"), bool) else True if row.get("tunnel") in {"ssl", "tls"} else None,
        "tunnel": text(row.get("tunnel"), 40) or None,
        "_distribution": row.get("distribution") if row.get("distribution") in service_components.DISTRIBUTIONS else None,
        "protocol": identity["protocol"],
        "version_reported": identity["version_reported"],
        "version_basis": identity["version_basis"],
        "authentication": identity["authentication"],
        "authentication_proof": identity["authentication_proof"],
        "components": components,
        "_host": names[0], "_sni": names[1],
    }


def _request_names(app_origin: str | None) -> tuple[str | None, str | None]:
    """The Host name an HTTP observation asked for, and its TLS SNI name (HTTPS only)."""
    if not app_origin:
        return None, None
    parts = urlsplit(app_origin)
    host = parts.hostname
    if host and ":" in host:
        host = f"[{host}]"
    sni = host if parts.scheme == "https" and host and not host.startswith("[") and address(host) is None else None
    return host, sni


def service_id(target: Mapping[str, Any], observation: Mapping[str, Any]) -> str:
    context = [
        str(target["kind"]), str(target["id"]), observation.get("address"),
        observation["transport"], observation["port"], observation.get("application_origin"),
    ]
    # Device identity survives DHCP, but observations with unknown addresses must
    # not be re-bound silently after an operator changes the device locator.
    if target["kind"] == "device":
        context.append(observation.get("locator_generation"))
    return str(uuid.uuid5(SERVICE_NAMESPACE, json.dumps(context, separators=(",", ":"))))


def build_inventory(target: Mapping[str, Any], sources: list[dict[str, Any]], *, now: datetime | None = None) -> tuple[list[dict[str, Any]], int]:
    now = now or datetime.now(timezone.utc)
    services: dict[str, dict[str, Any]] = {}
    rejected = 0
    # Chronology, not input order, decides current observations. Fingerprints win
    # ties with same-run open-port hints without overwriting later unknown identity.
    entries: list[tuple[datetime, int, dict[str, Any], dict[str, Any]]] = []
    for source in sources:
        when = timestamp(source.get("observed_at")) or datetime.min.replace(tzinfo=timezone.utc)
        for raw in source.get("observations", []):
            if not isinstance(raw, Mapping):
                rejected += 1
                continue
            item = normalized_observation(raw)
            if item is None:
                rejected += 1
                continue
            item["locator_generation"] = source.get("locator_generation")
            rank = 0 if raw.get("kind") == "open_port" else 1
            entries.append((when, rank, item, source))
    # A Hunt for a former locator can finish after the current Scan. Retain its
    # evidence first and use chronology only within each binding.
    entries.sort(key=lambda entry: (not entry[3].get("historical_locator"), entry[0], entry[1],
                                    str(entry[3].get("ref") or "")))
    # The component history retains earlier versions. Never use that history to fill
    # a gap in a new receipt, even if it has the same timestamp or reference.
    primary: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
    for when, _, item, source in entries:
        sid = service_id(target, item)
        observed_at = when.isoformat() if when.year > 1 else None
        evidence = {
            "ref": text(source.get("ref"), 200),
            "scan_id": text(source.get("scan_id"), 80) or None,
            "hunt_id": text(source.get("hunt_id"), 80) or None,
            "action_id": text(source.get("action_id"), 200) or None,
            "sha256": text(source.get("sha256"), 64) or None,
            "observed_at": observed_at,
            "vantage": text(source.get("vantage"), 120) or None,
            "status": text(source.get("status"), 40) or "unknown",
        }
        claims = item.pop("components", [])
        # Scope provenance to this receipt so a later observation cannot inherit it.
        for key in ("adapter_claim", "field_sources", "conflicting_fields"):
            if key in item:
                evidence[key] = item.pop(key)
        context = service_components.provenance_context(item, evidence)
        item.pop("_host", None), item.pop("_sni", None), item.pop("_distribution", None)
        record = services.get(sid)
        history = {key: item.get(key) for key in ("service", "product", "version", "state")}
        named = None
        if claims and not (item["product"] or item["version"]):
            named = min(claims, key=service_components.display_priority)
            history.update(product=named["product"], version=named["version"])
        history.update({"observed_at": observed_at, "evidence_ref": evidence["ref"]})
        historical = bool(source.get("historical_locator"))
        if historical:
            history["historical_locator"] = evidence["historical_locator"] = True
        if record is None or record["historical_locator"] != historical:
            # The same endpoint can recur after a locator change. Keep the audit
            # trail, but no prior components, package versions or freshness clocks.
            previous = record or {}
            record = {"id": sid, "target_id": str(target["id"]), "target_kind": target["kind"],
                      "evidence": previous.get("evidence", []), "history": previous.get("history", []),
                      "evidence_truncated": previous.get("evidence_truncated", False),
                      "first_seen_at": observed_at, "identity_observed_at": None}
            services[sid] = record
            primary.pop(sid, None)
        # A status alone confirms presence without dating an old build as current.
        status_only = (
            item["identity_basis"] == "http_response"
            and item["service"] == record.get("service")
            and not (claims or item["product"] or item["version"])
            and bool(record.get("product") or record.get("version"))
        )
        if item["identity_basis"] != "port_hint" and not status_only:
            record.update(item)
            record["identity_observed_at"] = observed_at
            if named:
                held = primary.get(sid)
                if held and held[0] is source:
                    named = min(named, held[1], key=service_components.display_priority)
                primary[sid] = (source, named)
                record["product"], record["version"] = named["product"], named["version"]
            else:
                primary.pop(sid, None)
        elif "identity_basis" not in record:
            record.update(item)
        else:
            record["state"] = item["state"]
        record["last_seen_at"] = observed_at
        service_components.merge(record, claims, context, stale_after=STALE_AFTER)
        if evidence not in record["evidence"]:
            record["evidence"].append(evidence)
        if history not in record["history"]:
            record["history"].append(history)
        if len(record["evidence"]) > MAX_EVIDENCE or len(record["history"]) > MAX_HISTORY:
            record["evidence_truncated"] = True
        record["evidence"] = record["evidence"][-MAX_EVIDENCE:]
        record["history"] = record["history"][-MAX_HISTORY:]
        record["observation_status"] = evidence["status"]
        record["historical_locator"] = historical
    for record in services.values():
        last_seen, identified = timestamp(record["last_seen_at"]), timestamp(record["identity_observed_at"])
        record["freshness"] = "unknown" if last_seen is None else "stale" if now - last_seen > STALE_AFTER else "recent"
        record["identity_stale"] = identified is None or now - identified > STALE_AFTER
        record["presence"] = "observed_open" if record["state"] == "open" else "inconclusive" if record["state"] in {"open|filtered", "unknown"} else "not_observed"
        record["binding_status"] = "observation_only"
        if record.pop("historical_locator", False) or (target["kind"] == "device" and record.get("locator_generation") != target.get("locator_generation")):
            record["binding_status"] = "historical_locator"
        service_components.finalize(record, now=now, stale_after=STALE_AFTER)
        record["findings"] = []
        record["cve_candidates"] = []
        record["activities"] = []
    return sorted(services.values(), key=lambda s: (s["transport"], s["port"], s.get("address") or "", s.get("application_origin") or "")), rejected


def attach_findings(target: Mapping[str, Any], services: list[dict[str, Any]], findings: list[dict[str, Any]]) -> int:
    """Attach by exact subject and origin/service evidence, never domain + path."""
    unlinked = 0
    target_field = "device_target_id" if target["kind"] == "device" else "target_id"
    for raw in findings:
        finding = object_value(raw)
        if str(finding.get(target_field) or "") != str(target["id"]):
            continue
        locus = origin(finding.get("url"))
        evidence = object_value(finding.get("evidence"))
        matches = []
        for service in services:
            if service["binding_status"] == "historical_locator":
                continue
            exact_service = str(evidence.get("service_id") or "") == service["id"]
            exact_origin = bool(locus and locus == service.get("application_origin"))
            if exact_service or exact_origin:
                matches.append(service)
        # Without a pinned address a finding cannot choose among multiple
        # observed backends serving the same origin. Leave it target-scoped.
        raw_pinned = evidence.get("pinned_address") or evidence.get("connect_address")
        pinned = address(raw_pinned) if raw_pinned else None
        if raw_pinned or len(matches) > 1:
            matches = [s for s in matches if pinned and s.get("address") == pinned]
        if len(matches) != 1:
            unlinked += 1
            continue
        matches[0]["findings"].append({
            "id": text(str(finding.get("id") or ""), 80), "title": text(finding.get("title"), 300),
            "severity": text(finding.get("severity"), 30), "status": text(finding.get("status"), 40),
            # Render upstream proof verbatim; do not manufacture another predicate.
            "proof_state": text(finding.get("proof_state"), 60) or None,
            "last_verification_verdict": text(finding.get("last_verification_verdict"), 60) or None,
        })
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for service in services:
        if len(service["findings"]) > 1:
            service["findings"].sort(key=lambda item: severity_order.get(str(item.get("severity") or "").lower(), 5))
    return unlinked
