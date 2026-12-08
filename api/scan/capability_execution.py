"""Canonical contracts for executable capabilities owned by one Scan."""

from __future__ import annotations

from dataclasses import replace
import hashlib
import json
import re
from types import MappingProxyType
from typing import Any, Mapping
import urllib.parse

try:
    from runtime.capability_registry import CapabilitySpec
    from runtime.models import PreparedExecution, ScanPolicy, TargetBinding
except ModuleNotFoundError:  # package imports in host-side tests
    from ..runtime.capability_registry import CapabilitySpec
    from ..runtime.models import PreparedExecution, ScanPolicy, TargetBinding

from .known_endpoints import KnownEndpointSyntaxError, normalize_known_endpoint

try:
    from scanner_tools.url_redaction import redact_path
except ModuleNotFoundError:  # package imports in host-side tests
    from scanner.scanner_tools.url_redaction import redact_path


class ScanCapabilityContractError(ValueError):
    """A capability cannot execute within its immutable Scan authority."""


# Stable, deliberately small TCP service set used by deterministic Scan. Hunt can
# request broader registry profiles, but Scan divides its exact port ceiling
# between discovery and follow-up fingerprinting instead of hiding an unbounded
# second pass inside the scanner subprocess.
CANONICAL_SCAN_NETWORK_PORTS: tuple[int, ...] = (
    21, 22, 25, 53, 80, 110, 143, 443, 445, 587, 993, 995,
    1433, 1521, 1883, 3000, 3306, 5432, 6379, 8080, 8443, 8883, 9200,
)


def _budget_integer(
    budget: Mapping[str, Any], name: str, *, allow_zero: bool = False,
) -> int:
    value = budget.get(name)
    if isinstance(value, bool):
        raise ScanCapabilityContractError(f"Scan {name} must be an integer")
    try:
        normalized = int(value)
    except (TypeError, ValueError) as exc:
        raise ScanCapabilityContractError(f"Scan {name} must be an integer") from exc
    if normalized < (0 if allow_zero else 1):
        qualifier = "non-negative" if allow_zero else "positive"
        raise ScanCapabilityContractError(
            f"Scan {name} must be a {qualifier} integer"
        )
    return normalized


def scan_network_capability_allocation(
    budget: Mapping[str, Any],
    *,
    available_address_count: int,
    reserved_tcp_ports: int = 0,
) -> dict[str, Any]:
    """Partition exact Scan ceilings across port discovery and fingerprinting."""
    addresses = int(available_address_count)
    if addresses <= 0:
        raise ScanCapabilityContractError(
            "network discovery requires at least one bound address"
        )
    endpoints = _budget_integer(budget, "max_endpoints")
    ports = _budget_integer(budget, "max_tcp_ports")
    reserve = max(0, min(ports - 1, int(reserved_tcp_ports)))
    ports -= reserve
    wall = _budget_integer(budget, "max_tool_wall_seconds")
    can_fingerprint = endpoints >= 2 and ports >= 2 and wall >= 2
    passes = 2 if can_fingerprint else 1
    address_count = min(
        addresses,
        max(1, endpoints // passes),
        max(1, ports // passes),
    )
    port_capacity = max(1, ports // passes)
    ports_per_address = max(1, port_capacity // address_count)
    selected_ports = CANONICAL_SCAN_NETWORK_PORTS[
        :min(len(CANONICAL_SCAN_NETWORK_PORTS), ports_per_address)
    ]
    attempt_count = len(selected_ports) * address_count
    first_wall = max(1, wall // passes)
    result: dict[str, Any] = {
        "address_count": address_count,
        "reserved_tcp_ports": reserve,
        "ports": selected_ports,
        "port_discovery_limits": {
            "hosts_attempted": address_count,
            "tcp_ports_attempted": attempt_count,
            "tool_wall_seconds": first_wall,
        },
        "fingerprint_limits": None,
    }
    if can_fingerprint:
        result["fingerprint_limits"] = {
            "hosts_attempted": address_count,
            "tcp_ports_attempted": attempt_count,
            "tool_wall_seconds": wall - first_wall,
        }
    return result


# Discovery is what decides whether anything else has work. Its reservations were
# fixed constants sized for the smallest profile and applied to every profile, so
# a thorough Scan authorizing 60,000 requests spent 1,778 of them -- 3% -- and a
# real site's crawl returned a single route. Each producer keeps its old constant
# as the floor and scales toward a reviewed ceiling with the authority the
# operator actually granted. Throughput is unchanged: the tools derive their rate
# from the reservation, so a larger grant buys a longer look, not a louder one.
SCAN_DISCOVERY_CAPABILITY_SCALING: Mapping[str, Mapping[str, tuple[int, int]]] = (
    MappingProxyType({
        "web.crawl": MappingProxyType({
            # dimension: (ceiling, divisor of the matching Scan ceiling)
            # The divisor is the backbone share these producers have always
            # taken; only the ceiling moved. The request ceiling tracks what the
            # unchanged polite crawl rate can emit in the wall time it holds:
            # 5 requests/s over the crawler's reviewed 600-second time box. A
            # 300-second ceiling stopped Balanced and Thorough at the same 1,500
            # while every other discovery producer scaled between them.
            "http_requests": (3_000, 10),
            "tool_wall_seconds": (600, 10),
        }),
        "web.browser_crawl": MappingProxyType({
            "http_requests": (2_400, 10),
            "tool_wall_seconds": (400, 10),
            # A browser crawl that reserves no browser actions cannot be metered
            # against the browser ceiling at all: every Scan measured browser
            # actions 0 of 3,000 while the crawl was driving a real Chromium.
            "browser_actions": (400, 10),
        }),
        "web.content_discover": MappingProxyType({
            "http_requests": (6_000, 10),
            "tool_wall_seconds": (450, 10),
        }),
        # recon_active: half the Scan's host grant asks DNS names (the bundled list holds about
        # two hundred labels per root); parameter discovery scales with requests like content
        # discovery. Virtual-host discovery keeps its fixed registry hold.
        "dns.enumerate": MappingProxyType({
            "hosts_attempted": (512, 2),
            "tool_wall_seconds": (300, 20),
        }),
        "web.param_discover": MappingProxyType({
            "http_requests": (2_400, 20),
            "tool_wall_seconds": (450, 20),
        }),
    })
)
_SCAN_CEILING_FOR_DIMENSION: Mapping[str, str] = MappingProxyType({
    "http_requests": "max_http_requests",
    "tool_wall_seconds": "max_tool_wall_seconds",
    "browser_actions": "max_browser_actions",
    "hosts_attempted": "max_hosts",
})


def scan_discovery_reservation(
    budget: Mapping[str, Any] | Any,
    capability_name: str,
    *,
    registry_cost: Mapping[str, int],
) -> dict[str, int] | None:
    """Raise a discovery producer's fixed reservation toward the granted authority.

    Never below the constant the capability has always reserved, so a small Scan
    plans exactly as it did, and never above the reviewed ceiling.
    """
    scaled = scan_discovery_capability_allocation(budget, capability_name)
    if scaled is None:
        return None
    merged = dict(registry_cost)
    for dimension, amount in scaled.items():
        merged[dimension] = max(int(merged.get(dimension, 0)), int(amount))
    return merged


def scan_discovery_capability_allocation(
    budget: Mapping[str, Any] | Any, capability_name: str,
) -> dict[str, int] | None:
    """Scale one discovery producer's reservation with the granted authority.

    Accepts either the ``max_*`` mapping the V1 allocators are given or a typed
    ``ScanBudget``, so both engines read one scaling table.
    """
    scaling = SCAN_DISCOVERY_CAPABILITY_SCALING.get(str(capability_name))
    if not scaling:
        return None
    if not isinstance(budget, Mapping):
        budget = {
            name: getattr(budget, name)
            for name in _SCAN_CEILING_FOR_DIMENSION.values()
            if hasattr(budget, name)
        }
    allocation: dict[str, int] = {}
    for dimension, (ceiling, divisor) in scaling.items():
        granted = _budget_integer(
            budget, _SCAN_CEILING_FOR_DIMENSION[dimension], allow_zero=True,
        )
        # The same share of the grant as before, so a small Scan still keeps its
        # backbone; the ceiling is what rose, so a large one is actually spent.
        allocation[dimension] = min(ceiling, max(1, granted // divisor)) if granted else 0
    return allocation


def scan_template_capability_allocation(
    budget: Mapping[str, Any],
) -> dict[str, int] | None:
    """Return the complete conservative Nuclei profile or skip it."""
    http = _budget_integer(budget, "max_http_requests")
    wall = _budget_integer(budget, "max_tool_wall_seconds")
    if http < 4_000 or wall < 300:
        return None
    return {
        "http_requests": 4_000,
        "tool_wall_seconds": 300,
    }


def scan_web_probe_capability_allocation(
    budget: Mapping[str, Any],
    *,
    preserve_http_requests: int = 1,
    preserve_tool_wall_seconds: int = 1,
) -> dict[str, int] | None:
    """Reserve HTTPX while preserving capacity for later canonical stages."""
    http = _budget_integer(budget, "max_http_requests")
    wall = _budget_integer(budget, "max_tool_wall_seconds")
    preserved_http = max(1, int(preserve_http_requests))
    preserved_wall = max(1, int(preserve_tool_wall_seconds))
    if http <= preserved_http or wall <= preserved_wall:
        return None
    return {
        "http_requests": 1,
        "tool_wall_seconds": min(30, wall - preserved_wall),
    }


def scan_http_baseline_capability_allocation(
    budget: Mapping[str, Any],
) -> dict[str, int] | None:
    """Reserve one read-only base request and its bounded redirect chain."""
    http = _budget_integer(budget, "max_http_requests")
    wall = _budget_integer(budget, "max_tool_wall_seconds")
    if http < 4 or wall < 1:
        return None
    return {
        "http_requests": 4,
        "tool_wall_seconds": min(15, wall),
    }


def scan_dns_posture_capability_allocation(
    budget: Mapping[str, Any],
) -> dict[str, int] | None:
    """Reserve five bound DNS names and the fixed query-plan wall time."""
    hosts = _budget_integer(budget, "max_endpoints")
    wall = _budget_integer(budget, "max_tool_wall_seconds")
    if hosts < 5 or wall < 1:
        return None
    return {
        "hosts_attempted": 5,
        "tool_wall_seconds": min(15, wall),
    }


def scan_web_crawl_capability_allocation(
    budget: Mapping[str, Any],
) -> dict[str, int] | None:
    """Reserve a bounded crawl slice while retaining the Scan backbone."""
    http = _budget_integer(budget, "max_http_requests")
    wall = _budget_integer(budget, "max_tool_wall_seconds")
    if http < 4 or wall < 4:
        return None
    return scan_discovery_capability_allocation(budget, "web.crawl")


def scan_content_discovery_capability_allocation(
    budget: Mapping[str, Any],
) -> dict[str, int] | None:
    """Reserve one fixed-wordlist discovery slice inside Scan ceilings."""
    http = _budget_integer(budget, "max_http_requests")
    wall = _budget_integer(budget, "max_tool_wall_seconds")
    if http < 4 or wall < 4:
        return None
    return scan_discovery_capability_allocation(budget, "web.content_discover")


# TCP connections one TLS origin/address pair may open: four stdlib handshakes (TLS 1.2, TLS 1.3,
# default negotiation, trust), the raw legacy-protocol/weak-suite/posture probes
# (capabilities/tls_legacy_probe.PROBE_COUNT = 9), and the TLS 1.3 PQC/key-exchange probes
# (capabilities/tls_pqc_probe.PQC_PROBE_COUNT = 2); a test pins these together.
TLS_CONNECTIONS_PER_PAIR = 15
# The four stdlib handshakes alone. A Scan whose TCP authority cannot pay for the legacy probes on
# every pair still inspects the certificate and modern protocols; the probes are skipped and the
# observation says so (``legacy_probes_skipped``), rather than the whole TLS action being skipped.
TLS_HANDSHAKE_CONNECTIONS_PER_PAIR = 4


def tls_connections_per_pair(tcp_ports: int, pairs: int) -> int:
    """The connections each pair is reserved: with the legacy probes when affordable, else the
    handshakes only."""
    return (
        TLS_CONNECTIONS_PER_PAIR if int(tcp_ports) >= max(1, int(pairs)) * TLS_CONNECTIONS_PER_PAIR
        else TLS_HANDSHAKE_CONNECTIONS_PER_PAIR
    )


def tls_legacy_probes_affordable(allocation: Mapping[str, Any], pairs: int) -> bool:
    """True when a TLS allocation pays for the legacy-protocol/weak-suite probes on every pair.

    A TCP budget that pays only for the handshakes still inspects every pair, without those
    probes (the observation records the skip)."""
    return int(allocation.get("tcp_ports_attempted") or 0) >= TLS_CONNECTIONS_PER_PAIR * max(0, int(pairs))


def scan_tls_capability_allocation(
    budget: Mapping[str, Any],
    *,
    origin_count: int = 1,
    address_count: int = 1,
) -> dict[str, int] | None:
    """Reserve the complete typed TLS profile for every frozen origin/address pair."""
    tcp_ports = _budget_integer(budget, "max_tcp_ports")
    wall = _budget_integer(budget, "max_tool_wall_seconds")
    pairs = max(0, int(origin_count)) * max(0, int(address_count))
    required_tcp = pairs * tls_connections_per_pair(tcp_ports, pairs)
    required_wall = pairs * 15
    if pairs < 1 or tcp_ports < required_tcp or wall < required_wall:
        return None
    return {
        "tcp_ports_attempted": required_tcp,
        "tool_wall_seconds": required_wall,
    }


def scan_xss_verification_capability_allocation(
    budget: Mapping[str, Any],
) -> dict[str, int] | None:
    """Return the complete conservative Dalfox profile or skip it."""
    http = _budget_integer(budget, "max_http_requests")
    wall = _budget_integer(budget, "max_tool_wall_seconds")
    if http < 400 or wall < 120:
        return None
    return {
        "http_requests": 400,
        "tool_wall_seconds": 120,
    }


def scan_sqli_verification_capability_allocation(
    budget: Mapping[str, Any],
) -> dict[str, int] | None:
    """Return the complete conservative SQLMap profile or skip it."""
    http = _budget_integer(budget, "max_http_requests")
    wall = _budget_integer(budget, "max_tool_wall_seconds")
    if http < 900 or wall < 300:
        return None
    return {
        "http_requests": 900,
        "tool_wall_seconds": 300,
    }


# Preference when a scheme-less target admits more than one frozen origin. A target
# typed without a scheme is admitted for both (``_freeze_scan_target_binding``); HTTPS
# is tried first, as the normalizer does when it infers ``https://``.
_INFERRED_SCHEME_PREFERENCE = ("https", "http")

# Actions that consume the Scan's selected base origin. Request manifests and
# selected credential services carry their own exact origins and remain usable.
SCAN_BASE_ORIGIN_CAPABILITIES = frozenset({
    "http.request", "web.probe", "web.crawl", "web.browser_crawl",
    "web.content_discover", "templates.scan", "templates.passive_scan",
    "xss.verify", "sqli.verify", "authz.verify",
    # The canonical-host probes read the origin the scan selected. Taking the first frozen
    # origin sent a scheme-less target's seed sweep to http:// (soak N38: 12 verified, not 19).
    "web.spec_ingest", "exposure.verify_batch", "graphql.verify_batch", "redirect.verify_batch",
    "vhost.discover", "web.param_discover", "web.identify",
})


def _inferred_scheme_target(target_url: str, *, target: TargetBinding) -> str | None:
    """The exact frozen origin for a bare ``host[:port]`` runtime target, or None.

    A target entered without a scheme is materialized for the worker as its bare
    authority (``scan.job_runtime._runtime_target``). External tools still need one
    absolute origin, and the only authority for choosing it is the frozen binding: the
    origin is taken from ``allowed_origins``, never invented, and the caller still
    checks it against the binding's canonical host. A bare target can reach exactly the
    origins admission froze and nothing else.
    """
    text = str(target_url or "").strip()
    if not text or "://" in text:
        return None
    try:
        parsed = urllib.parse.urlsplit(f"//{text}")
        _ = parsed.port
    except ValueError:
        return None
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        return None
    if parsed.username or parsed.password or not parsed.hostname:
        return None
    authority = parsed.netloc.lower()
    for scheme in _INFERRED_SCHEME_PREFERENCE:
        origin = f"{scheme}://{authority}"
        if origin in target.allowed_origins:
            return origin
    return None


def scan_external_execution_target(
    target_url: str,
    *,
    target: TargetBinding,
) -> str:
    """Bind an external web tool to one exact frozen Scan origin."""
    raw = str(target_url or "").strip()
    if target.inferred_origins and raw and "://" not in raw:
        raise ScanCapabilityContractError(
            "scheme-inferred Scan target requires its measured origin selection"
        )
    inferred = _inferred_scheme_target(raw, target=target)
    if inferred is None and raw and "://" not in raw:
        raise ScanCapabilityContractError(
            "external Scan target has no scheme and no frozen origin"
        )
    target_url = inferred or target_url
    try:
        parsed = urllib.parse.urlsplit(str(target_url or "").strip())
        _ = parsed.port
    except ValueError as exc:
        raise ScanCapabilityContractError(
            "external Scan target has an invalid authority"
        ) from exc
    host = str(parsed.hostname or "").lower().rstrip(".")
    if parsed.scheme.lower() not in {"http", "https"} or not host:
        raise ScanCapabilityContractError(
            "external Scan target must be an absolute HTTP(S) URL"
        )
    if parsed.username or parsed.password:
        raise ScanCapabilityContractError(
            "external Scan target must not contain user information"
        )
    if host != target.canonical_host:
        raise ScanCapabilityContractError(
            "external Scan target host does not match its frozen binding"
        )
    origin = urllib.parse.urlunsplit((
        parsed.scheme.lower(), parsed.netloc.lower(), "", "", "",
    ))
    if origin not in target.allowed_origins:
        raise ScanCapabilityContractError(
            "external Scan target origin is outside its frozen binding"
        )
    return urllib.parse.urlunsplit((
        parsed.scheme.lower(), parsed.netloc.lower(), parsed.path or "/",
        parsed.query, "",
    ))


def scan_parameterized_execution_candidates(
    target_url: str,
    *,
    target: TargetBinding,
    options: Mapping[str, Any],
    crawl_observations: Any = None,
    limit: int = 8,
) -> tuple[str, ...]:
    """Select evidence-derived GET URLs that expose named query parameters."""
    try:
        base = scan_external_execution_target(target_url, target=target)
    except ScanCapabilityContractError:
        return ()
    parsed_base = urllib.parse.urlsplit(base)
    origin = urllib.parse.urlunsplit((
        parsed_base.scheme, parsed_base.netloc, "", "", "",
    ))
    raw_candidates: list[str] = [base]
    for item in crawl_observations or []:
        if isinstance(item, Mapping) and item.get("url"):
            raw_candidates.append(str(item["url"]))
    for item in options.get("custom_endpoints") or []:
        text = str(item or "").strip()
        if not text:
            continue
        try:
            text = normalize_known_endpoint(text)
        except KnownEndpointSyntaxError:
            pass
        pieces = text.split(None, 1)
        if len(pieces) == 2 and pieces[0].upper() in {
            "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE",
        }:
            if pieces[0].upper() != "GET":
                continue
            text = pieces[1].strip()
        if text.startswith("/") and not text.startswith("//"):
            text = urllib.parse.urljoin(origin + "/", text.lstrip("/"))
        raw_candidates.append(text)

    selected: list[str] = []
    seen: set[str] = set()
    for item in raw_candidates:
        try:
            candidate = scan_external_execution_target(item, target=target)
            parsed = urllib.parse.urlsplit(candidate)
        except (ScanCapabilityContractError, ValueError):
            continue
        if redact_path(parsed.path or "/") != (parsed.path or "/"):
            continue
        if not urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
            continue
        if candidate in seen:
            continue
        seen.add(candidate)
        selected.append(candidate)
        if len(selected) >= max(1, min(32, int(limit))):
            break
    return tuple(selected)


def scan_budget_ledger_limits(
    budget: Mapping[str, Any], *, allow_zero: bool = False,
) -> dict[str, int]:
    """Map one canonical Scan budget to the shared reservation dimensions."""
    return {
        "http_requests": _budget_integer(
            budget, "max_http_requests", allow_zero=allow_zero,
        ),
        "state_changing_requests": _budget_integer(
            budget, "max_state_changing_requests", allow_zero=True,
        ),
        "browser_actions": _budget_integer(
            budget, "max_browser_actions", allow_zero=allow_zero,
        ),
        "tcp_ports_attempted": _budget_integer(
            budget, "max_tcp_ports", allow_zero=allow_zero,
        ),
        "hosts_attempted": _budget_integer(
            budget, "max_hosts", allow_zero=allow_zero,
        ),
        "tool_wall_seconds": _budget_integer(
            budget, "max_tool_wall_seconds", allow_zero=allow_zero,
        ),
    }


def prepare_scan_process_capability(
    *,
    execution_plan_digest: str,
    target: TargetBinding,
    stage_rows: tuple[Mapping[str, Any], ...],
    ledger_limits: Mapping[str, int],
    consumed: Mapping[str, int],
    allow_state_changing_http: bool,
    allocation_limits: Mapping[str, int] | None = None,
) -> tuple[PreparedExecution, dict[str, int]]:
    """Bind the deterministic report assembler to its remaining wall-time hold.

    Target traffic is owned by the separately placed fixed-stage capabilities.
    ``scan.finalize`` receives no HTTP, browser, TCP, host, or mutation grant.
    Missing wall capacity is represented as a one-unit request that the locked
    ledger will reject, producing a durable blocked receipt.
    """
    limits = {str(name): max(0, int(amount)) for name, amount in ledger_limits.items()}
    used = {str(name): max(0, int(amount)) for name, amount in consumed.items()}
    remaining = {
        name: max(0, amount - used.get(name, 0))
        for name, amount in limits.items()
    }
    for raw_name, raw_amount in dict(allocation_limits or {}).items():
        name = str(raw_name or "").strip()
        if name not in remaining:
            raise ScanCapabilityContractError(
                f"unknown Scan process allocation dimension: {name}"
            )
        amount = int(raw_amount)
        if amount < 0:
            raise ScanCapabilityContractError(
                f"Scan process allocation must be non-negative: {name}"
            )
        remaining[name] = min(remaining[name], amount)
    runtime_budget = {
        "http_requests": 0,
        "state_changing_requests": 0,
        "browser_actions": 0,
        "tcp_ports_attempted": 0,
        "hosts_attempted": 0,
        "tool_wall_seconds": remaining.get("tool_wall_seconds", 0),
    }
    requested = {
        name: amount
        for name, amount in runtime_budget.items()
        if amount > 0
    }
    if runtime_budget["tool_wall_seconds"] <= 0:
        requested["tool_wall_seconds"] = 1
    input_payload = {
        "schema_version": "deterministic-scan-capability/v1",
        "execution_plan_digest": str(execution_plan_digest).lower(),
        "target_binding_digest": target.digest,
        "stages": [dict(item) for item in stage_rows],
        "runtime_budget": runtime_budget,
    }
    prepared = PreparedExecution(
        capability_name="scan.finalize",
        adapter_name="scanner.report",
        adapter_version="1",
        commands=(),
        estimated_budget=requested,
        input_digest=PreparedExecution.digest_input(input_payload),
        redacted_execution=input_payload,
        parser_version="scan-report/v2",
    )
    return prepared, runtime_budget


def _normalize_external_capability_args(
    specification: CapabilitySpec,
    args: Mapping[str, Any],
) -> dict[str, Any]:
    """Validate the small registry-owned option surface used by Scan tools."""
    schema = dict(specification.input_schema or {})
    properties = dict(schema.get("properties") or {})
    unknown = set(args) - set(properties)
    if unknown or schema.get("additionalProperties") is not False:
        rendered = ", ".join(sorted(str(name) for name in unknown)) or "schema"
        raise ScanCapabilityContractError(
            f"unsupported {specification.name} input: {rendered}"
        )
    missing = [
        str(name) for name in schema.get("required") or ()
        if name not in args
    ]
    if missing:
        raise ScanCapabilityContractError(
            f"missing {specification.name} input: {', '.join(missing)}"
        )
    principal_fields = {"as_principal", "principal_binding_digest"}
    supplied_principal_fields = principal_fields.intersection(args)
    if supplied_principal_fields and supplied_principal_fields != principal_fields:
        raise ScanCapabilityContractError(
            f"{specification.name} principal binding is incomplete"
        )
    normalized: dict[str, Any] = {}
    for raw_name, value in args.items():
        name = str(raw_name)
        field = dict(properties.get(name) or {})
        expected = str(field.get("type") or "")
        if expected == "string":
            if not isinstance(value, str):
                raise ScanCapabilityContractError(
                    f"{specification.name} input {name} must be a string"
                )
            if len(value) > 2_000 or any(ord(ch) < 0x20 for ch in value):
                raise ScanCapabilityContractError(
                    f"{specification.name} input {name} is invalid"
                )
            pattern = field.get("pattern")
            if isinstance(pattern, str) and re.fullmatch(pattern, value) is None:
                raise ScanCapabilityContractError(
                    f"{specification.name} input {name} does not match its pattern"
                )
        elif expected == "integer":
            if isinstance(value, bool) or not isinstance(value, int):
                raise ScanCapabilityContractError(
                    f"{specification.name} input {name} must be an integer"
                )
            if field.get("minimum") is not None and value < int(field["minimum"]):
                raise ScanCapabilityContractError(
                    f"{specification.name} input {name} is below its minimum"
                )
            if field.get("maximum") is not None and value > int(field["maximum"]):
                raise ScanCapabilityContractError(
                    f"{specification.name} input {name} exceeds its maximum"
                )
        elif expected == "boolean" and not isinstance(value, bool):
            raise ScanCapabilityContractError(
                f"{specification.name} input {name} must be a boolean"
            )
        allowed = field.get("enum")
        if isinstance(allowed, list) and value not in allowed:
            raise ScanCapabilityContractError(
                f"{specification.name} input {name} is outside its enum"
            )
        normalized[name] = value
    return normalized


def prepare_scan_external_capability(
    *,
    specification: CapabilitySpec,
    target: TargetBinding,
    args: Mapping[str, Any],
    policy: ScanPolicy,
) -> PreparedExecution:
    """Prepare one registry-owned external tool under immutable Scan authority."""
    if specification.execution_kind != "external_tool":
        raise ScanCapabilityContractError(
            f"{specification.name} is not an external Scan capability"
        )
    if not specification.binary or not specification.process_tool_name:
        raise ScanCapabilityContractError(
            f"{specification.name} has no fixed-template adapter"
        )
    if target.target_kind not in specification.target_kinds:
        raise ScanCapabilityContractError(
            f"{specification.name} does not support {target.target_kind} targets"
        )
    if not target.allowed_origins or not target.allowed_addresses:
        raise ScanCapabilityContractError(
            f"{specification.name} requires a frozen web target binding"
        )
    if specification.risk_tier == "credential":
        if not policy.approval_receipt_id:
            raise ScanCapabilityContractError(
                f"{specification.name} requires credential-use approval"
            )
    elif specification.requires_active_approval and not (
        policy.active_testing and policy.approval_receipt_id
    ):
        raise ScanCapabilityContractError(
            f"{specification.name} requires active testing approval"
        )
    normalized = _normalize_external_capability_args(specification, args)
    if specification.name == "http.request":
        unsupported = set(normalized) - {"method", "path", "follow_redirects"}
        if unsupported:
            raise ScanCapabilityContractError(
                "Scan http.request accepts only method, path, and follow_redirects"
            )
    estimated = {
        str(name): int(amount)
        for name, amount in dict(specification.budget_cost).items()
        if int(amount) > 0
    }
    if specification.name == "xss.verify" and not normalized.get("deep_domxss"):
        estimated.pop("browser_actions", None)
    if not estimated:
        raise ScanCapabilityContractError(
            f"{specification.name} has no reservable budget"
        )
    redacted = {
        "schema_version": "scan-external-capability/v1",
        "capability_name": specification.name,
        "target_binding_digest": target.digest,
        "input": normalized,
    }
    return PreparedExecution(
        capability_name=specification.name,
        adapter_name=specification.adapter,
        adapter_version=specification.adapter_version,
        commands=(),
        estimated_budget=estimated,
        input_digest=PreparedExecution.digest_input(redacted),
        redacted_execution=redacted,
        parser_version=specification.output_schema,
    )


def prepare_scan_inline_capability(
    *,
    specification: CapabilitySpec,
    target: TargetBinding,
    args: Mapping[str, Any],
    policy: ScanPolicy,
) -> PreparedExecution:
    """Prepare one registry-owned internal action under immutable Scan authority."""
    if specification.execution_kind not in {"internal", "http"}:
        raise ScanCapabilityContractError(
            f"{specification.name} is not an inline Scan capability"
        )
    if target.target_kind not in specification.target_kinds:
        raise ScanCapabilityContractError(
            f"{specification.name} does not support {target.target_kind} targets"
        )
    if specification.risk_tier == "credential":
        if not policy.approval_receipt_id:
            raise ScanCapabilityContractError(
                f"{specification.name} requires credential-use approval"
            )
    elif specification.requires_active_approval and not (
        policy.active_testing and policy.approval_receipt_id
    ):
        raise ScanCapabilityContractError(
            f"{specification.name} requires active testing approval"
        )
    normalized = _normalize_external_capability_args(specification, args)
    estimated = {
        str(name): int(amount)
        for name, amount in dict(specification.budget_cost).items()
        if int(amount) > 0
    }
    if specification.name == "http.request" and normalized.get(
        "follow_redirects"
    ) is True:
        # Initial request plus the shared executor's fixed three-hop ceiling.
        estimated["http_requests"] = 4
    if not estimated:
        raise ScanCapabilityContractError(
            f"{specification.name} has no reservable budget"
        )
    redacted_input = dict(normalized)
    if specification.name == "http.request" and isinstance(
        redacted_input.get("path"), str,
    ):
        path_value = str(redacted_input["path"])
        parsed_path = urllib.parse.urlsplit(path_value)
        redacted_input["path"] = urllib.parse.urlunsplit((
            "", "", redact_path(parsed_path.path or "/"),
            "<redacted-query>" if parsed_path.query else "", "",
        ))
    redacted = {
        "schema_version": "scan-inline-capability/v1",
        "capability_name": specification.name,
        "target_binding_digest": target.digest,
        "input": redacted_input,
        "input_binding_digest": PreparedExecution.digest_input({
            "capability_name": specification.name,
            "target_binding_digest": target.digest,
            "input": normalized,
        }),
    }
    return PreparedExecution(
        capability_name=specification.name,
        adapter_name=specification.adapter,
        adapter_version=specification.adapter_version,
        commands=(),
        estimated_budget=estimated,
        input_digest=PreparedExecution.digest_input(redacted),
        redacted_execution=redacted,
        parser_version=specification.output_schema,
    )


def fit_prepared_scan_capability(
    prepared: PreparedExecution,
    *,
    ledger_limits: Mapping[str, int],
) -> PreparedExecution:
    """Bind a prepared adapter to the action's immutable reservation ceiling."""
    requested: dict[str, int] = {}
    for raw_name, raw_amount in dict(prepared.estimated_budget).items():
        name = str(raw_name or "").strip()
        if name not in ledger_limits:
            raise ScanCapabilityContractError(
                f"capability requires undeclared Scan budget dimension: {name}"
            )
        amount = int(raw_amount)
        ceiling = int(ledger_limits[name])
        if amount <= 0 or ceiling <= 0:
            raise ScanCapabilityContractError(
                f"Scan budget leaves no capacity for capability dimension: {name}"
            )
        requested[name] = min(amount, ceiling)
    if not requested:
        raise ScanCapabilityContractError("capability did not declare a budget")
    return replace(prepared, estimated_budget=requested)


def scan_capability_action_digest(
    *,
    scan_id: str,
    execution_plan_digest: str,
    target: TargetBinding,
    prepared: PreparedExecution,
) -> str:
    """Bind idempotency to the exact Scan plan, target, input, and hold."""
    payload = {
        "schema_version": "scan-capability-action/v1",
        "scan_id": str(scan_id),
        "execution_plan_digest": str(execution_plan_digest).lower(),
        "target_binding": target.canonical_dict(),
        "target_binding_digest": target.digest,
        "capability_name": prepared.capability_name,
        "adapter_name": prepared.adapter_name,
        "adapter_version": prepared.adapter_version,
        "input_digest": prepared.input_digest,
        "requested_budget": {
            str(name): int(amount)
            for name, amount in sorted(dict(prepared.estimated_budget).items())
        },
    }
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()
