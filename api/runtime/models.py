"""Canonical immutable runtime models shared by Scan and Hunt."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import ipaddress
import json
import re
from typing import Any, Mapping
import urllib.parse

try:
    from scope.psl import registrable_domain, spans_public_suffix
except ModuleNotFoundError:  # package import
    from ..scope.psl import registrable_domain, spans_public_suffix


WEB_ASSET_KINDS = frozenset({"web", "api", "network"})
PHYSICAL_ASSET_KINDS = WEB_ASSET_KINDS | {"device"}


def target_kinds_share_asset(left: str, right: str) -> bool:
    """Physical target views share explicitly granted inputs; protocol checks remain separate."""
    return left == right or (left in PHYSICAL_ASSET_KINDS and right in PHYSICAL_ASSET_KINDS)


@dataclass(frozen=True)
class ScanPolicy:
    active_testing: bool = False
    allow_state_changing_http: bool = False
    network_discovery: bool = False
    subdomain_discovery: bool = False
    include_families: tuple[str, ...] = ()
    exclude_families: tuple[str, ...] = ()
    scope_receipt_id: str | None = None
    approval_receipt_id: str | None = None
    page_path: str | None = None

    def __post_init__(self) -> None:
        path = self.page_path
        if path is None:
            return
        if (not isinstance(path, str) or len(path) > 1024
                or not re.fullmatch(r"/[A-Za-z0-9._~/-]*", path)
                or "//" in path or {".", ".."}.intersection(path.split("/"))):
            raise ValueError("page_path requires a plain absolute path without a query or dot segments")
        if (self.active_testing or self.allow_state_changing_http or self.network_discovery
                or self.subdomain_discovery or self.include_families != ("recon",)):
            raise ValueError("page_path requires anonymous passive recon only")


@dataclass(frozen=True)
class ScanBudget:
    max_duration_seconds: int
    max_http_requests: int
    max_endpoints: int
    max_browser_actions: int
    max_tcp_ports: int
    max_tool_wall_seconds: int
    max_workers: int
    max_state_changing_requests: int = 0
    max_hosts: int | None = None

    def __post_init__(self) -> None:
        if self.max_hosts is None:
            object.__setattr__(self, "max_hosts", self.max_endpoints)
        for name, value in self.__dict__.items():
            minimum = 0 if name == "max_state_changing_requests" else 1
            if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
                qualifier = "non-negative" if minimum == 0 else "positive"
                raise ValueError(f"{name} must be a {qualifier} integer")
        if self.max_state_changing_requests > self.max_http_requests:
            raise ValueError("max_state_changing_requests cannot exceed max_http_requests")
        if int(self.max_hosts or 0) > self.max_endpoints:
            raise ValueError("max_hosts cannot exceed max_endpoints")

    def ledger_limits(self) -> dict[str, int]:
        return {
            "http_requests": self.max_http_requests,
            "state_changing_requests": self.max_state_changing_requests,
            "browser_actions": self.max_browser_actions,
            "tcp_ports_attempted": self.max_tcp_ports,
            "hosts_attempted": int(self.max_hosts or 0),
            "tool_wall_seconds": self.max_tool_wall_seconds,
        }


@dataclass(frozen=True)
class TargetBinding:
    target_id: str
    target_kind: str
    canonical_host: str | None
    allowed_origins: tuple[str, ...] = ()
    allowed_addresses: tuple[str, ...] = ()
    allowed_root_domains: tuple[str, ...] = ()
    environment: str = "unknown"
    scope_receipt_id: str | None = None
    inferred_origins: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        kind = str(self.target_kind or "").strip().lower()
        if kind not in {"web", "api", "device", "network"}:
            raise ValueError("unsupported target kind")
        object.__setattr__(self, "target_kind", kind)
        host = str(self.canonical_host or "").strip().lower().rstrip(".") or None
        object.__setattr__(self, "canonical_host", host)
        addresses: list[str] = []
        for value in self.allowed_addresses:
            address = str(ipaddress.ip_address(str(value).strip()))
            if address not in addresses:
                addresses.append(address)
        object.__setattr__(self, "allowed_addresses", tuple(addresses))
        origins: list[str] = []
        for value in self.allowed_origins:
            parsed = urllib.parse.urlsplit(str(value).strip())
            if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
                raise ValueError("allowed origins must be absolute HTTP(S) origins")
            if parsed.path not in {"", "/"} or parsed.query or parsed.fragment or parsed.username:
                raise ValueError("allowed origin must not contain path, query, fragment, or userinfo")
            origin = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
            if origin not in origins:
                origins.append(origin)
        object.__setattr__(self, "allowed_origins", tuple(origins))
        inferred = tuple(str(value).strip().lower() for value in self.inferred_origins)
        inferred_parsed = tuple(urllib.parse.urlsplit(value) for value in inferred)
        if (
            len(inferred) not in {0, 2}
            or any(origin not in origins for origin in inferred)
            or (inferred and {item.scheme for item in inferred_parsed} != {"http", "https"})
            or any(item.hostname != host for item in inferred_parsed)
            or (
                inferred_parsed
                and any(item.port is not None for item in inferred_parsed)
                and len({item.port or (443 if item.scheme == "https" else 80) for item in inferred_parsed}) != 1
            )
        ):
            raise ValueError("inferred origins must be frozen target origins")
        object.__setattr__(self, "inferred_origins", inferred)
        # A public-suffix root (co.uk, github.io) would cover every site under it: dropped, so
        # a binding persisted with one fails closed to its exact host and origins.
        roots = tuple(dict.fromkeys(
            root for root in (str(item).strip().lower().rstrip(".") for item in self.allowed_root_domains)
            if root and not spans_public_suffix(root)
        ))
        object.__setattr__(self, "allowed_root_domains", roots)
        if kind in {"web", "api", "device"} and not host:
            raise ValueError("web, API, and device bindings require a canonical host")

    def declared_apex_roots(self) -> tuple[str, ...]:
        """Bound roots the operator declared as an apex: the bound host is the root itself or
        its ``www`` twin (the same rule as ``targets.is_root``), and the root is a registrable
        domain (eTLD+1) that covers one registrant.

        A root derived from a host below it is only that host's registrable domain:
        ``acme.zendesk.com`` binds ``zendesk.com``, which names a provider's other tenants and
        edge, not the operator's estate. Such a binding carries no authority to guess names
        under the root (DNS enumeration, virtual-host discovery).
        """
        host = self.canonical_host or ""
        return tuple(
            root for root in self.allowed_root_domains
            if registrable_domain(root) == root and host in {root, f"www.{root}"}
        )

    def canonical_dict(self) -> dict[str, Any]:
        result = {
            "target_id": self.target_id,
            "target_kind": self.target_kind,
            "canonical_host": self.canonical_host,
            "allowed_origins": list(self.allowed_origins),
            "allowed_addresses": list(self.allowed_addresses),
            "allowed_root_domains": list(self.allowed_root_domains),
            "environment": self.environment,
            "scope_receipt_id": self.scope_receipt_id,
        }
        if self.inferred_origins:
            result["inferred_origins"] = list(self.inferred_origins)
        return result

    @property
    def digest(self) -> str:
        encoded = json.dumps(
            self.canonical_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()


def apex_recon_roots(policy: Any, target: TargetBinding) -> tuple[str, ...]:
    """Roots a Scan may guess names under (``dns.enumerate``, ``vhost.discover``).

    Both the policy's subdomain discovery (the operator's authority to discover names under the
    apex) and an operator-declared apex (``TargetBinding.declared_apex_roots``) are required;
    the registrable domain of a host bound below it is never enough.
    """
    if not bool(getattr(policy, "subdomain_discovery", False)):
        return ()
    return target.declared_apex_roots()


@dataclass(frozen=True)
class PreparedCommand:
    binary: str
    argv: tuple[str, ...]
    destination_address: str | None = None


@dataclass(frozen=True)
class PreparedExecution:
    capability_name: str
    adapter_name: str
    adapter_version: str
    commands: tuple[PreparedCommand, ...]
    estimated_budget: Mapping[str, int]
    input_digest: str
    redacted_execution: Mapping[str, Any]
    parser_version: str

    @staticmethod
    def digest_input(value: Mapping[str, Any]) -> str:
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()
        return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True)
class ParsedCapabilityResult:
    status: str
    observations: tuple[Mapping[str, Any], ...] = ()
    partial: bool = False
    timed_out: bool = False
    errors: tuple[str, ...] = ()
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.timed_out and not self.partial:
            raise ValueError("timed out capability results must be partial")
