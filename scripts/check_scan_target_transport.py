#!/usr/bin/env python3
"""Reject ad hoc network clients in canonical Scan execution modules."""

from __future__ import annotations

import argparse
import ast
from collections.abc import Iterable, Mapping
from pathlib import Path


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ROOTS = (
    REPOSITORY_ROOT / "api" / "scan",
    REPOSITORY_ROOT / "api" / "capabilities",
    REPOSITORY_ROOT / "api" / "runtime",
    REPOSITORY_ROOT / "api" / "pinned_socks_proxy.py",
)
NETWORK_IMPORTS = frozenset({
    "aiohttp", "http.client", "httpx", "requests", "socket",
    "urllib.request",
})
NETWORK_CALLS = frozenset({
    "aiohttp.ClientSession",
    "aiohttp.TCPConnector",
    "asyncio.open_connection",
    "http.client.HTTPConnection",
    "http.client.HTTPSConnection",
    "httpx.AsyncClient",
    "httpx.Client",
    "requests.delete",
    "requests.get",
    "requests.head",
    "requests.patch",
    "requests.post",
    "requests.put",
    "requests.request",
    "requests.Session",
    "socket.create_connection",
    "socket.socket",
    "urllib.request.urlopen",
})
REVIEWED_IMPORTS = {
    "api/capabilities/http.py": frozenset({"httpx"}),
    # Stealth browser-TLS/HTTP2 transport invoked exclusively from http.py with a
    # pre-validated candidate_address pinned via libcurl CURLOPT_RESOLVE and
    # allow_redirects=False (uses httpx types/exceptions only).
    "api/capabilities/stealth_http.py": frozenset({"httpx"}),
    # DNS-over-HTTPS fallback for record types a limited forwarder drops. It is
    # a resolver query, never target traffic: the destination is a fixed public
    # resolver URL, the payload is a DNS question for a public name, and the
    # seam refuses internal names and private addresses before it is reached.
    "api/capabilities/dns.py": frozenset({"httpx"}),
    "api/runtime/pinned_http_replay.py": frozenset({"aiohttp", "socket"}),
    "api/runtime/target_bound_socket.py": frozenset({"socket"}),
}
REVIEWED_CALLS = {
    "api/capabilities/http.py": frozenset({"httpx.AsyncClient"}),
    "api/capabilities/dns.py": frozenset({"httpx.AsyncClient"}),
    "api/capabilities/tls.py": frozenset({"asyncio.open_connection"}),
    "api/runtime/pinned_http_replay.py": frozenset({
        "aiohttp.ClientSession", "aiohttp.TCPConnector",
    }),
    "api/pinned_socks_proxy.py": frozenset({"asyncio.open_connection"}),
}

# Each direct non-target egress seam is reviewed by exact caller and authority class.
# Target credentials and target routing are forbidden for every entry. New provider,
# control-plane, storage, update, or local-IPC clients must be added deliberately here.
#
# The first element is the seam's canonical OWNER SCOPE, not a fixed file: a path
# prefix that the defining module must sit under. Extraction moves a reviewed seam
# between modules inside its own domain, and the review is of the caller and its
# authority class, not of the file it currently occupies. The scope still pins the
# domain, so a control-plane seam cannot drift into a capability or scanner module,
# and a seam defined in more than one file is rejected as duplicate egress authority.
NON_TARGET_EGRESS_ALLOWLIST = (
    ("api/ai_gate_scan.py", "_rubric_judge_findings", "ai_provider"),
    ("api/ai_gate_scan.py", "_semantic_judge_probe_transcripts", "ai_provider"),
    ("api/ai_verifier.py", "_call_llm", "ai_provider"),
    ("api/ai_targets", "_fetch_json_url", "control_plane"),
    ("api/api.py", "get_workers", "local_ipc"),
    ("api/broker_worker.py", "api_request", "control_plane"),
    ("api/broker_worker.py", "upload_artifact", "object_storage"),
    ("api/evidence_storage.py", "_s3_request", "object_storage"),
    ("api/fleet_agent.py", "connect", "control_plane"),
    ("api/fleet_agent.py", "api_request", "control_plane"),
    ("api/capabilities/dns.py", "_doh_query", "resolver"),
)
NON_TARGET_EGRESS_CLASSES = frozenset({
    "ai_provider", "control_plane", "object_storage", "local_ipc",
    "resolver",
})
REQUIRED_TARGET_TRANSPORT_ANCHORS = {
    "api/capabilities/ssh_transport.py": (
        "FrozenTargetSocketFactory", "frozen_addresses=(address,)", "connect_cancellable",
    ),
    "api/agent_tools.py": (
        "build_enforced_scanner_plan", "pinned_proxy_url", "primary_frozen_address",
    ),
    "api/capabilities/browser.py": (
        "PinnedSocksProxy", "--host-resolver-rules=MAP * ~NOTFOUND",
        "service_workers=\"block\"",
    ),
    "api/capabilities/http.py": (
        "FrozenTargetSocketFactory", "connection_addresses", '"Host": host_header',
        'request.extensions["sni_hostname"]',
    ),
    "api/capabilities/stealth_http.py": (
        "CurlOpt.RESOLVE", "build_resolve_entry", "allow_redirects=False",
    ),
    "api/capabilities/tls.py": (
        "FrozenTargetSocketFactory", "server_hostname=parsed.hostname",
    ),
    "api/runtime/pinned_http_replay.py": (
        "_FrozenAddressResolver", "socket_factory=tracked_socket_factory",
    ),
    "api/pinned_socks_proxy.py": (
        "FrozenTargetSocketFactory", "self.socket_factory.connection_addresses",
    ),
    "api/scan/action_adapter.py": (
        "FrozenTargetSocketFactory", '"authorized_addresses": list(self.target.allowed_addresses)',
        '"address_policy": socket_factory.policy_receipt',
    ),
    "api/worker.py": (
        "PinnedSocksProxy", "build_enforced_scanner_plan",
        "max_connections=connection_ceiling", "_DIRECT_ADDRESS_SCANNERS",
    ),
    "scanner/sitecustomize.py": (
        "SHAKERSCAN_CANONICAL_SCAN_EXECUTION", "frozen_getaddrinfo",
        "normalize_frozen_addresses",
    ),
}


# Device and network-device connect sites (review gap (e) of #358). A device destination is
# checked and pinned once (``validate_device_destination`` in the worker,
# ``_pin_device_origin`` in the API process) and the connect helpers below take that pinned
# address as their argument. A network call anywhere else in these modules is a new, unreviewed
# connect site, and fails the gate.
DEVICE_CONNECT_ROOTS = (
    REPOSITORY_ROOT / "scanner" / "scanner_tools",
    REPOSITORY_ROOT / "api" / "devices",
)
DEVICE_CONNECT_MODULE_PREFIXES = ("scanner/scanner_tools/device_", "api/devices/")
REVIEWED_DEVICE_CONNECT_SITES = {
    ("scanner/scanner_tools/device_control_plane.py", "_rtsp_exchange", "asyncio.open_connection"),
    ("scanner/scanner_tools/device_posture.py", "_probe_http", "asyncio.open_connection"),
    ("scanner/scanner_tools/device_reachability.py", "_probe_tcp_port", "asyncio.open_connection"),
    ("scanner/scanner_tools/device_safety.py", "check_device_health", "asyncio.open_connection"),
    ("scanner/scanner_tools/device_web.py", "_request", "asyncio.open_connection"),
    ("scanner/scanner_tools/device_web.py", "_assess_tls_trust", "asyncio.open_connection"),
}
# The API process sends device requests to a connect address stored by an earlier posture scan
# or to the device's locator. Every function that sends one must first pin and check that address
# with ``_pin_device_origin``; deleting the call used to leave every test green.
DEVICE_PIN_MODULES = ("api/devices/router.py", "api/api.py")
DEVICE_PIN_SENDERS = frozenset({
    "_device_request_pinned_http", "_device_request_pinned_control_http",
})
DEVICE_PIN_GUARD = "_pin_device_origin"


def _relative(path: Path) -> str:
    try:
        return path.resolve().relative_to(REPOSITORY_ROOT).as_posix()
    except ValueError:
        return path.name


def _qualified_name(node: ast.AST) -> str | None:
    names: list[str] = []
    cursor = node
    while isinstance(cursor, ast.Attribute):
        names.append(cursor.attr)
        cursor = cursor.value
    if isinstance(cursor, ast.Name):
        names.append(cursor.id)
        return ".".join(reversed(names))
    return None


class _NetworkVisitor(ast.NodeVisitor):
    def __init__(self, *, relative_path: str) -> None:
        self.relative_path = relative_path
        self.aliases: dict[str, str] = {}
        self.violations: list[str] = []

    def visit_Import(self, node: ast.Import) -> None:
        for item in node.names:
            alias = item.asname or item.name.split(".", 1)[0]
            self.aliases[alias] = item.name
            if (
                item.name in NETWORK_IMPORTS
                and item.name not in REVIEWED_IMPORTS.get(
                    self.relative_path, frozenset(),
                )
            ):
                self.violations.append(
                    f"{self.relative_path}:{node.lineno}: unreviewed network import {item.name}"
                )
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = str(node.module or "")
        for item in node.names:
            alias = item.asname or item.name
            qualified = f"{module}.{item.name}" if module else item.name
            self.aliases[alias] = qualified
        if (
            module in NETWORK_IMPORTS
            and module not in REVIEWED_IMPORTS.get(
                self.relative_path, frozenset(),
            )
        ):
            self.violations.append(
                f"{self.relative_path}:{node.lineno}: unreviewed network import {module}"
            )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        raw = _qualified_name(node.func)
        if raw:
            first, separator, suffix = raw.partition(".")
            resolved = self.aliases.get(first, first)
            qualified = resolved + (separator + suffix if separator else "")
            if (
                qualified in NETWORK_CALLS
                and qualified not in REVIEWED_CALLS.get(
                    self.relative_path, frozenset(),
                )
            ):
                self.violations.append(
                    f"{self.relative_path}:{node.lineno}: unreviewed network call {qualified}"
                )
        self.generic_visit(node)


def find_violations(paths: Iterable[Path]) -> tuple[str, ...]:
    violations: list[str] = []
    files: list[Path] = []
    for raw in paths:
        path = Path(raw)
        files.extend(path.rglob("*.py") if path.is_dir() else (path,))
    for path in sorted(set(files)):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except (OSError, SyntaxError) as exc:
            violations.append(f"{_relative(path)}: cannot inspect: {exc}")
            continue
        visitor = _NetworkVisitor(relative_path=_relative(path))
        visitor.visit(tree)
        violations.extend(visitor.violations)
    return tuple(violations)


class _FunctionCallVisitor(ast.NodeVisitor):
    """Network calls with the name of the function they are made in."""

    def __init__(self) -> None:
        self.aliases: dict[str, str] = {}
        self.stack: list[str] = []
        self.calls: list[tuple[str, str, int]] = []

    def visit_Import(self, node: ast.Import) -> None:
        for item in node.names:
            self.aliases[item.asname or item.name.split(".", 1)[0]] = item.name

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = str(node.module or "")
        for item in node.names:
            self.aliases[item.asname or item.name] = f"{module}.{item.name}" if module else item.name

    def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self.stack.append(node.name)
        self.generic_visit(node)
        self.stack.pop()

    visit_FunctionDef = _function
    visit_AsyncFunctionDef = _function

    def visit_Call(self, node: ast.Call) -> None:
        raw = _qualified_name(node.func)
        if raw:
            first, separator, suffix = raw.partition(".")
            qualified = self.aliases.get(first, first) + (separator + suffix if separator else "")
            if qualified in NETWORK_CALLS:
                self.calls.append((self.stack[-1] if self.stack else "<module>", qualified, node.lineno))
        self.generic_visit(node)


def find_device_connect_site_violations(
    sources: Mapping[str, str] | None = None,
) -> tuple[str, ...]:
    """Every network call in a device module sits in a reviewed, pinned connect helper."""
    if sources is None:
        sources = {
            _relative(path): path.read_text(encoding="utf-8")
            for root in DEVICE_CONNECT_ROOTS for path in sorted(Path(root).rglob("*.py"))
            if _relative(path).startswith(DEVICE_CONNECT_MODULE_PREFIXES)
        }
    violations: list[str] = []
    for relative, source in sorted(sources.items()):
        try:
            tree = ast.parse(source, filename=relative)
        except SyntaxError as exc:
            violations.append(f"{relative}: cannot inspect: {exc}")
            continue
        visitor = _FunctionCallVisitor()
        visitor.visit(tree)
        for function, call, line in visitor.calls:
            if (relative, function, call) not in REVIEWED_DEVICE_CONNECT_SITES:
                violations.append(
                    f"{relative}:{line}: unreviewed device connect site {call} in {function}; "
                    "connect only to a validated, pinned device address"
                )
    return tuple(violations)


def find_device_pin_violations(
    sources: Mapping[str, str] | None = None,
) -> tuple[str, ...]:
    """Each API-side device request is preceded by ``_pin_device_origin`` in its function."""
    if sources is None:
        sources = {
            relative: (REPOSITORY_ROOT / relative).read_text(encoding="utf-8")
            for relative in DEVICE_PIN_MODULES
        }
    violations: list[str] = []
    for relative, source in sources.items():
        tree = ast.parse(source, filename=relative)
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            calls = [
                (item.lineno, item.func.id) for item in ast.walk(node)
                if isinstance(item, ast.Call) and isinstance(item.func, ast.Name)
            ]
            sends = [line for line, name in calls if name in DEVICE_PIN_SENDERS]
            if not sends or node.name == DEVICE_PIN_GUARD:
                continue
            guards = [line for line, name in calls if name == DEVICE_PIN_GUARD]
            if not guards or min(guards) > min(sends):
                violations.append(
                    f"{relative}:{min(sends)}: {node.name} sends a device request without "
                    f"pinning its address with {DEVICE_PIN_GUARD} first"
                )
    return tuple(violations)


def find_target_transport_anchor_violations() -> tuple[str, ...]:
    violations: list[str] = []
    for relative_path, anchors in REQUIRED_TARGET_TRANSPORT_ANCHORS.items():
        path = REPOSITORY_ROOT / relative_path
        try:
            source = path.read_text(encoding="utf-8")
        except OSError as exc:
            violations.append(f"{relative_path}: cannot inspect transport anchors: {exc}")
            continue
        for anchor in anchors:
            if anchor not in source:
                violations.append(
                    f"{relative_path}: missing reviewed target transport anchor {anchor}"
                )
    return tuple(violations)


def _modules_defining(function_name: str, owner_scope: str) -> list[str]:
    """Return every module under ``owner_scope`` that defines ``function_name``."""
    root = REPOSITORY_ROOT / owner_scope
    candidates = sorted(root.rglob("*.py")) if root.is_dir() else [root]
    found: list[str] = []
    for path in candidates:
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except (OSError, SyntaxError):
            continue
        if any(
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == function_name
            for node in ast.walk(tree)
        ):
            found.append(_relative(path))
    return found


def find_non_target_egress_allowlist_violations() -> tuple[str, ...]:
    """Prove the reviewed non-target callers still exist as separately named seams."""
    violations: list[str] = []
    seen: set[tuple[str, str]] = set()
    for owner_scope, function_name, egress_class in NON_TARGET_EGRESS_ALLOWLIST:
        identity = (owner_scope, function_name)
        if identity in seen:
            violations.append(
                f"{owner_scope}:{function_name}: duplicate non-target egress authority"
            )
            continue
        seen.add(identity)
        if egress_class not in NON_TARGET_EGRESS_CLASSES:
            violations.append(
                f"{owner_scope}:{function_name}: invalid non-target egress class"
            )
            continue
        if not (REPOSITORY_ROOT / owner_scope).exists():
            violations.append(
                f"{owner_scope}: reviewed non-target egress owner scope is missing"
            )
            continue
        defining = _modules_defining(function_name, owner_scope)
        if not defining:
            violations.append(
                f"{owner_scope}:{function_name}: reviewed non-target egress caller is missing"
            )
        elif len(defining) > 1:
            violations.append(
                f"{owner_scope}:{function_name}: duplicate non-target egress authority "
                f"defined in {', '.join(defining)}"
            )
    return tuple(violations)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Reject unreviewed canonical Scan network transports",
    )
    parser.add_argument("paths", nargs="*", type=Path)
    args = parser.parse_args()
    violations = (
        *find_violations(args.paths or DEFAULT_ROOTS),
        *find_target_transport_anchor_violations(),
        *find_non_target_egress_allowlist_violations(),
        *find_device_connect_site_violations(),
        *find_device_pin_violations(),
    )
    if violations:
        for violation in violations:
            print(violation)
        return 1
    print("canonical Scan target transport gate passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
