"""Canonical capability metadata for trusted Scan and Hunt execution.

The registry names security operations by intent. External binary/tool identifiers are adapter
details. This module deliberately contains no planner logic and does not execute processes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import re
from types import MappingProxyType
from .hunt_http_contract import validate_http_request_input
from .hunt_http_exchange_contract import HTTP_EXCHANGE_PROPERTIES
from .product_templates import MAX_PRODUCT_WINDOW, PRODUCT_CHECKS, PRODUCT_KEYS
from .request_verify_contract import (
    DESCRIPTION as REQUEST_VERIFY_DESCRIPTION, HOLD as REQUEST_VERIFY_HOLD,
    input_properties as request_verify_input_properties,
)
from .hunt_scanner_contract import (
    HUNT_INJECTION_BODY_PROPERTIES, HUNT_SCANNER_SESSION_PROPERTIES, HUNT_VERIFIER_PATH_DESCRIPTION,
    HuntScannerInputError, validate_hunt_scanner_input,
)
from typing import Any, Iterable, Literal, Mapping


from .browser_login_contract import (BROWSER_LOGIN_BUDGET, BROWSER_LOGIN_INPUT_SCHEMA, BROWSER_LOGIN_PLANNER_SCHEMA)


ExecutionKind = Literal[
    "internal", "http", "browser", "network_tcp", "network_udp", "external_tool"
]
RiskTier = Literal["read_only", "passive", "active", "credential", "mutation"]
HuntExecutor = Literal[
    "inline",
    "worker_auth",
    "worker_http",
    "worker_network",
    "worker_browser",
    "worker_scanner",
    "worker_replay",
    "device_control",
    "device_http",
    "device_queue",
    "device_ssh_proposal",
    "confirmation",
]

HUNT_CAPABILITY_IDEMPOTENCY_MIN_LENGTH = 8
HUNT_CAPABILITY_IDEMPOTENCY_MAX_LENGTH = 200
HUNT_CAPABILITY_IDEMPOTENCY_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$"


class CapabilityInputContractError(ValueError):
    """Planner input does not match the capability registry schema."""


@dataclass(frozen=True)
class CapabilitySpec:
    """Immutable planner-facing and placement-facing capability contract."""

    name: str
    description: str
    execution_kind: ExecutionKind
    risk_tier: RiskTier
    target_kinds: frozenset[str]
    adapter: str
    adapter_version: str
    required_approval: str | None
    budget_cost: Mapping[str, int]
    placement_requirements: Mapping[str, Any]
    input_schema: Mapping[str, Any]
    output_schema: str
    evidence_contract: tuple[str, ...]
    binary: str | None = None
    process_tool_name: str | None = None
    default_timeout_ms: int = 30_000
    version_args: tuple[str, ...] = ("--version",)
    common_paths: tuple[str, ...] = ()
    arsenal_status: str = "wired"
    retest_contract: str | None = None
    planner_visible: bool = True
    hunt_executor: HuntExecutor | None = None
    planner_input_schema: Mapping[str, Any] | None = None
    redaction_contract: tuple[str, ...] = (
        "authorization headers", "cookies", "tokens", "private keys"
    )
    # Adapter identities a placement may execute for this capability besides the
    # primary one, as (adapter_name, adapter_version). Declared here so a receipt
    # can name the runtime that produced it while the registry keeps authority over
    # which runtimes a capability may run under: xss.verify proves a hash-route
    # parameter in the pinned browser, which Dalfox cannot reach.
    alternate_adapters: tuple[tuple[str, str], ...] = ()
    credential_transport: Literal["unverified", "not_used", "exact_origin"] = "unverified"
    credential_interruption: Literal["unverified", "not_needed", "cooperative"] = "unverified"

    def __post_init__(self) -> None:
        if not self.name or "." not in self.name:
            raise ValueError("capability names must be non-empty dotted identifiers")
        if self.default_timeout_ms <= 0:
            raise ValueError("default_timeout_ms must be positive")
        if self.credential_transport not in {"unverified", "not_used", "exact_origin"}:
            raise ValueError("invalid credential transport contract")
        if self.credential_interruption not in {"unverified", "not_needed", "cooperative"}:
            raise ValueError("invalid credential interruption contract")
        if (self.credential_transport == "not_used") != (self.credential_interruption == "not_needed"):
            raise ValueError("credential-free capabilities must declare interruption not needed")
        if self.credential_transport == "not_used" and (
            self.placement_requirements.get("credentials_resolved_server_side") or
            "as_principal" in self.input_schema.get("properties", {})
        ):
            raise ValueError("a credential consumer cannot declare credentials unused")
        if not self.target_kinds:
            raise ValueError("target_kinds must not be empty")
        if self.planner_visible and self.hunt_executor is None:
            raise ValueError(
                f"planner-visible capability {self.name} requires a Hunt executor"
            )
        metadata_action = self.name in {
            "targets.create", "targets.update", "targets.skill.create",
            "targets.skill.update", "targets.skill.delete",
        }
        if (metadata_action or self.required_approval == "operator_intent") and (
            self.risk_tier != "read_only" or self.hunt_executor != "inline"
            or not self.placement_requirements.get("control_plane")
            or (self.required_approval == "operator_intent" and
                not self.placement_requirements.get("user_confirmation"))
            or self.placement_requirements.get("network_reachability")
            or self.binary is not None
            or set(self.budget_cost) - {"tool_wall_seconds"}
        ):
            raise ValueError("metadata actions must stay within the control plane")
        for dimension, amount in self.budget_cost.items():
            if not str(dimension).strip() or int(amount) < 0:
                raise ValueError("budget costs require named non-negative dimensions")

    @property
    def requires_active_approval(self) -> bool:
        return (self.required_approval not in {None, "operator_intent"}) or self.risk_tier in {
            "active", "credential", "mutation"
        }

    def adapter_identities(self) -> tuple[tuple[str, str], ...]:
        """Every (adapter_name, adapter_version) this capability may execute under."""
        return ((self.adapter, self.adapter_version), *self.alternate_adapters)

    def identity_contract(self) -> dict[str, Any]:
        """Verified transport facts, never permission or proof of accepted identity."""
        return {"schema_version": "capability-identity/v1",
            "credential_transport": self.credential_transport,
            "credential_interruption": self.credential_interruption,
            "proves_application_identity": False,
            "proves_continuous_authentication": False}

    def scanner_template(self, builder: Any) -> dict[str, Any]:
        """Render the fixed scanner-process template from canonical metadata."""
        if not self.binary or not self.process_tool_name:
            raise ValueError(f"{self.name} is not an external process adapter")
        return {
            "binary": self.binary,
            "risk": "read_only" if self.risk_tier in {"read_only", "passive"} else "active",
            "default_timeout_ms": self.default_timeout_ms,
            "max_wire_requests": int(self.budget_cost.get("http_requests", 0)
                                     or self.budget_cost.get("tcp_ports_attempted", 0)
                                     or 1),
            "build": builder,
            "desc": self.description,
            "capability": self.name,
            "output_schema": self.output_schema,
            "evidence_contract": self.evidence_contract,
            "placement_requirements": dict(self.placement_requirements),
        }

    def planner_contract(self) -> dict[str, Any]:
        """Return typed planner authority and the fixed tool identity; never planner argv."""
        planner_input = dict(self.planner_input_schema or self.input_schema)
        placement_keys = {
            "network_reachability",
            "runtime_target_binding",
            "durable_reservation",
            "device_worker",
            "control_plane",
            "evidence_recording",
            "worker_private_result",
            "credentials_resolved_server_side",
            "user_confirmation",
        }
        return {
            "name": self.name,
            "description": self.description,
            "tool": {
                "name": self.binary or self.adapter,
                "binary": self.binary,
                "adapter": self.adapter,
                "alternate_adapters": [name for name, _ in self.alternate_adapters],
            },
            "risk_tier": self.risk_tier,
            "target_kinds": sorted(self.target_kinds),
            "input_schema": planner_input,
            "call": {
                "method": "POST",
                "url_template": f"/hunts/{{hunt_id}}/capabilities/{self.name}",
                "request_schema": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["idempotency_key", "input"],
                    "properties": {
                        "idempotency_key": {
                            "type": "string",
                            "minLength": HUNT_CAPABILITY_IDEMPOTENCY_MIN_LENGTH,
                            "maxLength": HUNT_CAPABILITY_IDEMPOTENCY_MAX_LENGTH,
                            "pattern": HUNT_CAPABILITY_IDEMPOTENCY_PATTERN,
                        },
                        "input": planner_input,
                    },
                },
            },
            "output_schema": self.output_schema,
            "budget_cost": dict(self.budget_cost),
            "required_approval": self.required_approval,
            "placement": {
                key: value
                for key, value in self.placement_requirements.items()
                if key in placement_keys
            },
            "evidence_contract": list(self.evidence_contract),
            "identity_contract": self.identity_contract(),
        }


class CapabilityRegistry:
    """Validated, immutable-by-convention source of capability truth."""

    def __init__(self, specs: Iterable[CapabilitySpec]) -> None:
        by_name: dict[str, CapabilitySpec] = {}
        by_process_tool: dict[str, CapabilitySpec] = {}
        for spec in specs:
            if spec.name in by_name:
                raise ValueError(f"duplicate capability: {spec.name}")
            by_name[spec.name] = spec
            if spec.process_tool_name:
                existing = by_process_tool.get(spec.process_tool_name)
                if existing is not None:
                    if (
                        spec.planner_visible
                        or spec.binary != existing.binary
                        or spec.adapter != existing.adapter
                    ):
                        raise ValueError(
                            f"ambiguous process tool: {spec.process_tool_name}"
                        )
                    # A server-only fixed profile may reuse the same binary
                    # adapter. Tool-name lookup remains bound to the public
                    # canonical capability registered first.
                    continue
                by_process_tool[spec.process_tool_name] = spec
        self._by_name = MappingProxyType(by_name)
        self._by_process_tool = MappingProxyType(by_process_tool)

    def require(self, name: str) -> CapabilitySpec:
        try:
            return self._by_name[str(name or "").strip().lower()]
        except KeyError as exc:
            raise KeyError(f"unknown capability: {name}") from exc

    def for_process_tool(self, tool_name: str) -> CapabilitySpec:
        try:
            return self._by_process_tool[str(tool_name or "").strip().lower()]
        except KeyError as exc:
            raise KeyError(f"unknown process tool: {tool_name}") from exc

    def list(
        self, *, target_kind: str | None = None, include_active: bool = True
    ) -> tuple[CapabilitySpec, ...]:
        specs = tuple(self._by_name.values())
        if target_kind:
            kind = str(target_kind).strip().lower()
            specs = tuple(spec for spec in specs if kind in spec.target_kinds)
        if not include_active:
            specs = tuple(spec for spec in specs if not spec.requires_active_approval)
        return specs

    def external_tools(self) -> tuple[CapabilitySpec, ...]:
        return tuple(spec for spec in self._by_name.values() if spec.binary)

    def process_tools(self) -> tuple[CapabilitySpec, ...]:
        return tuple(self._by_process_tool.values())

    def for_hunt_executor(self, executor: HuntExecutor) -> tuple[CapabilitySpec, ...]:
        return tuple(
            spec for spec in self._by_name.values()
            if spec.hunt_executor == executor
        )

    def validate_input(self, name: str, value: Any) -> dict[str, Any]:
        spec = self.require(name)
        if not isinstance(value, Mapping):
            raise CapabilityInputContractError("capability input must be an object")
        try:
            encoded = json.dumps(
                value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
            ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise CapabilityInputContractError(
                "capability input must be JSON serializable"
            ) from exc
        if len(encoded) > 65_536:
            raise CapabilityInputContractError(
                "capability input exceeds the 65536-byte limit"
            )
        _validate_schema_value(spec.input_schema, value, path="input", depth=0)
        _validate_login_bindings(spec.name, value)
        if spec.name == "http.request":
            try:
                validate_http_request_input(value)
            except ValueError as exc:
                raise CapabilityInputContractError(str(exc)) from exc
        return dict(value)

    def validate_hunt_input(self, name: str, value: Any) -> dict[str, Any]:
        """Validate the planner projection without exposing Scan-private fields."""
        spec = self.require(name)
        if spec.planner_input_schema is None:
            return self.validate_input(name, value)
        if not isinstance(value, Mapping):
            raise CapabilityInputContractError("capability input must be an object")
        try:
            encoded = json.dumps(
                value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
            ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise CapabilityInputContractError(
                "capability input must be JSON serializable"
            ) from exc
        if len(encoded) > 65_536:
            raise CapabilityInputContractError(
                "capability input exceeds the 65536-byte limit"
            )
        _validate_schema_value(
            spec.planner_input_schema, value, path="input", depth=0,
        )
        if spec.hunt_executor == "worker_scanner":
            try:
                validate_hunt_scanner_input(name, value)
            except HuntScannerInputError as exc:
                raise CapabilityInputContractError(str(exc)) from exc
        _validate_login_bindings(name, value)
        if name == "authz.verify":
            session_keys = {"primary_session_ref", "secondary_session_ref"}
            principal_keys = {"primary_principal", "secondary_principal"}
            captured_keys = {"primary_bindings", "secondary_bindings"}
            modes = [keys for keys in (session_keys, principal_keys, captured_keys) if keys & value.keys()]
            if len(modes) != 1 or not (modes[0] <= value.keys()):
                raise CapabilityInputContractError(
                    "authz.verify requires both session refs, both managed principals, or both "
                    "captured logins (primary_bindings and secondary_bindings), and never a mix"
                )
        return dict(value)


def _validate_login_bindings(name: str, value: Mapping[str, Any]) -> None:
    """A captured-login binding names its value one way: a response capture or a withheld value
    (the bounded schema subset has no nested oneOf, so it is enforced here). ``http.request``
    has its own binding contract."""
    if name == "http.request":
        return
    for key in ("request_bindings", "primary_bindings", "secondary_bindings"):
        entries = value.get(key)
        for item in entries if isinstance(entries, (list, tuple)) else ():
            if isinstance(item, Mapping) and (
                    ("withheld_ref" in item) == ("source_action_id" in item)
                    or ("source_action_id" in item) != ("capture_name" in item)):
                raise CapabilityInputContractError(
                    f"input.{key} entries name one value: source_action_id with capture_name, or withheld_ref")


def _validate_schema_value(
    schema: Mapping[str, Any], value: Any, *, path: str, depth: int,
) -> None:
    """Enforce the bounded JSON-Schema subset used by the canonical registry."""
    if depth > 12:
        raise CapabilityInputContractError(f"{path} is nested too deeply")
    expected = schema.get("type")
    if isinstance(expected, (list, tuple)):
        last_error: CapabilityInputContractError | None = None
        for option in expected:
            try:
                _validate_schema_value({**schema, "type": option}, value, path=path, depth=depth)
                return
            except CapabilityInputContractError as exc:
                last_error = exc
        if last_error is not None:
            raise last_error
        raise CapabilityInputContractError(f"{path} has invalid type")
    if expected == "object":
        if not isinstance(value, Mapping):
            raise CapabilityInputContractError(f"{path} must be an object")
        if len(value) > 256:
            raise CapabilityInputContractError(f"{path} has too many fields")
        properties = schema.get("properties") or {}
        required = set(schema.get("required") or ())
        missing = sorted(required - set(value))
        if missing:
            raise CapabilityInputContractError(
                f"{path} is missing required fields: {', '.join(missing)}"
            )
        if schema.get("additionalProperties") is False:
            unknown = sorted(set(value) - set(properties))
            if unknown:
                raise CapabilityInputContractError(
                    f"{path} contains unsupported fields: {', '.join(unknown)}"
                )
        for key, item in value.items():
            child = properties.get(key)
            if isinstance(child, Mapping):
                _validate_schema_value(
                    child, item, path=f"{path}.{key}", depth=depth + 1,
                )
    elif expected == "array":
        if not isinstance(value, (list, tuple)):
            raise CapabilityInputContractError(f"{path} must be an array")
        minimum = int(schema.get("minItems") or 0)
        maximum = int(schema.get("maxItems") or 2_048)
        if not minimum <= len(value) <= maximum:
            raise CapabilityInputContractError(
                f"{path} must contain between {minimum} and {maximum} items"
            )
        item_schema = schema.get("items")
        if isinstance(item_schema, Mapping):
            for index, item in enumerate(value):
                _validate_schema_value(
                    item_schema, item, path=f"{path}[{index}]", depth=depth + 1,
                )
    elif expected == "string":
        if not isinstance(value, str):
            raise CapabilityInputContractError(f"{path} must be a string")
        if len(value) < int(schema.get("minLength") or 0):
            raise CapabilityInputContractError(f"{path} is too short")
        if len(value) > int(schema.get("maxLength") or 16_384):
            raise CapabilityInputContractError(f"{path} is too long")
        pattern = schema.get("pattern")
        if pattern and re.fullmatch(str(pattern), value) is None:
            raise CapabilityInputContractError(f"{path} has an invalid format")
    elif expected == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            raise CapabilityInputContractError(f"{path} must be an integer")
        if "minimum" in schema and value < int(schema["minimum"]):
            raise CapabilityInputContractError(f"{path} is below its minimum")
        if "maximum" in schema and value > int(schema["maximum"]):
            raise CapabilityInputContractError(f"{path} exceeds its maximum")
    elif expected == "boolean":
        if not isinstance(value, bool):
            raise CapabilityInputContractError(f"{path} must be a boolean")
    if "enum" in schema and value not in schema["enum"]:
        raise CapabilityInputContractError(f"{path} is not an allowed value")


# The kind is a label on one asset, not a different runtime. A ``network`` Hunt resolves
# against the same targets table, URL and context pack as ``web`` and ``api``, and a device
# that serves HTTP is the same host either way: the operator should be able to examine one
# address as a target or as a connected device and get the same reach. Excluding those kinds
# here left a network Hunt with three capabilities and a device Hunt with six, neither of
# which could speak HTTP to what they found.
_HTTP_TARGETS = frozenset({"web", "api", "network", "device"})
_NETWORK_TARGETS = frozenset({"web", "api", "network", "device"})
# The connection-based network capabilities slice their address list from the
# reserved ``hosts_attempted`` grant, so a spec that omits that dimension can
# never bind a single address and self-skips as not_applicable on every run.
# Declare it beside the port grant: both are worst-case reservations, and this
# ceiling covers the resolved address set of a real web/API target.
_NETWORK_ADDRESS_GRANT = 8


def _schema(
    properties: Mapping[str, Any] | None = None, *, required: tuple[str, ...] = (),
) -> Mapping[str, Any]:
    schema: dict[str, Any] = {
        "type": "object", "properties": dict(properties or {}), "additionalProperties": False,
    }
    if required:
        schema["required"] = list(required)
    return schema


_HTTP_PRINCIPAL_BINDING_PROPERTIES: Mapping[str, Any] = MappingProxyType({
    "as_principal": {
        "type": "string", "enum": ["primary", "secondary", "service"],
        "description": ("Send as one of the target's identities selected for this Hunt (briefing "
                        "principals: label, role and slot); omit to send anonymously. Compare roles "
                        "by sending the same request as each slot."),
    },
    "principal_binding_digest": {
        "type": "string", "pattern": "^[0-9a-f]{64}$",
    },
})


# A read sent with a value this Hunt captured from a response (a login's session cookie) in one
# request header: the capture's reference, never its value.
_ARTIFACT_REQUEST_BINDINGS: Mapping[str, Any] = {
    "type": "array", "maxItems": 4, "items": {
        "type": "object", "additionalProperties": False,
        "required": ["header"],
        "oneOf": [{"required": ["source_action_id", "capture_name"]}, {"required": ["withheld_ref"]}],
        "properties": {
            # A value this Hunt withheld from an answer (withheld_values[].ref), e.g. a sign-in's token;
            # its form (withheld://hunt/<action id>/<n>) is checked where it is resolved.
            "withheld_ref": {"type": "string", "maxLength": 80},
            "source_action_id": {"type": "string", "maxLength": 36,
                "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"},
            "capture_name": {"type": "string", "pattern": r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$"},
            "header": {"type": "string", "pattern": r"^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,120}$"},
            "prefix": {"type": "string", "maxLength": 32},
        },
    },
}


# The request-body shape an injection capability may be pointed at. Declared here rather than
# passed around the contract: the capability's own schema is what bounds its inputs, and the
# redacted execution receipt records the field names it was given. Values never appear -- the body
# the tool sends is built from inert placeholders, and the tool supplies its own payloads.
_INJECTION_BODY_PROPERTIES: Mapping[str, Any] = {
    "method": {"type": "string"},
    "content_type": {"type": "string"},
    "body_field_names": {"type": "array"},
    "injection_field": {"type": "string"},
}
# Staged SQLi verification only: the subset of the tested fields one run hands sqlmap (``-p``).
_SQLI_INJECTION_BODY_PROPERTIES: Mapping[str, Any] = {
    **_INJECTION_BODY_PROPERTIES,
    "injection_fields": {"type": "array", "items": {"type": "string"}},
}


# A recognised product's own template checks (runtime/product_templates.py).
_PRODUCT_TEMPLATE_PROPERTIES: Mapping[str, Any] = MappingProxyType({
    "product": {
        "type": "string", "enum": list(PRODUCT_KEYS),
        "description": "Run this recognised product's templates from the pinned bundle instead of "
                       "the passive pack (no intrusive, out-of-band or login-attempt templates).",
    },
    "product_checks": {
        "type": "string", "enum": list(PRODUCT_CHECKS),
        "description": "read_only (default): GET/HEAD templates without attack input. "
                       "state_changing: non-GET and exploit-class templates; needs state-changing "
                       "permission and holds every request as state-changing.",
    },
    "product_window": {
        "type": "integer", "minimum": 0, "maximum": MAX_PRODUCT_WINDOW,
        "description": "Which window of a large product selection to run (0 first).",
    },
})
_SAME_ORIGIN_PATH_PROPERTY: Mapping[str, Any] = {
    "type": "string",
    "minLength": 1,
    "maxLength": 2_048,
    "pattern": r"^/(?!/)[^\r\n]*$",
}


# A service origin on the same authorized target host. Scheme and port are
# service coordinates on the already-authorized asset, not a new authorization
# boundary, so any valid port is allowed under the Hunt's active target
# authorization. Another host is admitted only as a destination a person
# authorized for this Hunt (target.authorize), and never for a scanner.
_SERVICE_ORIGIN_DESCRIPTION = (
    "HTTP(S) service origin on the same authorized target host. Any valid "
    "port is allowed under the Hunt's active target authorization; another "
    "host only when a person authorized it as a destination for this Hunt, "
    "and never for a scanner capability."
)
_SERVICE_ORIGIN_PROPERTY: Mapping[str, Any] = {
    "type": "string",
    "minLength": 1,
    "maxLength": 2_048,
    "description": _SERVICE_ORIGIN_DESCRIPTION,
}


# The service an artifact read goes to. A network target names a host and no HTTP service of
# its own, so a read there names one; elsewhere it defaults to the target's own service.
_ARTIFACT_ORIGIN_PROPERTY: Mapping[str, Any] = {
    **_SERVICE_ORIGIN_PROPERTY,
    "description": (
        "HTTP(S) service origin on the same authorized target host, checked as for "
        "http.request; defaults to the target's own service. Required on a network target, "
        "which names a host and no HTTP service. Another port needs the Hunt's active-testing "
        "authority; another host only a destination a person authorized for this Hunt."
    ),
}


def _http_principal_schema(
    properties: Mapping[str, Any] | None = None, *, required: tuple[str, ...] = (),
) -> Mapping[str, Any]:
    """Declare the content-free identity binding shared by HTTP capabilities."""
    merged = dict(properties or {})
    # Every HTTP-capable capability may be pointed at another service port on
    # the same authorized host; a caller that declares its own origin keeps it.
    merged.setdefault("origin", _SERVICE_ORIGIN_PROPERTY)
    merged.update(_HTTP_PRINCIPAL_BINDING_PROPERTIES)
    return _schema(merged, required=required)


from .asset_capability_specs import asset_capability_specs
try:
    from scanner_tools.web_identity import request_ceiling as _web_identify_ceiling
except (ImportError, ModuleNotFoundError):  # package import layout
    from scanner.scanner_tools.web_identity import request_ceiling as _web_identify_ceiling
_WEB_IDENTIFY_REQUESTS = _web_identify_ceiling()
from .ssh_command_contract import ssh_command_specs
from .investigation_specs import investigation_specs

CAPABILITY_REGISTRY = CapabilityRegistry(
    (
        *asset_capability_specs(CapabilitySpec, _schema, _HTTP_TARGETS),
        *ssh_command_specs(CapabilitySpec, _schema, _NETWORK_TARGETS),
        *investigation_specs(CapabilitySpec, _schema, _NETWORK_TARGETS),
        CapabilitySpec(
            "scan.finalize",
            "Build one deterministic report from immutable action receipts and manifests.",
            "internal", "passive", _HTTP_TARGETS, "scanner.report", "1",
            None,
            {"tool_wall_seconds": 1},
            {
                "network_reachability": False,
                "runtime_target_binding": False,
                "fixed_stage_plan": True,
                "durable_reservation": True,
                "placed_evidence_only": True,
                "offline_only": True,
            },
            _schema(),
            "scan-report/v2",
            ("scan_report", "coverage_summary", "tool_receipts"),
            planner_visible=False,
            credential_transport="not_used", credential_interruption="not_needed",
        ),
        CapabilitySpec(
            "scan.execute",
            "Deprecated compatibility identity for historical monolithic Scan receipts.",
            "internal", "passive", _HTTP_TARGETS, "scanner.dast.compat", "1",
            None,
            {"tool_wall_seconds": 1},
            {
                "network_reachability": False,
                "runtime_target_binding": False,
                "deprecated_compatibility": True,
            },
            _schema(),
            "scan-report/v1",
            ("historical_scan_report",),
            planner_visible=False,
        ),
        CapabilitySpec(
            "web.probe", "Passive HTTP fingerprint of a target-bound URL.",
            "external_tool", "read_only", _HTTP_TARGETS, "httpx", "1",
            None, {"http_requests": 1, "tool_wall_seconds": 30},
            {"network_reachability": True, "binary": "httpx"},
            _http_principal_schema(),
            "httpx-json/v1", ("http_observation",), "httpx", "httpx", 30_000,
            ("-version",), ("/opt/tools/httpx",),
            hunt_executor="worker_scanner",
        ),
        CapabilitySpec(
            "templates.scan",
            # Target-bound Nuclei template scan. Hunt runs the reviewed GET-only
            # passive pack through this spec (options swapped server-side); the
            # deterministic Scan's active batch runs it under an authorization-aware
            # selection that includes non-GET templates only when state-changing
            # HTTP is authorized (see scan/nuclei_template_index.py). Mutation
            # authority and the state-changing budget are declared on the planned
            # templates.active_batch capability; this per-attempt adapter keeps its
            # Hunt-passive placement so an active-but-not-state-changing Hunt still
            # runs the GET-only pack.
            "Target-bound Nuclei template scan; non-GET templates run only when "
            "state-changing HTTP is authorized.",
            "external_tool", "active", _HTTP_TARGETS, "nuclei", "1",
            "active_testing", {"http_requests": 4_000, "tool_wall_seconds": 300},
            {
                "network_reachability": True,
                "binary": "nuclei",
                "server_owned_template_pack": True,
                "state_changing_http": False,
                "oob_interactions": False,
            },
            _http_principal_schema({
                "path": _SAME_ORIGIN_PATH_PROPERTY,
                "severity": {"type": "string"},
                "tags": {"type": "string"},
                "template_ids": {"type": "string"},
                "template_pack_digest": {
                    "type": "string", "pattern": "^[0-9a-f]{64}$",
                },
                "template_request_cost_upper_bound": {
                    "type": "integer", "minimum": 1,
                },
                **_PRODUCT_TEMPLATE_PROPERTIES,
            }),
            "nuclei-jsonl/v1", ("template_match", "request_response"),
            "nuclei", "nuclei", 300_000, ("-version",), ("/opt/tools/nuclei",),
            retest_contract="rerun-template-or-family-on-same-surface",
            hunt_executor="worker_scanner",
            planner_input_schema=_http_principal_schema({
                **HUNT_SCANNER_SESSION_PROPERTIES,
                **_PRODUCT_TEMPLATE_PROPERTIES,
                "path": _SAME_ORIGIN_PATH_PROPERTY,
                "severity": {
                    "type": "string",
                    "pattern": "^(info|low|medium|high|critical)(,(info|low|medium|high|critical))*$",
                    "maxLength": 100,
                },
                "tags": {
                    "type": "string", "pattern": "^[a-z0-9_-]+(,[a-z0-9_-]+)*$",
                    "maxLength": 200,
                    "description": "Filter the server-reviewed GET-only template pack by tag; cannot enable mutating or OOB templates.",
                },
            }),
        ),
        CapabilitySpec(
            "templates.passive_scan",
            "Reviewed target-bound GET-only Nuclei template allowlist.",
            "external_tool", "read_only", _HTTP_TARGETS, "nuclei", "1",
            None, {"http_requests": 7, "tool_wall_seconds": 30},
            {"network_reachability": True, "binary": "nuclei"},
            _http_principal_schema({
                "severity": {
                    "type": "string",
                    "enum": ["critical,high,medium,low,info"],
                },
                "template_ids": {
                    "type": "string", "pattern": "^[a-z0-9,-]{1,512}$",
                },
                "template_pack_digest": {
                    "type": "string", "pattern": "^[0-9a-f]{64}$",
                },
                "template_request_cost_upper_bound": {
                    "type": "integer", "enum": [7],
                },
            }),
            "nuclei-jsonl/v1", ("template_match", "request_response"),
            "nuclei", "nuclei", 30_000, ("-version",), ("/opt/tools/nuclei",),
            retest_contract="rerun-template-on-same-surface",
            planner_visible=False,
        ),
        CapabilitySpec(
            "templates.passive_batch",
            "Reviewed GET-only Nuclei pack over one immutable endpoint slice.",
            "internal", "read_only", _HTTP_TARGETS, "nuclei.batch", "1",
            None, {"http_requests": 350, "tool_wall_seconds": 60},
            {
                "network_reachability": True,
                "binary": "nuclei",
                "single_worker_batch": True,
                "durable_attempt_checkpoints": True,
            },
            _schema({
                "target_ref": {"type": "string"},
                "target_manifest_ref": {"type": "object"},
                "template_manifest_ref": {"type": "object"},
                "slice": {"type": "object"},
                "profile": {"type": "string"},
                "proof_policy": {"type": "string"},
            }, required=(
                "target_manifest_ref", "template_manifest_ref", "slice",
                "profile", "proof_policy",
            )),
            "nuclei-batch/v1", (
                "candidate_attempt", "template_match", "request_response",
            ),
            retest_contract="rerun-template-on-same-surface",
            planner_visible=False,
        ),
        CapabilitySpec(
            "templates.active_batch",
            # The active Nuclei family may send state-changing methods: its
            # authorization-aware selection (scan/nuclei_template_index.py) runs
            # non-GET templates only when state-changing HTTP is authorized, and
            # always excludes intrusive/destructive templates. The state-changing
            # budget is reserved only when that authority is granted and settled to
            # the requests actually sent when non-GET templates were in the run.
            "Active Nuclei pack over one immutable endpoint slice; may send "
            "state-changing methods when authorized.",
            "internal", "active", _HTTP_TARGETS, "nuclei.batch", "1",
            "active_testing", {
                "http_requests": 4_000,
                "state_changing_requests": 4_000,
                "tool_wall_seconds": 300,
            },
            {
                "network_reachability": True,
                "binary": "nuclei",
                "single_worker_batch": True,
                "durable_attempt_checkpoints": True,
                "state_changing_http": True,
            },
            _schema({
                "target_ref": {"type": "string"},
                "target_manifest_ref": {"type": "object"},
                "template_manifest_ref": {"type": "object"},
                "slice": {"type": "object"},
                "profile": {"type": "string"},
                "proof_policy": {"type": "string"},
            }, required=(
                "target_manifest_ref", "template_manifest_ref", "slice",
                "profile", "proof_policy",
            )),
            "nuclei-batch/v1", (
                "candidate_attempt", "template_match", "request_response",
            ),
            retest_contract="rerun-template-or-family-on-same-surface",
            planner_visible=False,
        ),
        CapabilitySpec(
            "web.crawl", "Bounded same-host crawl and JavaScript endpoint discovery.",
            "external_tool", "read_only", _HTTP_TARGETS, "katana", "1",
            None, {"http_requests": 150, "tool_wall_seconds": 75},
            {"network_reachability": True, "binary": "katana"},
            _http_principal_schema(),
            "katana-lines/v1", ("crawl_observation",), "katana", "katana", 75_000,
            ("-version",), ("/opt/tools/katana",),
            hunt_executor="worker_scanner",
            planner_input_schema=_http_principal_schema(dict(HUNT_SCANNER_SESSION_PROPERTIES)),
        ),
        CapabilitySpec(
            "web.browser_crawl",
            "Bounded same-host headless browse that observes the application's own "
            "runtime requests.",
            "external_tool", "read_only", _HTTP_TARGETS, "katana", "1",
            None, {"http_requests": 600, "tool_wall_seconds": 150},
            {
                "network_reachability": True,
                "binary": "katana",
                "browser_runtime": "system_chromium",
            },
            _http_principal_schema(),
            "katana-lines/v1", ("crawl_observation",),
            "katana", "katana_headless", 150_000,
            ("-version",), ("/opt/tools/katana",),
            hunt_executor="worker_scanner",
            # Anonymous in a Hunt: the headless browser does not reliably send request headers
            # on the requests the application itself makes (hunt_scanner_contract).
            planner_input_schema=_schema({"origin": _SERVICE_ORIGIN_PROPERTY}),
        ),
        CapabilitySpec(
            "web.spec_ingest",
            "Fetch what the target declares about itself (OpenAPI, robots.txt, llms.txt) and declare its routes.",
            "internal", "read_only", _HTTP_TARGETS, "agent.spec_ingest", "1",
            # Nine conventional spec locations plus the two hint files, and headroom.
            None, {"http_requests": 14, "tool_wall_seconds": 30},
            {"network_reachability": True, "runtime_target_binding": True},
            _http_principal_schema(),
            "spec-ingest/v1", ("discovered_route",),
            planner_visible=False,
        ),
        CapabilitySpec(
            "web.identify",
            "Identify the products behind the target's origin from fixed read-only product recipes "
            "(identity signals, a version parser and a negative control per base path).",
            "internal", "read_only", _HTTP_TARGETS, "scanner.web_identity", "1",
            # The catalogue's exact request ceiling (three bases, every mount, plugin readmes).
            None, {"http_requests": _WEB_IDENTIFY_REQUESTS, "tool_wall_seconds": 180},
            {"network_reachability": True, "runtime_target_binding": True,
             "http_destinations": "bound_origins_only"},
            _schema(), "web-identity/v1", ("http_component", "tool_receipt"),
            planner_visible=False,
            credential_transport="not_used", credential_interruption="not_needed",
        ),
        CapabilitySpec(
            "web.content_discover", "Bounded content discovery using a bundled wordlist.",
            "external_tool", "read_only", _HTTP_TARGETS, "ffuf", "1",
            None, {"http_requests": 220, "tool_wall_seconds": 75},
            {"network_reachability": True, "binary": "ffuf"},
            _http_principal_schema({
                "wordlist": {
                    "type": "string", "enum": ["common", "api", "admin", "corporate"],
                },
            }),
            "ffuf-json/v1", ("content_discovery_observation",), "ffuf", "ffuf", 75_000,
            ("-V",), ("/opt/tools/ffuf",),
            hunt_executor="worker_scanner",
            planner_input_schema=_http_principal_schema({
                **HUNT_SCANNER_SESSION_PROPERTIES,
                "wordlist": {
                    "type": "string", "enum": ["common", "api", "admin", "corporate"],
                },
            }),
        ),
        CapabilitySpec(
            "xss.verify", "Bounded target-bound Dalfox XSS verification.",
            "external_tool", "active", _HTTP_TARGETS, "dalfox", "1",
            "active_testing", {
                "http_requests": 400, "tool_wall_seconds": 120,
                # Two browser actions: a deep DOM-XSS proof on a hash-route parameter
                # runs in the pinned browser (navigation plus proof check), which is
                # the only runtime that can reach a URL fragment.
                "browser_actions": 2,
            },
            {"network_reachability": True, "binary": "dalfox"},
            _http_principal_schema({
                "path": _SAME_ORIGIN_PATH_PROPERTY,
                **_INJECTION_BODY_PROPERTIES,
                "severity": {
                    "type": "string", "enum": ["low", "medium", "high"],
                },
                "deep_domxss": {"type": "boolean"},
            }),
            "dalfox-jsonl/v1", ("xss_reflection_or_browser_proof",),
            "dalfox", "dalfox", 120_000, ("version",), ("/opt/tools/dalfox",),
            hunt_executor="worker_scanner",
            planner_input_schema=_http_principal_schema({
                **HUNT_SCANNER_SESSION_PROPERTIES,
                "path": {**_SAME_ORIGIN_PATH_PROPERTY, "description": HUNT_VERIFIER_PATH_DESCRIPTION},
                **HUNT_INJECTION_BODY_PROPERTIES,
                "severity": {
                    "type": "string", "enum": ["low", "medium", "high"],
                },
                "deep_domxss": {"type": "boolean"},
            }),
            alternate_adapters=(("playwright", "1"),),
        ),
        CapabilitySpec(
            "xss.verify_batch",
            "Bounded Dalfox verification over one immutable candidate slice.",
            "internal", "active", _HTTP_TARGETS, "dalfox.batch", "1",
            "active_testing", {
                "http_requests": 1_000,
                "state_changing_requests": 1_000,
                "tool_wall_seconds": 300,
            },
            {
                "network_reachability": True,
                "binary": "dalfox",
                "single_worker_batch": True,
                "durable_attempt_checkpoints": True,
            },
            _schema({
                "candidate_manifest_ref": {"type": "object"},
                "endpoint_manifest_ref": {"type": "object"},
                "slice": {"type": "object"},
                "profile": {"type": "string"},
                "proof_policy": {"type": "string"},
            }, required=(
                "candidate_manifest_ref", "slice", "profile", "proof_policy",
            )),
            "dalfox-batch/v1", (
                "candidate_attempt", "xss_reflection_or_browser_proof",
            ),
            planner_visible=False,
        ),
        CapabilitySpec(
            "xss.browser_prove_batch",
            "Prove ranked XSS candidates in a target-bound Playwright runtime.",
            "browser", "active", _HTTP_TARGETS, "playwright.xss_proof_batch", "1",
            "active_testing",
            {
                "browser_actions": 20,
                "http_requests": 500,
                "state_changing_requests": 20,
                "tool_wall_seconds": 300,
            },
            {
                "network_reachability": True,
                "runtime_target_binding": True,
                "browser_runtime": "playwright",
                "deterministic_proof_contract": True,
                "single_worker_batch": True,
                "durable_attempt_checkpoints": True,
            },
            _schema({
                "candidate_manifest_ref": {"type": "object"},
                "endpoint_manifest_ref": {"type": "object"},
                "slice": {"type": "object"},
                "profile": {"type": "string"},
                "proof_policy": {"type": "string"},
            }, required=(
                "candidate_manifest_ref", "slice", "profile", "proof_policy",
            )),
            "xss-browser-proof-batch/v1",
            ("candidate_attempt", "xss_browser_execution_proof"),
            planner_visible=False,
            retest_contract="rerun-exact-headless-xss-proof",
        ),
        CapabilitySpec(
            "sqli.verify", "Bounded target-bound SQL injection verification.",
            "external_tool", "active", _HTTP_TARGETS, "sqlmap", "1",
            "active_testing", {"http_requests": 900, "tool_wall_seconds": 300},
            {"network_reachability": True, "binary": "sqlmap"},
            _http_principal_schema({
                "path": _SAME_ORIGIN_PATH_PROPERTY,
                **_SQLI_INJECTION_BODY_PROPERTIES,
            }),
            "sqlmap-output/v1", ("sqli_dbms_or_error_proof",),
            "sqlmap", "sqlmap", 300_000, ("--version",), ("/opt/tools/sqlmap",),
            arsenal_status="gated", retest_contract="rerun-request-with-sqli-proof",
            hunt_executor="worker_scanner",
            planner_input_schema=_http_principal_schema({
                **HUNT_SCANNER_SESSION_PROPERTIES,
                "path": {**_SAME_ORIGIN_PATH_PROPERTY, "description": HUNT_VERIFIER_PATH_DESCRIPTION},
                **HUNT_INJECTION_BODY_PROPERTIES,
            }),
        ),
        CapabilitySpec(
            "sqli.verify_batch",
            "Bounded SQLMap verification over one immutable candidate slice.",
            "internal", "active", _HTTP_TARGETS, "sqlmap.batch", "1",
            "active_testing", {
                "http_requests": 1_800,
                "state_changing_requests": 1_800,
                "tool_wall_seconds": 300,
            },
            {
                "network_reachability": True,
                "binary": "sqlmap",
                "single_worker_batch": True,
                "durable_attempt_checkpoints": True,
            },
            _schema({
                "candidate_manifest_ref": {"type": "object"},
                "endpoint_manifest_ref": {"type": "object"},
                "slice": {"type": "object"},
                "profile": {"type": "string"},
                "proof_policy": {"type": "string"},
                # Candidates of the slice that may run at once (scan/sqli_concurrency.py).
                "candidate_concurrency": {"type": "integer", "minimum": 1, "maximum": 4},
            }, required=(
                "candidate_manifest_ref", "slice", "profile", "proof_policy",
            )),
            "sqlmap-batch/v1", (
                "candidate_attempt", "sqli_dbms_or_error_proof",
            ),
            arsenal_status="gated",
            retest_contract="rerun-request-with-sqli-proof",
            planner_visible=False,
        ),
        CapabilitySpec(
            "sqli.prove_batch",
            "Reproduce SQL injection candidates under deterministic differential proof contracts.",
            "internal", "active", _HTTP_TARGETS, "sqli.proof_batch", "1",
            "active_testing", {
                "http_requests": 200,
                "state_changing_requests": 200,
                "tool_wall_seconds": 180,
            },
            {
                "network_reachability": True,
                "runtime_target_binding": True,
                "deterministic_proof_contract": True,
                "single_worker_batch": True,
                "durable_attempt_checkpoints": True,
                "private_request_reference": True,
            },
            _schema({
                "candidate_manifest_ref": {"type": "object"},
                "endpoint_manifest_ref": {"type": "object"},
                "request_candidate_manifest_ref": {"type": "object"},
                "slice": {"type": "object"},
                "profile": {"type": "string"},
                "proof_policy": {"type": "string"},
            }, required=("slice", "profile", "proof_policy")),
            "sqli-proof-batch/v1", ("candidate_attempt", "sqli_deterministic_proof"),
            arsenal_status="wired",
            retest_contract="rerun-exact-sqli-proof-contract",
            planner_visible=False,
        ),
        CapabilitySpec(
            "xss.request_verify",
            "Verify reflection in one exact worker-private JSON or form request.",
            "http", "mutation", _HTTP_TARGETS, "request_mutation.xss", "1",
            "state_changing_http",
            {
                "http_requests": 2,
                "state_changing_requests": 2,
                "tool_wall_seconds": 20,
            },
            {
                "network_reachability": True,
                "runtime_target_binding": True,
                "private_request_reference": True,
            },
            _schema({
                "request_candidate_manifest_ref": {"type": "object"},
                "request_candidate_index": {
                    "type": "integer", "minimum": 0, "maximum": 1_999,
                },
            }, required=(
                "request_candidate_manifest_ref", "request_candidate_index",
            )),
            "request-xss-differential/v1",
            ("xss_reflection_differential", "tool_receipt"),
            planner_visible=False,
            retest_contract="rerun-exact-request-with-xss-differential",
        ),
        CapabilitySpec(
            "sqli.request_verify",
            "Verify SQL error differentials in one exact worker-private JSON or form request.",
            "http", "mutation", _HTTP_TARGETS, "request_mutation.sqli", "1",
            "state_changing_http",
            {
                "http_requests": 2,
                "state_changing_requests": 2,
                "tool_wall_seconds": 20,
            },
            {
                "network_reachability": True,
                "runtime_target_binding": True,
                "private_request_reference": True,
                "data_extraction": False,
                "time_based_techniques": False,
            },
            _schema({
                "request_candidate_manifest_ref": {"type": "object"},
                "request_candidate_index": {
                    "type": "integer", "minimum": 0, "maximum": 1_999,
                },
            }, required=(
                "request_candidate_manifest_ref", "request_candidate_index",
            )),
            "request-sqli-differential/v1",
            ("sqli_error_differential", "tool_receipt"),
            planner_visible=False,
            retest_contract="rerun-exact-request-with-sqli-differential",
        ),
        CapabilitySpec(
            "xss.request_verify_batch",
            "Verify exact worker-private JSON or form fields in one bounded batch.",
            "internal", "active", _HTTP_TARGETS, "request_mutation.xss_batch", "1",
            "active_testing",
            {
                "http_requests": 40,
                "state_changing_requests": 40,
                "tool_wall_seconds": 120,
            },
            {
                "network_reachability": True,
                "runtime_target_binding": True,
                "private_request_reference": True,
                "single_worker_batch": True,
                "durable_attempt_checkpoints": True,
            },
            _schema({
                "request_candidate_manifest_ref": {"type": "object"},
                "slice": {"type": "object"},
                "profile": {"type": "string"},
                "proof_policy": {"type": "string"},
            }, required=(
                "request_candidate_manifest_ref", "slice", "profile", "proof_policy",
            )),
            "request-xss-batch/v1",
            ("candidate_attempt", "xss_reflection_differential", "tool_receipt"),
            planner_visible=False,
            retest_contract="rerun-exact-request-with-xss-differential",
        ),
        CapabilitySpec(
            "sqli.request_verify_batch",
            "Verify exact worker-private JSON or form fields in one bounded batch.",
            "internal", "active", _HTTP_TARGETS, "request_mutation.sqli_batch", "1",
            "active_testing",
            {
                "http_requests": 40,
                "state_changing_requests": 40,
                "tool_wall_seconds": 120,
            },
            {
                "network_reachability": True,
                "runtime_target_binding": True,
                "private_request_reference": True,
                "data_extraction": False,
                "time_based_techniques": False,
                "single_worker_batch": True,
                "durable_attempt_checkpoints": True,
            },
            _schema({
                "request_candidate_manifest_ref": {"type": "object"},
                "slice": {"type": "object"},
                "profile": {"type": "string"},
                "proof_policy": {"type": "string"},
            }, required=(
                "request_candidate_manifest_ref", "slice", "profile", "proof_policy",
            )),
            "request-sqli-batch/v1",
            ("candidate_attempt", "sqli_error_differential", "tool_receipt"),
            planner_visible=False,
            retest_contract="rerun-exact-request-with-sqli-differential",
        ),
        CapabilitySpec(
            "exposure.verify_batch",
            "Read endpoints and well-known sensitive locations with GET only and prove "
            "content disclosure by file-type signature over one bounded slice.",
            # Read-only (ADR 0001 passive): fixed GETs, redirects off, no input varied.
            "internal", "read_only", _HTTP_TARGETS, "exposure.probe_batch", "1",
            None,
            {"http_requests": 300, "tool_wall_seconds": 180},
            {
                "network_reachability": True,
                "runtime_target_binding": True,
                "deterministic_proof_contract": True,
                "single_worker_batch": True,
                "durable_attempt_checkpoints": True,
            },
            _schema({
                "endpoint_manifest_ref": {"type": "object"},
                "slice": {"type": "object"},
                "profile": {"type": "string"},
                "proof_policy": {"type": "string"},
            }, required=("endpoint_manifest_ref", "slice", "profile", "proof_policy")),
            "exposure-probe-batch/v1",
            ("candidate_attempt", "sensitive_exposure_proof"),
            arsenal_status="wired",
            retest_contract="rerun-exact-exposure-probe",
            planner_visible=False,
        ),
        CapabilitySpec(
            "nosqli.verify_batch",
            "Prove NoSQL operator injection with a repeated sentinel differential "
            "over query and worker-private JSON candidates.",
            "internal", "active", _HTTP_TARGETS, "nosqli.verify_batch", "1",
            "active_testing",
            {
                "http_requests": 200,
                "state_changing_requests": 200,
                "tool_wall_seconds": 180,
            },
            {
                "network_reachability": True,
                "runtime_target_binding": True,
                "deterministic_proof_contract": True,
                "single_worker_batch": True,
                "durable_attempt_checkpoints": True,
            },
            _schema({
                "candidate_manifest_ref": {"type": "object"},
                "endpoint_manifest_ref": {"type": "object"},
                "request_candidate_manifest_ref": {"type": "object"},
                "slice": {"type": "object"},
                "profile": {"type": "string"},
                "proof_policy": {"type": "string"},
            }, required=("slice", "profile", "proof_policy")),
            "nosqli-verify-batch/v1",
            ("candidate_attempt", "nosqli_proof"),
            arsenal_status="wired",
            retest_contract="rerun-exact-nosqli-differential",
            planner_visible=False,
        ),
        CapabilitySpec(
            "injection.verify_batch",
            "Prove server-side template injection, path traversal, command injection, XML "
            "external entity injection and in-band request forgery with repeated differentials "
            "against a silent control, over query, path and worker-private body candidates.",
            "internal", "active", _HTTP_TARGETS, "injection.verify_batch", "1",
            "active_testing",
            {
                "http_requests": 400,
                "state_changing_requests": 400,
                "tool_wall_seconds": 300,
            },
            {
                "network_reachability": True,
                "runtime_target_binding": True,
                "deterministic_proof_contract": True,
                "single_worker_batch": True,
                "durable_attempt_checkpoints": True,
            },
            _schema({
                "candidate_manifest_ref": {"type": "object"},
                "endpoint_manifest_ref": {"type": "object"},
                "request_candidate_manifest_ref": {"type": "object"},
                "slice": {"type": "object"},
                "profile": {"type": "string"},
                "proof_policy": {"type": "string"},
            }, required=("slice", "profile", "proof_policy")),
            "injection-verify-batch/v1",
            ("candidate_attempt", "injection_proof"),
            arsenal_status="wired",
            retest_contract="rerun-exact-injection-differential",
            planner_visible=False,
        ),
        CapabilitySpec(
            "redirect.verify_batch",
            "Check discovered redirect parameters for open redirects: one GET per parameter set "
            "to a non-resolving out-of-scope canary URL, redirects not followed, the Location "
            "header is the proof.",
            # Active: the parameter value is varied. Every request is still a read-only GET and
            # the canary destination is never contacted.
            "internal", "active", _HTTP_TARGETS, "redirect.verify_batch", "1",
            "active_testing",
            {"http_requests": 100, "tool_wall_seconds": 60},
            {
                "network_reachability": True,
                "runtime_target_binding": True,
                "deterministic_proof_contract": True,
                "single_worker_batch": True,
                "durable_attempt_checkpoints": True,
            },
            _schema({
                "endpoint_manifest_ref": {"type": "object"},
                "slice": {"type": "object"},
                "profile": {"type": "string"},
                "proof_policy": {"type": "string"},
            }, required=("endpoint_manifest_ref", "slice", "profile", "proof_policy")),
            "open-redirect-probe-batch/v1",
            ("candidate_attempt", "open_redirect_proof"),
            arsenal_status="wired",
            retest_contract="rerun-exact-redirect-probe",
            planner_visible=False,
        ),
        CapabilitySpec(
            "graphql.verify_batch",
            "Check discovered GraphQL endpoints for field suggestions and missing alias or "
            "duplicate-field limits with fixed GET documents over one bounded slice.",
            # Active: the documents deliberately exercise a hypothesis (a misspelt field, a
            # hundred aliases). Every request is still a GET that selects no application field.
            "internal", "active", _HTTP_TARGETS, "graphql.verify_batch", "1",
            "active_testing",
            {"http_requests": 200, "tool_wall_seconds": 120},
            {
                "network_reachability": True,
                "runtime_target_binding": True,
                "deterministic_proof_contract": True,
                "single_worker_batch": True,
                "durable_attempt_checkpoints": True,
            },
            _schema({
                "endpoint_manifest_ref": {"type": "object"},
                "slice": {"type": "object"},
                "profile": {"type": "string"},
                "proof_policy": {"type": "string"},
            }, required=("endpoint_manifest_ref", "slice", "profile", "proof_policy")),
            "graphql-probe-batch/v1",
            ("candidate_attempt", "graphql_proof"),
            arsenal_status="wired",
            retest_contract="rerun-exact-graphql-check",
            planner_visible=False,
        ),
        CapabilitySpec(
            "authz_surface.verify_batch",
            "Prove broken function-level authorization by comparing anonymous and "
            "authenticated access across a bounded route slice.",
            "internal", "active", _HTTP_TARGETS, "authz_surface.verify_batch", "1",
            "active_testing",
            {"http_requests": 300, "tool_wall_seconds": 180},
            {
                "network_reachability": True,
                "runtime_target_binding": True,
                "deterministic_proof_contract": True,
                "requires_primary_principal": True,
                "single_worker_batch": True,
                "durable_attempt_checkpoints": True,
            },
            _schema({
                "endpoint_manifest_ref": {"type": "object"},
                "slice": {"type": "object"},
                "profile": {"type": "string"},
                "proof_policy": {"type": "string"},
            }, required=("endpoint_manifest_ref", "slice", "profile", "proof_policy")),
            "authz-surface-batch/v1",
            ("candidate_attempt", "authz_surface_proof"),
            arsenal_status="wired",
            retest_contract="rerun-exact-authz-surface-differential",
            planner_visible=False,
        ),
        CapabilitySpec(
            "service.fingerprint", "Bounded connection-based service/version fingerprint.",
            "network_tcp", "active", _NETWORK_TARGETS, "nmap", "1",
            "network_discovery", {
                "hosts_attempted": _NETWORK_ADDRESS_GRANT,
                "tcp_ports_attempted": 60, "tool_wall_seconds": 90,
            },
            {"network_reachability": True, "binary": "nmap"}, _schema({
                "ports": {"type": "array", "items": {"type": "integer", "minimum": 1, "maximum": 65535}, "minItems": 1, "maxItems": 256},
                "profile": {"type": "string", "enum": ["version_light", "version_default"]},
            }, required=("ports",)),
            "nmap-xml/v1", ("open_port_observation", "service_observation"),
            "nmap", "nmap", 90_000, ("--version",), ("/opt/tools/nmap",),
            arsenal_status="gated",
            hunt_executor="worker_network",
        ),
        CapabilitySpec(
            "service.nse_check",
            "Run up to three reviewed, low-impact Nmap NSE service checks on up to four bound TCP ports; results are observations, not vulnerability proof.",
            "network_tcp", "active", _NETWORK_TARGETS, "nmap", "1",
            "network_discovery", {
                "hosts_attempted": _NETWORK_ADDRESS_GRANT,
                "tcp_ports_attempted": 4 * _NETWORK_ADDRESS_GRANT,
                "http_requests": 52 * _NETWORK_ADDRESS_GRANT,
                "tool_wall_seconds": 90 * _NETWORK_ADDRESS_GRANT,
            },
            {"network_reachability": True, "binary": "nmap", "server_owned_nse_allowlist": True},
            _schema({
                "ports": {"type": "array", "items": {"type": "integer", "minimum": 1, "maximum": 65535},
                          "minItems": 1, "maxItems": 4},
                "scripts": {"type": "array", "items": {"type": "string", "enum": [
                    "ssl-enum-ciphers", "http-security-headers", "http-methods", "http-trace",
                    "rtsp-methods", "ssh2-enum-algos", "ssh-hostkey",
                ]}, "minItems": 1, "maxItems": 3},
            }, required=("ports", "scripts")),
            "nmap-nse-observation/v1", ("nse_observation", "tool_receipt"),
            "nmap", None, 120_000, ("--version",), ("/opt/tools/nmap",),
            arsenal_status="gated", hunt_executor="worker_network",
        ),
        CapabilitySpec(
            "ports.discover", "Run built-in Naabu for bounded connection-based TCP port discovery.",
            "network_tcp", "active", _NETWORK_TARGETS, "naabu", "1",
            "network_discovery", {
                "hosts_attempted": _NETWORK_ADDRESS_GRANT,
                "tcp_ports_attempted": 1_200, "tool_wall_seconds": 120,
            },
            {"network_reachability": True, "binary": "naabu"}, _schema({
                "profile": {"type": "string", "enum": ["known_services", "top_100", "top_1000", "device_common"]},
                "ports": {"type": "array", "items": {"type": "integer", "minimum": 1, "maximum": 65535}, "minItems": 1, "maxItems": 1000},
                "port_range": {"type": "string", "pattern": "^[0-9]{1,5}-[0-9]{1,5}$",
                               "description": "Contiguous START-END range on the authorized host, bounded per call; chunk a wider span across calls."},
            }),
            "naabu-jsonl/v1", ("open_port_observation",),
            "naabu", "naabu", 120_000, ("-version",), ("/opt/tools/naabu",),
            arsenal_status="gated",
            hunt_executor="worker_network",
        ),
        CapabilitySpec(
            "subdomains.discover", "Passive target-root-bound subdomain discovery.",
            "external_tool", "passive", _NETWORK_TARGETS,
            "subfinder", "1", None, {"hosts_attempted": 1, "tool_wall_seconds": 120},
            {"network_reachability": True, "binary": "subfinder"},
            _schema({"root_domain": {"type": "string"}}), "subfinder-lines/v1",
            ("passive_discovery_observation",), binary="subfinder", default_timeout_ms=120_000,
            version_args=("-version",), common_paths=("/opt/tools/subfinder",),
            hunt_executor="worker_network",
        ),
        CapabilitySpec(
            "subdomains.takeover_check",
            "Passive subdomain-takeover check of discovered names under the bound root: "
            "DNS CNAME/NXDOMAIN evidence for every name, one same-origin GET fingerprint only "
            "for the bound target host.",
            "internal", "passive", _NETWORK_TARGETS, "scanner.takeover", "1", None,
            # One reservation per checked name (HOST_LIMIT discovered names plus the bound
            # host), and the bound host's single fingerprint GET (an https and http origin).
            {"hosts_attempted": 51, "http_requests": 2, "tool_wall_seconds": 60},
            {
                "network_reachability": True,
                "runtime_target_binding": True,
                "query_names_derived_from_binding": True,
                "http_destinations": "bound_origins_only",
            },
            _schema({"discovery_ref": {"type": "string", "pattern": "^discover\\.subdomains(\\.r[0-9]{2})?$"}}),
            "takeover-check/v1",
            ("takeover_check_observation", "tool_receipt"),
            planner_visible=False,
            credential_transport="not_used", credential_interruption="not_needed",
        ),
        # Opt-in ``recon_active`` family (outside every preset): fixed authored lists, a
        # measured baseline before any lead, bounded reservations, cancellation between
        # batches. Leads only; see capabilities/recon_active.py.
        CapabilitySpec(
            "dns.enumerate",
            "Active DNS name enumeration under the bound root domains from a bundled authored "
            "label list, with a random-label wildcard baseline. Names are leads recorded like "
            "passive discovery; nothing is connected to.",
            "internal", "active", _NETWORK_TARGETS, "scanner.dns_enumeration", "1",
            "active_testing", {"hosts_attempted": 64, "tool_wall_seconds": 120},
            {
                "network_reachability": True,
                "runtime_target_binding": True,
                "query_names_derived_from_binding": True,
                "http_destinations": "none",
            },
            _schema(), "dns-enumeration/v1",
            ("dns_enumeration_observation", "tool_receipt"),
            planner_visible=False,
            credential_transport="not_used", credential_interruption="not_needed",
        ),
        CapabilitySpec(
            "vhost.discover",
            "Virtual-host discovery on the Scan's own frozen origin and address: GET / under "
            "bundled names below the bound root, against the bound name and random-name "
            "controls. Leads only; never a route or a target.",
            "http", "active", _HTTP_TARGETS, "scanner.vhost_discovery", "1",
            "active_testing", {"http_requests": 140, "tool_wall_seconds": 120},
            {
                "network_reachability": True,
                "runtime_target_binding": True,
                "http_destinations": "bound_origins_only",
            },
            _schema(), "vhost-discovery/v1",
            ("virtual_host_observation", "tool_receipt"),
            planner_visible=False,
            credential_transport="not_used", credential_interruption="not_needed",
        ),
        CapabilitySpec(
            "web.param_discover",
            "Parameter discovery on observed GET routes of the Scan's own origin: bundled "
            "authored names with random marker values, after a random-name control per route. "
            "Confirmed names feed the existing candidate pipeline for that route.",
            "http", "active", _HTTP_TARGETS, "scanner.parameter_discovery", "1",
            "active_testing", {"http_requests": 600, "tool_wall_seconds": 180},
            {
                "network_reachability": True,
                "runtime_target_binding": True,
                "http_destinations": "bound_origins_only",
            },
            _schema(), "parameter-discovery/v1",
            ("discovered_parameter_observation", "tool_receipt"),
            planner_visible=False,
            credential_transport="not_used", credential_interruption="not_needed",
        ),
        CapabilitySpec(
            'ssh.connect', 'Authenticate once to a target-bound SSH service with the Hunt-selected stored identity, then close the connection. No commands are executed.',
            'network_tcp','credential',_NETWORK_TARGETS,'paramiko','1','active_testing',
            {'hosts_attempted':1,'tcp_ports_attempted':1,'tool_wall_seconds':120,'device_fragility_points':3},
            {'network_reachability':True,'credentials_resolved_server_side':True,'credential_binding':'ssh'},
            _schema({'port':{'type':'integer','minimum':1,'maximum':65535},
                     'host_key_fingerprint':{'type':'string','pattern':'^SHA256:[A-Za-z0-9+/]{43}$'}}),
            'ssh-authentication/v1',('ssh_authentication_observation','tool_receipt'),
            default_timeout_ms=120_000,hunt_executor='worker_network',credential_transport='exact_origin',credential_interruption='cooperative',
        ),
        CapabilitySpec(
            "scan.origin_select", "Select a reachable frozen HTTP origin for a scheme-inferred Scan.",
            "http", "passive", _HTTP_TARGETS, "scan.origin_select", "1",
            None, {"http_requests": 2, "tool_wall_seconds": 20},
            {"network_reachability": True, "target_binding_required": True},
            _schema({"origins": {"type": "array", "maxItems": 2}}),
            "scan-origin-selection/v1", ("origin_selection_observation",),
            planner_visible=False,
        ),
        CapabilitySpec(
            "http.request", "Send one target-pinned request, optionally as a managed principal. "
            "POST/PUT/PATCH/DELETE require the Hunt's existing state-changing authority; "
            "GET/HEAD/OPTIONS remain available without it.",
            "http", "passive", _HTTP_TARGETS, "agent.http_request", "1",
            None, {"http_requests": 1, "tool_wall_seconds": 15},
            {"network_reachability": True, "credentials_resolved_server_side": True},
            _http_principal_schema({
                "method": {"type": "string", "enum": ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]},
                **HTTP_EXCHANGE_PROPERTIES,
                "json_body": {"type": ["object", "array"], "description": "JSON object or array body for an authorized write (e.g. GraphQL batching). Use request_bindings for PINs/tokens; mutually exclusive with form_body and raw_body."},
                "form_body": {"type": "object", "description": "Non-secret form fields for an authorized write. Mutually exclusive with json_body and raw_body."},
                "raw_body": {"type": "string", "maxLength": 65536, "description": "Raw UTF-8 body (XML, top-level JSON array, GraphQL, or custom text) for an authorized write. Mutually exclusive with json_body and form_body."},
                "content_type": {"type": "string", "maxLength": 200, "description": "Optional Content-Type header for raw_body (e.g. application/xml, application/json, text/plain)."},
                "origin": {"type": "string", "minLength": 1, "maxLength": 2048,
                           "description": _SERVICE_ORIGIN_DESCRIPTION},
                "path": {"type": "string"},
                "query": {"type": "object"},
                "headers": {"type": "object"},
                "follow_redirects": {
                    "type": "boolean",
                    "description": "Follow GET/HEAD redirects; must be false (or omitted) on POST/PUT/PATCH/DELETE.",
                },
                "form_prefetch": {"type": "boolean", "description": (
                    "A form POST (form_body) that first GETs its page (form_page, else its own path) "
                    "and sends that form's hidden fields (an anti-CSRF token) and the page's cookies "
                    "with it; the request's own fields win. Two requests.")},
                "form_page": {"type": "string", "maxLength": 2048,
                              "description": "The page holding the form, for form_prefetch."},
                "session_ref": {
                    "type": "string",
                    "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
                },
                # Send this request to one operator-confirmed address instead of the
                # target's resolved address, keeping SNI and Host. This is how an edge
                # bypass is demonstrated rather than merely suspected. The planner may only
                # name an address the operator confirmed at hunt start.
                "via_address": {"type": "string", "maxLength": 45},
            }, required=("method", "path")),
            "http-observation/v1", ("http_observation", "authentication_health", "tool_receipt"),
            hunt_executor="worker_http",
            credential_transport="exact_origin", credential_interruption="cooperative",
        ),
        CapabilitySpec(
            "http.concurrent_batch",
            "Send 2 to 20 synchronized concurrent target-pinned HTTP requests through an asyncio barrier "
            "to test race conditions, TOCTOU, duplicate redemptions, and rate-limit bursts. "
            "Supply either 'request' + 'count' (2..20) or an explicit 'requests' array (2..20).",
            "http", "active", _HTTP_TARGETS, "agent.http_concurrent_batch", "1",
            "active_testing", {"http_requests": 20, "active_actions": 1, "tool_wall_seconds": 30},
            {"network_reachability": True, "runtime_target_binding": True, "credentials_resolved_server_side": True},
            _http_principal_schema({
                "origin": {"type": "string", "minLength": 1, "maxLength": 2048,
                           "description": _SERVICE_ORIGIN_DESCRIPTION},
                "request": {"type": "object", "description": "Single HTTP request template repeated 'count' times concurrently."},
                "count": {"type": "integer", "minimum": 2, "maximum": 20, "description": "Number of concurrent copies of 'request' (2..20)."},
                "requests": {"type": "array", "minItems": 2, "maxItems": 20, "items": {"type": "object"},
                             "description": "Explicit list of 2..20 HTTP request objects to fire concurrently."},
                "synchronized": {"type": "boolean", "default": True, "description": "Release all requests simultaneously through a barrier (default true)."},
                "session_ref": {
                    "type": "string",
                    "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
                },
            }),
            "http-concurrent-batch/v1", ("http_concurrent_batch", "tool_receipt"),
            hunt_executor="worker_http",
            credential_transport="exact_origin", credential_interruption="cooperative",
        ),
        CapabilitySpec(
            "artifact.inspect",
            "Read one small redacted byte window from a target-bound artifact or page, anonymously "
            "or as one identity http.request takes (session_ref, as_principal, or request_bindings "
            "sending a captured session cookie: a signed-in page past what http.request shows). "
            "Reserves two requests: the second is spent only when tab-separated rows need the "
            "resource's head read to tell a database dump from plain text (once per resource; a "
            "failed read is retried once). Both requests share the 30-second wall-time reservation. "
            "A non-2xx answer fails the read, but the error page it carried is still sampled and "
            "searched (search_scope error_body, http_status); body_searched false with "
            "search_not_performed_reason says when nothing was searched, so a zero count is never "
            "mistaken for an unsearched body.",
            "http", "passive", _HTTP_TARGETS, "artifact.inspect", "1", None,
            {"http_requests": 2, "tool_wall_seconds": 30},
            {
                "network_reachability": True,
                "runtime_target_binding": True,
                "worker_private_result": True,
            },
            _schema({
                "origin": _ARTIFACT_ORIGIN_PROPERTY,
                "path": {"type": "string", "minLength": 1, "maxLength": 4_000},
                "offset": {"type": "integer", "minimum": 0, "maximum": 16_777_216},
                "max_bytes": {"type": "integer", "minimum": 1, "maximum": 16_384},
                "search_terms": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1, "maxLength": 100},
                    "maxItems": 10,
                },
                "as_principal": _HTTP_PRINCIPAL_BINDING_PROPERTIES["as_principal"],
                "session_ref": {
                    "type": "string",
                    "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
                },
                "request_bindings": _ARTIFACT_REQUEST_BINDINGS,
            }, required=("path",)),
            "artifact-observation/v1", ("artifact_observation", "tool_receipt"),
            default_timeout_ms=30_000,
            hunt_executor="worker_http",
            credential_transport="exact_origin", credential_interruption="cooperative",
        ),
        CapabilitySpec(
            "request.verify", REQUEST_VERIFY_DESCRIPTION,
            "http", "active", _HTTP_TARGETS, "request.verify", "1", "active_testing",
            dict(REQUEST_VERIFY_HOLD),
            {
                "network_reachability": True,
                "runtime_target_binding": True,
                "credentials_resolved_server_side": True,
                "deterministic_proof_contract": True,
            },
            _schema(request_verify_input_properties(
                _ARTIFACT_ORIGIN_PROPERTY, _HTTP_PRINCIPAL_BINDING_PROPERTIES["as_principal"],
                _ARTIFACT_REQUEST_BINDINGS,
            ), required=("check", "path")),
            "request-proof/v1",
            ("request_proof", "injection_proof", "nosqli_proof", "tool_receipt"),
            default_timeout_ms=60_000,
            hunt_executor="worker_http",
            credential_transport="exact_origin", credential_interruption="cooperative",
        ),
        CapabilitySpec(
            "javascript.analyze",
            "Statically analyze one bounded target JavaScript artifact for routes, source maps, client sinks, and decoded JWT claims without exposing token values.",
            "http", "passive", _HTTP_TARGETS, "javascript.analyze", "1", None,
            {"http_requests": 1, "tool_wall_seconds": 30},
            {
                "network_reachability": True,
                "runtime_target_binding": True,
                "worker_private_result": True,
            },
            _schema({
                "origin": _ARTIFACT_ORIGIN_PROPERTY,
                "path": {"type": "string", "minLength": 1, "maxLength": 4_000},
                "max_bytes": {"type": "integer", "minimum": 1, "maximum": 4_194_304},
            }, required=("path",)),
            "javascript-static-analysis/v1",
            ("javascript_analysis", "artifact_observation", "tool_receipt"),
            default_timeout_ms=30_000,
            hunt_executor="worker_http",
        ),
        CapabilitySpec(
            "auth.session.establish",
            "Establish one target-bound worker-private form or OAuth HTTP session.",
            "http", "credential", _HTTP_TARGETS, "auth.session", "1",
            "credential_use", {"http_requests": 4, "tool_wall_seconds": 45},
            {
                "network_reachability": True,
                "runtime_target_binding": True,
                "credentials_resolved_server_side": True,
                "worker_private_result": True,
            },
            _schema({
                "lane": {"type": "string", "enum": ["primary", "secondary"]},
                "auth_kind": {
                    "type": "string",
                    "enum": [
                        "form_login", "oauth_client_credentials", "oauth_password", "json_login",
                    ],
                },
                "credential_binding_digest": {
                    "type": "string", "pattern": "^[0-9a-f]{64}$",
                },
                "endpoint_binding_digest": {
                    "type": "string", "pattern": "^[0-9a-f]{64}$",
                },
                "endpoint_path": {"type": "string"},
            }, required=(
                "lane", "auth_kind", "credential_binding_digest",
                "endpoint_binding_digest", "endpoint_path",
            )),
            "credential-session/v1",
            ("credential_session", "tool_receipt"),
            planner_visible=True,
            hunt_executor="worker_auth",
            planner_input_schema=_schema({
                "origin": _SERVICE_ORIGIN_PROPERTY,
                "as_principal": {
                    "type": "string",
                    "enum": ["primary", "secondary", "service"],
                },
            }, required=("as_principal",)),
        ),
        CapabilitySpec(
            "auth.session.refresh",
            "Refresh one opaque target-bound session using its current managed profile.",
            "http", "credential", _HTTP_TARGETS, "auth.session", "1",
            "credential_use", {"http_requests": 4, "tool_wall_seconds": 45},
            {
                "network_reachability": True,
                "runtime_target_binding": True,
                "credentials_resolved_server_side": True,
                "worker_private_result": True,
            },
            _schema({
                "session_ref": {
                    "type": "string",
                    "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
                },
            }, required=("session_ref",)),
            "credential-session/v1",
            ("credential_session", "tool_receipt"),
            hunt_executor="worker_auth",
        ),
        CapabilitySpec(
            "auth.session.revoke",
            "Revoke one opaque target-bound session and destroy its sealed identity.",
            "internal", "credential", _HTTP_TARGETS, "auth.session", "1",
            "credential_use", {"tool_wall_seconds": 5},
            {
                "network_reachability": False,
                "runtime_target_binding": True,
                "credentials_resolved_server_side": True,
                "worker_private_result": True,
            },
            _schema({
                "session_ref": {
                    "type": "string",
                    "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
                },
            }, required=("session_ref",)),
            "credential-session/v1",
            ("credential_session_revocation", "tool_receipt"),
            hunt_executor="worker_auth",
        ),
        CapabilitySpec(
            "authz.verify",
            "Compare object ownership or a repeated anonymous/primary/secondary function-access matrix using deterministic evidence.",
            "http", "active", _HTTP_TARGETS, "authz.differential", "1",
            "active_testing", {"http_requests": 4, "tool_wall_seconds": 60},
            {
                "network_reachability": True,
                "runtime_target_binding": True,
                "credentials_resolved_server_side": True,
                "deterministic_proof_contract": True,
            },
            _schema({
                "primary_binding_digest": {
                    "type": "string", "pattern": "^[0-9a-f]{64}$",
                },
                "secondary_binding_digest": {
                    "type": "string", "pattern": "^[0-9a-f]{64}$",
                },
                "route_inventory_digest": {
                    "type": "string", "pattern": "^[0-9a-f]{64}$",
                },
                "route_count": {
                    "type": "integer", "minimum": 1, "maximum": 50,
                },
            }, required=(
                "primary_binding_digest", "secondary_binding_digest",
                "route_inventory_digest", "route_count",
            )),
            "authz-differential/v1",
            ("cross_principal_ownership_differential", "authorization_matrix_observation", "tool_receipt"),
            planner_visible=True,
            hunt_executor="worker_http",
            planner_input_schema=_schema({
                "mode":{"type":"string","enum":["object","selected_object","function","planted_object"],"default":"object",
                    "description":("selected_object compares two ordered owner/object references, including opaque slug IDs; access evidence alone never proves entitlement. "
                        "planted_object: routes [object, its listing]; proves the other principal reads a private value one principal planted.")},
                "create_action_id": {"type": "string", "maxLength": 36,
                    "description": "planted_object: the http.request that created the object as one principal."},
                "planted_field": {"type": "string", "maxLength": 120,
                    "description": (
                        "planted_object: the private body field it planted; its name must contain a private word "
                        "such as secret, password, token, apikey, note, notes, address, phone, email, salary, ssn, "
                        "card, iban, medical or personal (a word of its own: footnote and discard do not count)."
                    )},
                "origin": _SERVICE_ORIGIN_PROPERTY,
                "primary_principal": {"type": "string", "enum": ["primary"]},
                "secondary_principal": {"type": "string", "enum": ["secondary"]},
                "primary_session_ref": {
                    "type": "string",
                    "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
                },
                "secondary_session_ref": {
                    "type": "string",
                    "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
                },
                # Two logins this Hunt made itself (two accounts it registered or signed in to), each
                # by reference to what its sign-in captured. The server refuses them unless its own
                # records show two different accounts.
                "primary_bindings": _ARTIFACT_REQUEST_BINDINGS,
                "secondary_bindings": _ARTIFACT_REQUEST_BINDINGS,
                "routes": {
                    "type": "array",
                    "items": {"type": "string", "maxLength": 4_000},
                    "minItems": 1,
                    "maxItems": 50,
                },
                "allow_state_changing": {
                    "type": "boolean",
                    "default": False,
                    "description": "For mode='function', allow POST/PUT/PATCH/DELETE routes ('PUT /api/items/1') when the Hunt has allow_state_changing_http.",
                },
                "json_body": {
                    "type": ["object", "array"],
                    "description": "Optional JSON body sent on state-changing routes when mode='function' and allow_state_changing=true.",
                },
            }, required=("routes",)) | {"oneOf": [
                {"required": ["primary_session_ref", "secondary_session_ref"]},
                {"required": ["primary_principal", "secondary_principal"]},
                {"required": ["primary_bindings", "secondary_bindings"]},
            ]},
        ),
        CapabilitySpec(
            "tls.inspect", "Inspect TLS configuration for a target-bound origin.",
            "internal", "passive", _HTTP_TARGETS, "scanner.tls", "1", None,
            # Four stdlib handshakes plus nine raw legacy/weak/posture probes and up to three TLS 1.3
            # PQC probes.
            {"tcp_ports_attempted": 16, "tool_wall_seconds": 15},
            {"network_reachability": True},
            _schema({
                "origins_ref": {
                    "type": "string", "pattern": "^frozen_https_origins$",
                },
                "origin_count": {
                    "type": "integer", "minimum": 1, "maximum": 64,
                },
                "addresses_ref": {
                    "type": "string", "pattern": "^frozen_addresses$",
                },
                "address_count": {
                    "type": "integer", "minimum": 1, "maximum": 64,
                },
                "origin": _SERVICE_ORIGIN_PROPERTY,
            }, required=(
                "origins_ref", "origin_count", "addresses_ref", "address_count",
            )),
            "tls-observation/v2", ("tls_posture_observation",),
            hunt_executor="inline",
            planner_input_schema=_schema({"origin": _SERVICE_ORIGIN_PROPERTY}),
            credential_transport="not_used", credential_interruption="not_needed",
        ),
        CapabilitySpec(
            "dns.inspect", "Inspect bounded DNS and mail-policy records for the frozen host.",
            "internal", "passive", _HTTP_TARGETS, "scanner.dns", "1", None,
            # One reservation per distinct query name: the host, the root, the
            # three mail-policy names, and the conventional DKIM selectors.
            {"hosts_attempted": 11, "tool_wall_seconds": 15},
            {
                "network_reachability": True,
                "runtime_target_binding": True,
                "query_names_derived_from_binding": True,
            },
            _schema(),
            "dns-posture-observation/v1",
            ("dns_posture_observation", "tool_receipt"),
            planner_visible=False,
            credential_transport="not_used", credential_interruption="not_needed",
        ),
        CapabilitySpec(
            "infrastructure.inspect",
            "Collect informational domain registration and bound-address ownership context.",
            "internal", "passive", _HTTP_TARGETS, "scanner.infrastructure", "1", None,
            {"hosts_attempted": 40, "tool_wall_seconds": 30},
            {
                "network_reachability": True,
                "runtime_target_binding": True,
                "authoritative_external_lookup": True,
                "informational_only": True,
                "scoring_effect": "none",
            },
            _schema(),
            "infrastructure-intelligence/v1",
            ("infrastructure_observation", "tool_receipt"),
            planner_visible=False,
            credential_transport="not_used", credential_interruption="not_needed",
        ),
        CapabilitySpec(
            "browser.login_check",
            "Run the operator-saved managed-profile login and fixed read-only QA checks; "
            "return sanitized verification results, never a browser session or vulnerability proof.",
            "browser", "credential", _HTTP_TARGETS, "playwright.login_check", "1",
            "credential_use", dict(BROWSER_LOGIN_BUDGET),
            {"network_reachability": True, "browser_runtime": "playwright",
             "agent_tool_worker": True, "runtime_target_binding": True,
             "credentials_resolved_server_side": True, "durable_reservation": True,
             "operator_saved_workflow": True,
             "local_worker_only": True},
            BROWSER_LOGIN_INPUT_SCHEMA, "browser-login-check/v1",
            ("browser_login_qa", "tool_receipt"),
            default_timeout_ms=210_000, hunt_executor="worker_browser",
            planner_input_schema=BROWSER_LOGIN_PLANNER_SCHEMA,
        ),
        CapabilitySpec(
            "browser.navigate",
            "Inspect a target-bound page or SPA route; optionally use a managed session. Returns a redacted actionable surface.",
            "browser", "passive", _HTTP_TARGETS, "playwright", "1", None,
            {
                "browser_actions": 1,
                "http_requests": 50,
                "tool_wall_seconds": 30,
            },
            {
                "network_reachability": True,
                "browser_runtime": "playwright",
                "agent_tool_worker": True,
                "runtime_target_binding": True,
            },
            _schema({
                "path": {"type": "string", "maxLength": 2000},
                "session_ref": {"type": "string", "format": "uuid"},
                "origin": {"type": "string", "maxLength": 2048, "description": _SERVICE_ORIGIN_DESCRIPTION},
                "wait_until": {
                    "type": "string", "enum": ["domcontentloaded", "load"],
                },
                "timeout_ms": {
                    "type": "integer", "minimum": 1000, "maximum": 30000,
                },
                "max_requests": {
                    "type": "integer", "minimum": 1, "maximum": 50,
                },
            }),
            "browser-navigation/v1",
            ("browser_navigation_observation", "http_observation", "tool_receipt"),
            default_timeout_ms=30_000,
            hunt_executor="worker_browser",
        ),
        CapabilitySpec(
            "browser.interact",
            "Replay up to eight read-only clicks or non-secret field fills in one target-bound browser context; no writes or form submission.",
            "browser", "passive", _HTTP_TARGETS, "playwright", "1", None,
            {
                "browser_actions": 9,
                "http_requests": 50,
                "tool_wall_seconds": 30,
            },
            {
                "network_reachability": True,
                "browser_runtime": "playwright",
                "agent_tool_worker": True,
                "runtime_target_binding": True,
            },
            {**_schema({
                "path": {"type": "string", "maxLength": 2000},
                "origin": {"type": "string", "maxLength": 2048, "description": _SERVICE_ORIGIN_DESCRIPTION},
                "selector": {"type": "string", "minLength": 1, "maxLength": 500},
                "session_ref": {"type": "string", "format": "uuid"},
                "steps": {
                    "type": "array", "minItems": 1, "maxItems": 8,
                    "items": _schema({
                        "action": {"type": "string", "enum": ["click", "fill"]},
                        "selector": {"type": "string", "minLength": 1, "maxLength": 500},
                        "value": {"type": "string", "maxLength": 500},
                    }, required=("action", "selector")),
                },
                "wait_until": {
                    "type": "string", "enum": ["domcontentloaded", "load"],
                },
                "timeout_ms": {
                    "type": "integer", "minimum": 1000, "maximum": 30000,
                },
                "max_requests": {
                    "type": "integer", "minimum": 1, "maximum": 50,
                },
                "settle_ms": {
                    "type": "integer", "minimum": 0, "maximum": 2000,
                },
            }), "oneOf": [{"required": ["selector"]}, {"required": ["steps"]}]},
            "browser-interaction/v1",
            ("browser_interaction_observation", "http_observation", "tool_receipt"),
            default_timeout_ms=30_000,
            hunt_executor="worker_browser",
        ),
        CapabilitySpec(
            "device.inspect", "Inspect the registered device, services, scans, and posture evidence.",
            "internal", "read_only", frozenset({"device"}), "device.inspect_device", "1",
            None, {"tool_wall_seconds": 5}, {"control_plane": True}, _schema(), "device-context/v1",
            ("device_inventory_observation",),
            hunt_executor="device_control",
        ),
        CapabilitySpec(
            "device.capabilities.inspect", "Inspect device-class protocol and application capabilities.",
            "internal", "read_only", frozenset({"device"}), "device.inspect_capabilities", "1",
            None, {"tool_wall_seconds": 5}, {"control_plane": True}, _schema(), "device-capabilities/v1",
            ("device_capability_observation",),
            hunt_executor="device_control",
        ),
        CapabilitySpec(
            "collections.inspect", "Inspect redacted request collections bound to this Hunt.",
            "internal", "read_only", _HTTP_TARGETS,
            "collections.inspect", "1", None, {"tool_wall_seconds": 5}, {"control_plane": True}, _schema(),
            "request-collection-index/v2", ("request_collection_observation",),
            hunt_executor="inline",
        ),
        CapabilitySpec(
            "secrets.inspect",
            "List secrets discovered on this target earlier (metadata only: reference, kind, "
            "field name, length, when seen). Send one with an http.request binding "
            "{\"secret_ref\": \"secret://<id>\"} on a request that names its origin; the worker "
            "sends the value, which is never shown. "
            "related_target_secrets lists secrets of related targets: sending one to this Hunt's "
            "login waits for a person's secret.try permission.",
            "internal", "read_only", _HTTP_TARGETS,
            "secrets.inspect", "1", None, {"tool_wall_seconds": 5}, {"control_plane": True}, _schema(),
            "discovered-secret-index/v1", ("discovered_secret_observation",),
            hunt_executor="inline",
        ),
        CapabilitySpec(
            "findings.create",
            "Create one evidence-linked, explicitly unverified finding owned by this Hunt.",
            "internal", "active", _HTTP_TARGETS,
            "findings.create", "1", "active_testing",
            {"candidates": 1},
            {
                "control_plane": True,
                "evidence_recording": True,
                "runtime_target_binding": True,
                "durable_reservation": True,
                "unverified_only": True,
            },
            _schema({
                "title": {"type": "string", "minLength": 1, "maxLength": 300},
                "description": {"type": "string", "minLength": 1, "maxLength": 20000},
                "severity": {
                    "type": "string",
                    "enum": ["critical", "high", "medium", "low", "info"],
                },
                "path": {"type": "string", "maxLength": 2000},
                "evidence_summary": {"type": "string", "minLength": 1, "maxLength": 8000},
                "evidence_action_ids": {
                    "type": "array", "minItems": 1, "maxItems": 50,
                    "uniqueItems": True,
                    "items": {"type": "string", "format": "uuid"},
                },
                "notes": {"type": "string", "maxLength": 8000},
            }, required=(
                "title", "description", "severity", "evidence_summary",
                "evidence_action_ids",
            )),
            "hunt-finding-mutation/v1", ("finding_mutation", "tool_receipt"),
            default_timeout_ms=5_000,
            hunt_executor="inline",
        ),
        CapabilitySpec(
            "findings.update",
            "Update metadata or triage state on a finding created by this Hunt without changing proof state.",
            "internal", "active", _HTTP_TARGETS,
            "findings.update", "1", "active_testing",
            {"candidates": 1},
            {
                "control_plane": True,
                "evidence_recording": True,
                "runtime_target_binding": True,
                "durable_reservation": True,
                "hunt_owned_only": True,
                "proof_fields_immutable": True,
            },
            _schema({
                "finding_id": {"type": "string", "format": "uuid"},
                "title": {"type": "string", "minLength": 1, "maxLength": 300},
                "description": {"type": "string", "minLength": 1, "maxLength": 20000},
                "severity": {
                    "type": "string",
                    "enum": ["critical", "high", "medium", "low", "info"],
                },
                # Triage dismissals (false_positive, accepted_risk) are an operator's decision.
                "status": {
                    "type": "string",
                    "enum": ["active", "resolved"],
                },
                "notes": {"type": "string", "maxLength": 8000},
                "evidence_action_ids": {
                    "type": "array", "minItems": 1, "maxItems": 50,
                    "uniqueItems": True,
                    "items": {"type": "string", "format": "uuid"},
                },
            }, required=("finding_id", "evidence_action_ids")),
            "hunt-finding-mutation/v1", ("finding_mutation", "tool_receipt"),
            default_timeout_ms=5_000,
            hunt_executor="inline",
        ),
        CapabilitySpec(
            "findings.delete",
            "Delete one finding created by this Hunt after an explicit confirmation flag.",
            "internal", "active", _HTTP_TARGETS,
            "findings.delete", "1", "active_testing",
            {"candidates": 1},
            {
                "control_plane": True,
                "evidence_recording": True,
                "runtime_target_binding": True,
                "durable_reservation": True,
                "hunt_owned_only": True,
                "explicit_confirmation": True,
            },
            _schema({
                "finding_id": {"type": "string", "format": "uuid"},
                "confirm_delete": {"type": "boolean", "const": True},
                "evidence_action_ids": {
                    "type": "array", "minItems": 1, "maxItems": 50,
                    "uniqueItems": True,
                    "items": {"type": "string", "format": "uuid"},
                },
            }, required=("finding_id", "confirm_delete", "evidence_action_ids")),
            "hunt-finding-mutation/v1", ("finding_mutation", "tool_receipt"),
            default_timeout_ms=5_000,
            hunt_executor="inline",
        ),
        CapabilitySpec(
            "candidate.verify",
            "Run one server-owned deterministic verifier for a candidate produced by this Hunt.",
            "internal", "active", _HTTP_TARGETS,
            "candidate.deterministic_verifier", "1", "active_testing",
            {"tool_wall_seconds": 180},
            {
                "control_plane": True,
                "runtime_target_binding": True,
                "durable_reservation": True,
                "deterministic_proof_contract": True,
            },
            _schema({
                "candidate_id": {
                    "type": "string",
                    "pattern": "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89aAbB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$",
                },
            }, required=("candidate_id",)),
            "candidate-verification/v2",
            ("deterministic_verification", "tool_receipt"),
            default_timeout_ms=180_000,
            hunt_executor="inline",
        ),
        CapabilitySpec(
            "collections.select", "Select a bounded redacted request subset from a bound collection.",
            "internal", "read_only", _HTTP_TARGETS,
            "collections.select", "1", None, {"tool_wall_seconds": 5}, {"control_plane": True},
            _schema({"collection_id": {"type": "string"}, "request_ids": {"type": "array"},
                     "methods": {"type": "array"}, "path_regex": {"type": "string"},
                     "limit": {"type": "integer", "minimum": 1, "maximum": 200}},
                    required=("collection_id",)),
            "request-collection-selection/v2", ("request_collection_observation",),
            hunt_executor="inline",
        ),
        CapabilitySpec(
            "collections.replay_safe", "Replay up to 25 safe-method requests from a bound collection.",
            "http", "passive", frozenset({"web", "api", "network", "device"}), "collections.replay", "1", None,
            {"http_requests": 25, "tool_wall_seconds": 60}, {"network_reachability": True},
            _schema({"collection_id": {"type": "string"}, "request_ids": {"type": "array"},
                     "methods": {"type": "array"}, "path_regex": {"type": "string"},
                     "limit": {"type": "integer", "minimum": 1, "maximum": 25},
                     "as_principal": {"type": "string", "enum": [
                         "anonymous", "primary", "secondary", "service",
                     ]}}, required=("collection_id",)),
            "request-collection-replay/v2", ("http_observation", "tool_receipt"),
            hunt_executor="worker_replay",
        ),
        CapabilitySpec(
            "collections.replay_active",
            "Replay an exact approved state-changing request selection from a bound collection.",
            "http", "active", frozenset({"web", "api", "network", "device"}), "collections.replay", "1",
            "state_changing_http",
            {
                "http_requests": 2_000,
                "state_changing_requests": 2_000,
                "tool_wall_seconds": 300,
            },
            {
                "network_reachability": True,
                "runtime_target_binding": True,
                "durable_reservation": True,
            },
            _schema({
                "collection_id": {"type": "string"},
                "selection_id": {"type": "string"},
                "request_ids": {"type": "array", "items": {"type": "string"}, "maxItems": 25},
                "methods": {"type": "array", "items": {"type": "string"}},
                "path_regex": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 25},
                "as_principal": {
                    "type": "string", "enum": ["anonymous", "primary", "secondary", "service"],
                },
            }, required=("collection_id",)),
            "request-collection-replay/v2", ("http_observation", "tool_receipt"),
            hunt_executor="worker_replay",
        ),
        CapabilitySpec(
            "collections.replay_authentication",
            "Replay at most five exact POST authentication requests bound to disposable credentials.",
            "http", "active", frozenset({"web", "api", "network", "device"}), "collections.replay", "1",
            "active_testing",
            {"http_requests": 5, "tool_wall_seconds": 60},
            {
                "network_reachability": True,
                "runtime_target_binding": True,
                "durable_reservation": True,
                "safe_authentication_only": True,
                "disposable_credentials_required": True,
            },
            _schema({
                "collection_id": {"type": "string"},
                "selection_id": {"type": "string"},
                "as_principal": {
                    "type": "string", "enum": ["anonymous", "primary"],
                },
            }, required=("collection_id", "selection_id")),
            "request-collection-replay/v2", ("http_observation", "tool_receipt"),
            planner_visible=False,
        ),
        CapabilitySpec(
            "device.http.probe", "Send one target-pinned read-only request to a confirmed device web origin.",
            "http", "passive", frozenset({"device"}), "device.device_http_request", "1",
            None, {"http_requests": 1, "tool_wall_seconds": 10, "device_fragility_points": 1}, {"network_reachability": True},
            _schema({"path": {"type": "string", "minLength": 1, "maxLength": 2048}, "method": {"type": "string", "enum": ["GET", "HEAD"]}, "origin_port": {"type": "integer", "minimum": 1, "maximum": 65535}}, required=("path",)),
            "device-http-observation/v1", ("http_observation",),
            hunt_executor="device_http",
        ),
        CapabilitySpec(
            "device.scan", "Queue one bounded device posture scan through the canonical scanner pipeline.",
            "internal", "active", frozenset({"device"}), "device.queue_device_scan", "1",
            "active_testing", {"active_actions": 1, "tool_wall_seconds": 30, "device_fragility_points": 22}, {"device_worker": True},
            _schema({
                "coverage_profile": {"type": "string", "enum": ["inventory", "posture", "thorough"]},
                "include_web_dast": {"type": "boolean"},
                "web_budget_profile": {"type": "string", "enum": ["fast", "balanced", "thorough", "deep"]},
                "include_imported_requests": {"type": "boolean"},
                "reason": {"type": "string", "maxLength": 500},
                "capability_ids": {"type": "array", "items": {"type": "string", "enum": ["ssh-authenticated-host-review"]}, "maxItems": 1},
            }, required=("coverage_profile", "reason")),
            "device-scan-queue/v1", ("scan_receipt",),
            hunt_executor="device_queue",
        ),
        CapabilitySpec(
            "device.service.verify", "Queue a typed, fixed-port service-state verifier.",
            "internal", "active", frozenset({"device"}), "device.verify_service_state", "1",
            "active_testing", {"active_actions": 1, "tcp_ports_attempted": 1, "udp_ports_attempted": 1, "tool_wall_seconds": 30, "device_fragility_points": 6}, {"device_worker": True},
            _schema({"transport": {"type": "string", "enum": ["tcp", "udp"]}, "port": {"type": "integer", "minimum": 1, "maximum": 65535}, "expected_state": {"type": "string", "enum": ["open", "closed"]}, "reason": {"type": "string", "minLength": 1, "maxLength": 500}}, required=("transport", "port", "expected_state", "reason")),
            "device-service-verification/v1", ("service_state_observation",),
            hunt_executor="device_queue",
        ),
        CapabilitySpec(
            "device.ssh.propose", "Propose an immutable command plan for a bound, host-key-pinned SSH service; this does not execute it.",
            "internal", "credential", frozenset({"device"}), "device.propose_ssh_shell", "1",
            "active_testing", {"active_actions": 1, "tool_wall_seconds": 5}, {"control_plane": True, "credential_binding": "ssh"},
            _schema({
                "port": {"type": "integer", "minimum": 1, "maximum": 65535},
                "commands": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 4096}, "minItems": 1, "maxItems": 8},
                "timeout_seconds": {"type": "integer", "minimum": 5, "maximum": 60},
                "purpose": {"type": "string", "minLength": 1, "maxLength": 1000},
                "risk_summary": {"type": "string", "minLength": 1, "maxLength": 1000},
            }, required=("port", "commands", "purpose", "risk_summary")),
            "device-ssh-plan/v1", ("immutable_shell_plan", "user_confirmation_required"),
            hunt_executor="device_ssh_proposal",
        ),
        CapabilitySpec(
            "device.ssh.execute_confirmed", "Queue one immutable SSH command plan only after the user confirms its exact digest and remote-device effects.",
            "internal", "credential", frozenset({"device"}), "device.confirm_ssh_shell", "1",
            "active_testing", {"active_actions": 1, "tool_wall_seconds": 30, "device_fragility_points": 12},
            {"device_worker": True, "credential_binding": "ssh", "user_confirmation": True},
            _schema({
                "plan_id": {"type": "string"},
                "plan_digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "confirmation_phrase_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "confirm_exact_commands": {"type": "boolean"},
                "confirm_remote_device_effects": {"type": "boolean"},
            }, required=("plan_id", "plan_digest", "confirmation_phrase_sha256", "confirm_exact_commands", "confirm_remote_device_effects")),
            "device-ssh-execution-queue/v1",
            ("immutable_shell_plan", "user_confirmation_receipt", "scan_receipt"),
            planner_visible=False,
            hunt_executor="confirmation",
        ),
    )
)


PROCESS_TOOL_TO_CAPABILITY: Mapping[str, str] = MappingProxyType(
    {spec.process_tool_name: spec.name for spec in CAPABILITY_REGISTRY.process_tools()
     if spec.process_tool_name}
)
