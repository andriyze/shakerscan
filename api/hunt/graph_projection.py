"""Allowlisted reference metadata for resuming an existing investigation.

Graph attributes can hold arbitrary imported data. Never return the raw object.
These references describe existing records; they confer no execution authority.
"""
from __future__ import annotations

import json
import re
from typing import Any, Mapping
import uuid

try:
    from redaction import redact_sensitive
except ModuleNotFoundError:  # package import layout
    from scanner.redaction import redact_sensitive


_FIELDS = {
    "authorization_proposal": {
        "hunt_id", "proposal_id", "capture_id", "baseline_capture_id",
        "primary_session_ref", "secondary_session_ref", "proposal_digest",
        "resource_id_sha256", "baseline_resource_id_sha256", "baseline_kind", "expected_access",
    },
    "authorization_attempt": {"hunt_id", "proposal_id", "action_id", "attempt"},
    "authorization_candidate_link": {"hunt_id", "proposal_id", "action_id", "candidate_id", "candidate_fingerprint"},
    "authorization_decision": {"hunt_id", "proposal_id"},
}
_ENUMS = {
    "baseline_kind": {"collection", "own_object"},
    "expected_access": {"unknown", "denied", "allowed"},
    "method": {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"},
    "scheme": {"http", "https", "ssh", "tcp", "udp"},
    "transport": {"tcp", "udp"},
    "principal_slot": {"primary", "secondary", "service", "anonymous"},
}
_STRUCTURAL_FIELDS = {
    "endpoint": {"method", "path", "status_code", "content_type", "auth_required", "param_names"},
    "route": {"method", "path", "status_code", "content_type", "auth_required", "param_names"},
    "service": {"scheme", "port", "transport", "service_name", "product", "version"},
    "technology": {"product", "version", "category", "role"},
    "component": {"product", "version", "category", "role"},
    "principal": {"principal_slot", "role", "auth_kind"},
    "object_type": {"name", "id_param"},
}
_SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9._:/@-]{1,128}$")
_SAFE_PATH_RE = re.compile(r"^/[A-Za-z0-9._~/{}:-]{0,256}$")
# A path segment that can be a secret or an object's own identifier rather than a route name: a
# UUID, a long hex or digit run, a JWT, or a long base64/base64url-looking run mixing letters
# and digits. Such a segment is shown as ``{redacted}``: the projection describes the route,
# never a value (a reset token, an API key or a session id carried in a path).
_TOKEN_SEGMENT_RE = re.compile(
    r"^(?:[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}"
    r"|[0-9a-fA-F]{16,}|[0-9]{10,}"
    r"|eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.?[A-Za-z0-9_-]*)$"
)
_LONG_RUN_RE = re.compile(r"^[A-Za-z0-9_~-]{20,}$")
_TEMPLATE_RE = re.compile(r"^(?:\{[^/{}]{1,64}\}|:[A-Za-z_][A-Za-z0-9_]{0,63})$")
REDACTED_SEGMENT = "{redacted}"
_SECRET_ROUTE_NAMES = frozenset({
    "token", "tokens", "api-key", "api-keys", "reset-password", "password-reset",
    "reset-token", "invite", "invitation", "magic-link", "verify-email", "session-token",
})



def _token_like(segment: str) -> bool:
    if not segment or _TEMPLATE_RE.fullmatch(segment):
        return False
    if _TOKEN_SEGMENT_RE.fullmatch(segment):
        return True
    if _LONG_RUN_RE.fullmatch(segment) and re.search(r"[A-Za-z]", segment):
        digits = sum(char.isdigit() for char in segment)
        mixed_case = re.search(r"[a-z]", segment) and re.search(r"[A-Z]", segment)
        # Random-looking: mixed case with a digit, or many digits (a word route like
        # ``user_profile_settings2`` stays readable).
        if (mixed_case and digits) or digits >= 4:
            return True
    # The shared secret detector (provider key prefixes, bearer/api-key shapes).
    return redact_sensitive(f"/{segment}", redact_strings=True, scrub_text=True) != f"/{segment}"


def mask_path(path: str) -> str:
    """``path`` with every token-like segment replaced by ``{redacted}``."""
    parts = path.split("/")
    return "/".join(
        REDACTED_SEGMENT if segment and (
            _token_like(segment)
            or (index > 0 and parts[index - 1].lower().replace("_", "-") in _SECRET_ROUTE_NAMES
                and not _TEMPLATE_RE.fullmatch(segment))
        ) else segment
        for index, segment in enumerate(parts)
    )


def _safe_structural_value(key: str, value: Any) -> Any:
    if key in _ENUMS:
        if isinstance(value, str):
            norm = value.upper() if key == "method" else value.lower()
            if norm in _ENUMS[key]:
                return norm
        return None
    if key == "status_code":
        return value if type(value) is int and 100 <= value <= 599 else None
    if key == "port":
        return value if type(value) is int and 1 <= value <= 65535 else None
    if key == "auth_required":
        return value if isinstance(value, bool) else None
    if key == "path":
        if isinstance(value, str) and _SAFE_PATH_RE.fullmatch(value):
            return mask_path(value)
        return None
    if key == "param_names":
        if isinstance(value, list):
            cleaned = [item for item in value[:30] if isinstance(item, str) and _SAFE_IDENT_RE.fullmatch(item)]
            return cleaned if cleaned else None
        return None
    if isinstance(value, str) and _SAFE_IDENT_RE.fullmatch(value.strip()):
        return value.strip()
    return None


def project_graph_node(row: Mapping[str, Any]) -> dict[str, Any]:
    result = dict(row)
    raw = result.pop("attributes", {})
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (TypeError, ValueError):
            raw = {}
    attributes = raw if isinstance(raw, Mapping) else {}
    node_type = str(row.get("node_type") or "")
    safe: dict[str, Any] = {}
    for key in _FIELDS.get(node_type, set()):
        value = attributes.get(key)
        if key == "attempt":
            if type(value) is int and 1 <= value <= 20:
                safe[key] = value
        elif key in _ENUMS:
            if isinstance(value, str) and value in _ENUMS[key]:
                safe[key] = value
        elif key.endswith(("_digest", "_sha256", "_fingerprint")):
            if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value):
                safe[key] = value
        elif isinstance(value, (str, uuid.UUID)):
            try:
                safe[key] = str(uuid.UUID(str(value)))
            except ValueError:
                pass
    structural: list[str] = []
    for key in _STRUCTURAL_FIELDS.get(node_type, set()):
        if key in attributes:
            cleaned = _safe_structural_value(key, attributes[key])
            if cleaned is not None:
                safe[key] = cleaned
                structural.append(key)
    result["attributes"] = safe
    result["attributes_omitted"] = set(attributes) != set(safe)
    # True only when every attribute is a reference to another record. A structural node also
    # carries allowlisted shape (method, a path with token-like segments masked, a product name);
    # it says so rather than claiming references only.
    result["attributes_are_references_only"] = not structural
    if structural:
        result["structural_attributes"] = sorted(structural)
    return result
