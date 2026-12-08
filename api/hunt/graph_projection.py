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
_SHORT_RUN_RE = re.compile(r"^[A-Za-z0-9_~-]{12,}$")
_TEMPLATE_RE = re.compile(r"^(?:\{[^/{}]{1,64}\}|:[A-Za-z_][A-Za-z0-9_]{0,63})$")
REDACTED_SEGMENT = "{redacted}"
# Route names whose following segment carries a value (a reset or verification token, an invite
# code, an API key, a one-time code or an SSO/OAuth callback code), compared after lowercasing
# and turning ``_`` into ``-``.
_SECRET_ROUTE_NAMES = frozenset({
    "token", "tokens", "access-token", "refresh-token", "auth-token", "id-token", "session-token",
    "reset-token", "verify-token", "verification-token",
    "apikey", "apikeys", "api-key", "api-keys", "key", "keys", "secret", "secrets",
    "reset", "reset-password", "password-reset", "forgot-password", "recover", "recovery",
    "verify", "verify-email", "verification", "confirm", "confirm-email", "confirmation",
    "activate", "activation", "unsubscribe", "share", "shares", "shared",
    "invite", "invites", "invitation", "invitations", "magic", "magic-link", "magic-links",
    "otp", "sso", "callback", "oauth-callback", "code", "ticket", "nonce", "signature",
})
# Words that name an endpoint rather than a value when they follow one of the names above
# (``/token/refresh``, ``/api-keys/new``, ``/invites/accept``): they stay readable.
_ROUTE_WORDS = frozenset({
    "refresh", "new", "edit", "revoke", "list", "me", "self", "current", "all", "create", "delete",
    "update", "rotate", "regenerate", "renew", "issue", "generate", "validate", "verify",
    "introspect", "exchange", "status", "info", "details", "search", "request", "resend",
    "send", "confirm", "complete", "accept", "decline", "reject", "cancel", "start", "finish",
    "check", "email", "phone", "sms", "login", "logout", "callback", "settings",
    "oauth", "oauth2", "oidc", "saml", "acs", "metadata", "initiate",
})
_SENSITIVE_DEPTH = 2
_PLAIN_WORD_RE = re.compile(r"^[a-z]+(?:-[a-z]+)*$")



def _class_changes(segment: str) -> int:
    def kind(char: str) -> int:
        return 0 if char.isupper() else 1 if char.islower() else 2 if char.isdigit() else 3
    return sum(1 for left, right in zip(segment, segment[1:]) if kind(left) != kind(right))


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
    # Shorter random runs (12+ characters) mixing letters and digits whose character class
    # changes at least every other character (``k8fj3lq9wz2p``); a camel-case name with a
    # number (``iPhone15ProMax2024``, ``Base64Encoder``) changes far less often.
    if (
        len(segment) >= 12 and _SHORT_RUN_RE.fullmatch(segment)
        and re.search(r"[A-Za-z]", segment) and re.search(r"[0-9]", segment)
        and 2 * _class_changes(segment) >= len(segment) - 1
    ):
        return True
    # The shared secret detector (provider key prefixes, bearer/api-key shapes).
    return redact_sensitive(f"/{segment}", redact_strings=True, scrub_text=True) != f"/{segment}"


def _route_name(segment: str) -> str:
    return segment.lower().replace("_", "-")


def mask_path(path: str) -> str:
    """``path`` with every token-like segment replaced by ``{redacted}``.

    Up to two segments after a value-carrying route name (``/reset-password/<uid>/<token>``)
    are masked too, unless they are a template or a route word (``/token/refresh``); the
    second one only when the first was itself a value and the second is not a plain
    lowercase word.
    """
    parts = path.split("/")
    shown: list[str] = []
    value_run = 0  # how many value segments may still follow a sensitive route name
    for segment in parts:
        name = _route_name(segment)
        if not segment:
            shown.append(segment)
            value_run = 0
            continue
        if _token_like(segment):
            shown.append(REDACTED_SEGMENT)
            value_run = value_run - 1 if value_run > 0 else 0
            continue
        if (
            value_run > 0 and not _TEMPLATE_RE.fullmatch(segment) and name not in _ROUTE_WORDS
            # The second value (``<uid>/<token>``) is masked unless it reads as a plain
            # lowercase word naming a sub-resource (``/api-keys/<id>/usage``).
            and (value_run == _SENSITIVE_DEPTH or not _PLAIN_WORD_RE.fullmatch(segment))
        ):
            shown.append(REDACTED_SEGMENT)
            value_run -= 1
            continue
        shown.append(segment)
        if name in _SECRET_ROUTE_NAMES:
            value_run = _SENSITIVE_DEPTH
        elif not (value_run > 0 and name in _ROUTE_WORDS):
            # A route word keeps the pending value (``/verify/email/<token>``); any other
            # readable segment ends it.
            value_run = 0
    return "/".join(shown)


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
