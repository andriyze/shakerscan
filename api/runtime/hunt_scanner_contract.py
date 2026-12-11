"""The Hunt planner inputs of the scanner and verifier capabilities that run signed in.

Two additions to the planner projection of the worker scanners:

- **Identity.** ``web.crawl``, ``web.content_discover``, ``templates.scan``, ``xss.verify`` and
  ``sqli.verify`` take the Hunt's managed principal (``as_principal``) or one of its sessions
  (``session_ref``), or the session cookie the Hunt's own login captured (``request_bindings``
  naming an ``http.request`` Set-Cookie capture), and send it on every request, as a Scan sends
  its sign-in. ``web.browser_crawl``
  does not: the headless browser does not reliably carry request headers on the requests the
  application makes itself, so its Hunt schema offers no identity.
- **Body input.** ``xss.verify`` and ``sqli.verify`` may test a request body instead of a URL
  parameter: ``method``, ``body_field_names`` (every top-level field the endpoint expects) and the
  ``injection_field`` the claim is about. The body is sent with every field set to an inert
  placeholder and the tool's own payloads go into the fields, exactly as for a Scan body
  candidate. A body test sends POST/PUT/PATCH requests, so it needs the Hunt's state-changing
  permission; its requests are verifier writes, held and settled in the Hunt's verifier-write
  ceiling (``max_verifier_write_requests``), shown beside the state-changing ceiling, which bounds
  the planner's own writes.
"""

from __future__ import annotations

import re
from types import MappingProxyType
from typing import Any, Mapping
import urllib.parse

try:
    from runtime.hunt_http_exchange_contract import WITHHELD_REF_PATTERN
except ModuleNotFoundError:
    from .hunt_http_exchange_contract import WITHHELD_REF_PATTERN

# Worker scanners that can carry an HTTP identity (the fixed adapters' header flags).
SIGNED_IN_SCANNERS = frozenset({
    "web.crawl", "web.content_discover", "templates.scan", "xss.verify", "sqli.verify",
})
BODY_INPUT_VERIFIERS = frozenset({"xss.verify", "sqli.verify"})
# Text a scanner reads as its own injection point or template wherever it appears, a header
# value included (by process tool). A signed-in identity's value may be the target's choice (a
# cookie its login set): one carrying a marker would make the tool fuzz or inject inside the
# session itself, so it is refused.
SCANNER_HEADER_MARKERS: Mapping[str, tuple[str, ...]] = MappingProxyType({
    "ffuf": ("FUZZ",),
    "sqlmap": ("*",),
    "nuclei": ("{{", "\u00a7"),
})


def header_marker_refusal(tool: str, value: str) -> str | None:
    """Why ``tool`` cannot send ``value`` in a header, or None."""
    if any(marker in str(value) for marker in SCANNER_HEADER_MARKERS.get(str(tool), ())):
        return f"the value carries {tool}'s own injection marker, which the tool would test inside the session"
    return None

_SESSION_REF_PATTERN = "^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
HUNT_SCANNER_SESSION_PROPERTIES: Mapping[str, Any] = MappingProxyType({
    "session_ref": {
        "type": "string", "pattern": _SESSION_REF_PATTERN,
        "description": "Run signed in with this session of the Hunt; or name as_principal "
                       "or request_bindings instead, only one.",
    },
    # A session cookie or bearer/API token this Hunt's own login captured (an http.request
    # Set-Cookie or JSON/header capture, or a withheld_ref), sent as the named header on every
    # request: the capture's reference, never its value.
    "request_bindings": {
        "type": "array", "minItems": 1, "maxItems": 1,
        "description": "Run signed in with a session cookie or token a login of this Hunt captured: "
                       "[{source_action_id, capture_name, header: \"Cookie\"}] for Set-Cookie, or "
                       "[{source_action_id, capture_name, header: \"Authorization\", prefix: \"Bearer \"}] "
                       "(or withheld_ref). Needs active testing.",
        "items": {
            "type": "object", "additionalProperties": False,
            "required": ["header"],
            "oneOf": [{"required": ["source_action_id", "capture_name"]}, {"required": ["withheld_ref"]}],
            "properties": {
                "withheld_ref": {"type": "string", "maxLength": 80},
                "source_action_id": {
                    "type": "string", "maxLength": 36,
                    "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
                },
                "capture_name": {"type": "string", "pattern": r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$"},
                "header": {"type": "string", "pattern": r"^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,120}$"},
                "prefix": {"type": "string", "maxLength": 32},
            },
        },
    },
})

_FIELD_NAME = r"^[A-Za-z0-9_\-\[\]]{1,64}$"
HUNT_INJECTION_BODY_PROPERTIES: Mapping[str, Any] = MappingProxyType({
    "method": {
        "type": "string", "enum": ["POST", "PUT", "PATCH"],
        "description": "Leave it out to test the URL parameters in path. Set it to test a request "
                       "body sent with this method instead (with body_field_names and "
                       "injection_field); a body test needs the Hunt's state-changing permission.",
    },
    "content_type": {
        "type": "string", "enum": ["application/x-www-form-urlencoded", "application/json"],
        "description": "The body encoding; a form body when omitted.",
    },
    "body_field_names": {
        "type": "array", "minItems": 1, "maxItems": 32,
        "items": {"type": "string", "pattern": _FIELD_NAME},
        "description": "Every top-level field the endpoint expects (a login form's username and "
                       "password, for example); each is sent with a placeholder and tested.",
    },
    "injection_field": {
        "type": "string", "pattern": _FIELD_NAME,
        "description": "The field the claim is about; one of body_field_names.",
    },
})
_BODY_KEYS = frozenset(HUNT_INJECTION_BODY_PROPERTIES)
# The path an injection verifier tests: with its query, the URL parameters are what it tests.
HUNT_VERIFIER_PATH_DESCRIPTION = (
    "The same-origin request path. With a query (/search?q=1) and no method, its URL parameters "
    "are tested; with method, the body fields are."
)


class HuntScannerInputError(ValueError):
    """A scanner planner input the contract refuses."""


def hunt_body_input(value: Mapping[str, Any]) -> bool:
    """Whether a Hunt verifier call tests a request body rather than its URL."""
    return any(key in value for key in _BODY_KEYS)


def captured_login_request(value: Mapping[str, Any]) -> bool:
    """Whether the call sends a session cookie this Hunt's login captured."""
    return bool(value.get("request_bindings"))


def signed_in_request(value: Mapping[str, Any]) -> bool:
    """Whether the call names a managed principal, a session or a captured login."""
    slot = str(value.get("as_principal") or "").strip().lower()
    return (bool(value.get("session_ref")) or captured_login_request(value)
            or slot not in {"", "anonymous", "anon", "none"})


def xss_browser_parameter(url: str, *, deep_domxss: bool = False) -> str | None:
    """The one parameter an ``xss.verify`` call proves in the pinned browser, or None when Dalfox
    runs it. ``url`` is the execution URL, or the call's same-origin ``path``: only its query and
    fragment decide. The one selection both the worker's adapter choice
    (``hunt.fragment_xss_proof``) and the signed-in guard (``hunt.scanner_identity``) read:

    - a client-route fragment with exactly one parameter (``/#/search?q=1``) and no server query;
    - with ``deep_domxss``, a server query with exactly one parameter.

    Anything else, a plain anchor after a server query (``/search?q=1#results``) included, is
    Dalfox's."""
    try:
        parsed = urllib.parse.urlsplit(str(url or ""))
        if parsed.fragment:
            if parsed.query:
                return None
            fragment = urllib.parse.urlsplit(parsed.fragment)
            if fragment.scheme or fragment.netloc or fragment.fragment:
                return None
            params = urllib.parse.parse_qsl(fragment.query, keep_blank_values=True, max_num_fields=50)
        elif deep_domxss:
            params = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True, max_num_fields=50)
        else:
            return None
    except ValueError:
        return None
    if len(params) != 1 or not params[0][0]:
        return None
    return params[0][0]


def validate_hunt_scanner_input(name: str, value: Mapping[str, Any]) -> None:
    """The cross-field rules a schema cannot state, for the scanners' planner inputs."""
    named = sum((
        bool(value.get("session_ref")), captured_login_request(value),
        str(value.get("as_principal") or "").strip().lower() not in {"", "anonymous", "anon", "none"},
    ))
    if named > 1:
        raise HuntScannerInputError(
            f"{name} runs as one identity: session_ref, as_principal or request_bindings")
    for binding in value.get("request_bindings") or ():
        if isinstance(binding, Mapping) and "withheld_ref" in binding:
            if not re.fullmatch(WITHHELD_REF_PATTERN, str(binding.get("withheld_ref") or "")):
                raise HuntScannerInputError(
                    f"{name}: withheld_ref must match the server's withheld reference format"
                )
    if not hunt_body_input(value):
        return
    if name not in BODY_INPUT_VERIFIERS:
        raise HuntScannerInputError(f"{name} does not test a request body")
    missing = sorted({"method", "body_field_names", "injection_field"} - set(value))
    if missing:
        raise HuntScannerInputError(
            f"{name} body input needs method, body_field_names and injection_field "
            f"(missing: {', '.join(missing)})"
        )
    fields = list(value["body_field_names"])
    if len(set(fields)) != len(fields):
        raise HuntScannerInputError(f"{name} body_field_names must be distinct")
    if value["injection_field"] not in fields:
        raise HuntScannerInputError(f"{name} injection_field must be one of body_field_names")
    if value.get("deep_domxss") is True:
        raise HuntScannerInputError(
            "xss.verify deep_domxss verifies a URL parameter, not a request body"
        )


__all__ = [
    "BODY_INPUT_VERIFIERS", "HUNT_INJECTION_BODY_PROPERTIES", "HUNT_SCANNER_SESSION_PROPERTIES",
    "HuntScannerInputError", "SIGNED_IN_SCANNERS", "captured_login_request", "hunt_body_input",
    "signed_in_request",
    "validate_hunt_scanner_input", "xss_browser_parameter",
]
