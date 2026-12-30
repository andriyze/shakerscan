"""Method-aware Hunt HTTP admission, shared by API and worker.

The existing http.request identity remains usable by saved principals. A PUT is
not a different target or a new credential capability: it consumes the standing
Hunt's explicitly enabled state-changing authority and existing budgets.
"""
from __future__ import annotations

import json
from typing import Any, Mapping

READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
BODY_FIELDS = ("json_body", "form_body", "raw_body")
_BODY_KINDS = {"json_body": "json", "form_body": "form", "raw_body": "raw"}
MAX_RAW_BODY_BYTES = 262_144


class HttpAuthorityWithdrawn(ValueError):
    """The Hunt's saved authority does not allow this request (input itself is valid).

    At dispatch this means the authority changed after admission, e.g. a grant was revoked.
    """


def is_saved_login_request(values: Mapping[str, Any]) -> bool:
    """Whether an ``http.request`` binds a saved login (``request_bindings[].saved_login``)."""
    return any(isinstance(item, Mapping) and "saved_login" in item
               for item in values.get("request_bindings") or ())


def is_default_credential_request(values: Mapping[str, Any]) -> bool:
    """Whether an ``http.request`` binds a built-in default credential pair (a login attempt)."""
    return any(isinstance(item, Mapping) and "default_credential" in item
               for item in values.get("request_bindings") or ())


def uses_http_workflow(values: Mapping[str, Any]) -> bool:
    return bool(values.get("capture") or values.get("request_bindings"))


def validate_http_request_input(values: Mapping[str, Any]) -> None:
    """Validate cross-field rules without modifying the requested experiment.

    The capability registry owns field/type/size validation. This helper also
    runs in the worker, so a queued request cannot evade the same shape checks.
    """
    from .hunt_http_exchange_contract import validate_exchange_input
    validate_exchange_input(values)
    method = values.get("method")
    if not isinstance(method, str) or method not in READ_METHODS | WRITE_METHODS:
        raise ValueError("http.request requires GET, HEAD, OPTIONS, POST, PUT, PATCH or DELETE")
    bodies = [field for field in BODY_FIELDS if field in values]
    if len(bodies) > 1:
        raise ValueError("http.request accepts one of json_body, form_body or raw_body")
    if bodies and bodies[0] == "raw_body":
        body = values["raw_body"]
        if not isinstance(body, str):
            raise ValueError("raw_body must be a string")
        # A body on GET/HEAD/OPTIONS would be a write admitted as a read (no state-changing
        # authority, no state-changing budget): bodies go with write methods only.
        if method not in WRITE_METHODS:
            raise ValueError("request bodies require an explicitly authorized write method")
        if len(body.encode("utf-8")) > MAX_RAW_BODY_BYTES:
            raise ValueError(f"raw_body exceeds {MAX_RAW_BODY_BYTES} bytes")
    elif bodies:
        body = values[bodies[0]]
        if bodies[0] == "json_body":
            if not isinstance(body, (dict, list)):
                raise ValueError("json_body must be a JSON object or array")
        elif not isinstance(body, dict):
            raise ValueError(f"{bodies[0]} must be an object")
        if method not in WRITE_METHODS:
            raise ValueError("request bodies require an explicitly authorized write method")
        try:
            json.dumps(body, allow_nan=False, ensure_ascii=False)
        except (TypeError, ValueError) as exc:
            raise ValueError("request body must contain finite JSON values") from exc
        if bodies[0] == "form_body":
            for value in body.values():
                items = value if isinstance(value, list) else [value]
                if any(not isinstance(item, (str, int, float, bool, type(None))) for item in items):
                    raise ValueError("form_body values must be scalars or lists of scalars")
    if method in WRITE_METHODS and values.get("follow_redirects") is True:
        raise ValueError(
            "write redirects are returned without replay; set follow_redirects=false "
            "and issue an explicit next request when required"
        )


def require_http_request_authority(
    values: Mapping[str, Any], policy: Mapping[str, Any],
    *, requested_budget: Mapping[str, int] | None = None,
) -> bool:
    """Return whether this action writes, using saved server authority only.

    This does not create/replace an approval receipt. The caller must retain the
    existing target-bound approval revalidation, reservation and cancellation.
    """
    validate_http_request_input(values)
    writes = values["method"] in WRITE_METHODS
    if is_saved_login_request(values) or is_default_credential_request(values):
        # A saved login's POST (hunt/saved_logins.py): the person's login.use grant is its write
        # authority (checked at admission and again in the worker, with its URL and count), not
        # the Hunt's state-changing permission, and it is not charged as a state-changing request.
        # A default-credential attempt is a login too, bounded per login by its own ledger
        # (hunt/default_credentials.py), and is admitted and charged the same way.
        if policy.get("active_testing") is not True:
            raise HttpAuthorityWithdrawn("a login request needs this Hunt's active_testing permission")
        if requested_budget is not None:
            for dimension in ("http_requests", "active_actions"):
                value = requested_budget.get(dimension)
                if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                    raise ValueError(f"saved-login reservation lacks {dimension}")
        return False
    if uses_http_workflow(values):
        if policy.get("active_testing") is not True:
            raise HttpAuthorityWithdrawn("HTTP workflow bindings require this Hunt's active_testing permission")
        if requested_budget is not None:
            amount = requested_budget.get("active_actions")
            if type(amount) is not int or amount < 1:
                raise ValueError("HTTP workflow reservation lacks active_actions")
    if not writes:
        return False
    if policy.get("active_testing") is not True or policy.get("allow_state_changing_http") is not True:
        raise HttpAuthorityWithdrawn(
            "http.request write requires this Hunt's active_testing and "
            "allow_state_changing_http permissions; reuse standing target authorization"
        )
    if requested_budget is not None:
        for dimension in ("http_requests", "state_changing_requests", "active_actions"):
            value = requested_budget.get(dimension)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"HTTP write reservation lacks {dimension}")
    return True


def redact_http_request_body(values: Mapping[str, Any]) -> dict[str, Any]:
    """Keep body presence/kind visible without values or brute-forceable PIN hashes.

    Request-body bytes belong only in the existing explicitly sensitive archive.
    """
    result = dict(values)
    for field in BODY_FIELDS:
        if field in result:
            result.pop(field)
            result["body_kind"] = _BODY_KINDS[field]
            result["body_values_visible"] = False
    return result
