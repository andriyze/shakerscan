"""Target-bound, worker-private HTTP credential session establishment."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
from html.parser import HTMLParser
import json
import math
import re
from typing import Any, Awaitable, Callable, Mapping
import urllib.parse
import uuid

from capabilities.authentication_proof import authentication_failed_or_incomplete
from capabilities.http import WorkerPrivateHTTPResponse, execute_bound_http_request, _origin_key
from runtime.credentials import IDENTITY_PAIR_KINDS
from runtime.models import TargetBinding

try:
    from scanner_tools.url_redaction import redact_path
    from scanner_tools.unsafe_actions import path_may_change_state
except ModuleNotFoundError:
    from scanner.scanner_tools.url_redaction import redact_path
    from scanner.scanner_tools.unsafe_actions import path_may_change_state


SESSION_AUTH_KINDS = frozenset({
    "form_login", "oauth_client_credentials", "oauth_password", "json_login",
})
MAX_SESSION_FORM_BYTES = 16_384
MAX_SESSION_FIELDS = 50
DEFAULT_SESSION_TTL_SECONDS = 3_600
MIN_SESSION_TTL_SECONDS = 1
MAX_SESSION_TTL_SECONDS = 86_400
_FIELD_NAME = re.compile(r"^[^\x00-\x20\x7f]{1,120}$")
_COOKIE_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,120}$")
_TOKEN_TYPE = re.compile(r"^[A-Za-z][A-Za-z0-9._~-]{0,39}$")
_USERNAME_FIELD = re.compile(
    r"(?:^|[-_.])(user(?:name)?|email|login|identifier|j_username)(?:$|[-_.])",
    re.IGNORECASE,
)
_ADDITIONAL_FACTOR_FIELD = re.compile(
    r"(?:^|[-_.])(?:mfa|otp|totp|one[-_.]?time|verification[-_.]?code)(?:$|[-_.])",
    re.IGNORECASE,
)
_LOGIN_FORM_CUE = re.compile(
    r"(?:^|[-_/.])(?:login|log-in|signin|sign-in|authenticate|authentication|session)(?:$|[-_/.])",
    re.IGNORECASE,
)
_LOGIN_USERNAME_FIELD = re.compile(
    r"(?:^|[-_.])(?:user(?:name)?|login|identifier|j_username)(?:$|[-_.])",
    re.IGNORECASE,
)
_SUCCESS_REDIRECTS = frozenset({301, 302, 303, 307, 308})


class SessionCredentialContractError(ValueError):
    """Interactive material or a target-derived login form exceeded its authority."""


@dataclass(frozen=True, repr=False)
class TargetBoundSessionCredential:
    lane: str
    auth_kind: str
    endpoint_url: str
    binding_digest: str
    username: str | None = field(default=None, repr=False)
    secret: str = field(default="", repr=False)
    client_id: str | None = field(default=None, repr=False)
    scopes: tuple[str, ...] = ()
    profile_id: str | None = None
    profile_version: int = 0
    principal: str | None = None
    compatible_capabilities: tuple[str, ...] = ()
    oauth_password_explicitly_allowed: bool = False

    def __repr__(self) -> str:
        return (
            "TargetBoundSessionCredential("
            f"lane={self.lane!r}, auth_kind={self.auth_kind!r}, "
            f"endpoint_configured={bool(self.endpoint_url)}, "
            f"scope_count={len(self.scopes)}, values_visible=False)"
        )


@dataclass(frozen=True, repr=False)
class WorkerPrivateScanSession:
    lane: str
    auth_kind: str
    binding_digest: str
    established: bool
    observation: Mapping[str, Any]
    error: str | None
    request_count: int
    _headers: Mapping[str, str] = field(repr=False)
    session_ref: str | None = None
    profile_id: str | None = None
    profile_version: int = 0
    principal: str | None = None
    established_at: datetime | None = None
    expires_at: datetime | None = None
    refresh_after: datetime | None = None
    compatible_capabilities: tuple[str, ...] = ()
    evidence_receipt_digest: str | None = None

    def __repr__(self) -> str:
        return (
            "WorkerPrivateScanSession("
            f"lane={self.lane!r}, auth_kind={self.auth_kind!r}, "
            f"established={self.established}, "
            f"header_names={sorted(self._headers)}, values_visible=False)"
        )

    def headers(self) -> dict[str, str]:
        return dict(self._headers)

    def close(self) -> None:
        """Best-effort clearing for worker-private identity material."""
        if isinstance(self._headers, dict):
            for name in list(self._headers):
                self._headers[name] = ""
            self._headers.clear()

    def execution_result(self) -> dict[str, Any]:
        return {
            "ok": self.established,
            "status": "success" if self.established else "failed",
            "error": self.error,
            "observation": dict(self.observation),
            "budget_consumed": {
                "http_requests": self.request_count,
                "tool_wall_seconds": 1 if self.request_count else 0,
            },
        }


SessionRequestExecutor = Callable[..., Awaitable[dict[str, Any]]]


class _LoginFormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict[str, Any]] = []
        self._current: dict[str, Any] | None = None

    def handle_starttag(
        self, tag: str, attrs: list[tuple[str, str | None]],
    ) -> None:
        values = {str(name).lower(): str(value or "") for name, value in attrs}
        if tag.lower() == "form" and self._current is None:
            self._current = {
                "action": values.get("action", ""),
                "method": values.get("method", "POST").upper(),
                "enctype": values.get("enctype", "").strip().lower(),
                "id": values.get("id", ""),
                "name": values.get("name", ""),
                "class": values.get("class", ""),
                "inputs": [],
            }
        elif tag.lower() == "input" and self._current is not None:
            self._current["inputs"].append({
                "name": values.get("name", ""),
                "type": values.get("type", "text").lower(),
                "value": values.get("value", ""),
                "autocomplete": values.get("autocomplete", "").lower(),
            })

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._current is not None:
            self.forms.append(self._current)
            self._current = None


def _validate_material(credential: TargetBoundSessionCredential) -> None:
    if credential.lane not in {"primary", "secondary", "service"}:
        raise SessionCredentialContractError("session principal lane is invalid")
    if credential.auth_kind not in SESSION_AUTH_KINDS:
        raise SessionCredentialContractError("session credential kind is invalid")
    if not re.fullmatch(r"[0-9a-f]{64}", credential.binding_digest):
        raise SessionCredentialContractError("session credential binding is invalid")
    values = [
        credential.endpoint_url, credential.username or "", credential.secret,
        credential.client_id or "", *credential.scopes,
    ]
    if any(
        any(ord(character) < 32 or ord(character) == 127 for character in value)
        for value in values
    ):
        raise SessionCredentialContractError("session credential material is invalid")
    if not credential.endpoint_url:
        raise SessionCredentialContractError("session credential material is incomplete")
    if credential.auth_kind in IDENTITY_PAIR_KINDS:
        # The profile contract admits either half of the pair, so the session gate has to
        # admit the same set. Requiring both here would accept a profile at save time and
        # then fail it at login, which is the worst place to discover it.
        if not credential.username and not credential.secret:
            raise SessionCredentialContractError(
                "session credential requires a username, a secret, or both"
            )
    elif not credential.secret:
        raise SessionCredentialContractError("session credential material is incomplete")
    if credential.auth_kind == "oauth_client_credentials" and not credential.client_id:
        raise SessionCredentialContractError("OAuth client credentials require a client ID")
    if (
        credential.auth_kind == "oauth_password"
        and not credential.oauth_password_explicitly_allowed
    ):
        raise SessionCredentialContractError(
            "OAuth password flow requires explicit profile authorization"
        )
    if credential.profile_version < 0:
        raise SessionCredentialContractError("session credential version is invalid")
    if credential.profile_id and credential.profile_version < 1:
        raise SessionCredentialContractError("session credential version is invalid")


_LANDING_PATH = re.compile(r"/(?!/)[A-Za-z0-9\-._~!$&'()*+;=:@%/]{0,2047}")


def _landing_path(response: WorkerPrivateHTTPResponse, *, origin: str) -> str | None:
    """The path a successful sign-in redirected to, when it is a plain page of the same origin.

    A signed-in area is often linked from nowhere the target's root reaches; the page the sign-in
    lands on is where a session-carrying crawl starts it (E1-N3). Only the path is kept, never a
    query; a path on another origin, one naming an action, or one carrying a token-like segment
    or redacted material is not recorded.
    """
    if response.status_code not in _SUCCESS_REDIRECTS:
        return None
    location = next((value for name, value in response.headers().items()
                     if str(name).lower() == "location"), None)
    if not location:
        return None
    try:
        resolved = urllib.parse.urlsplit(urllib.parse.urljoin(
            response.final_url or origin.rstrip("/") + "/", str(location),
        ))
        resolved_origin = urllib.parse.urlunsplit((
            resolved.scheme.lower(), resolved.netloc.lower(), "", "", "",
        ))
    except ValueError:
        return None
    if _origin_key(resolved_origin) != _origin_key(origin) or resolved.username is not None:
        return None
    path = resolved.path or "/"
    if (
        not _LANDING_PATH.fullmatch(path)
        or redact_path(path) != path
        or path_may_change_state(path)
    ):
        return None
    return path


def _sign_in_request_record(endpoint_path: str, action_path: str | None) -> dict[str, Any]:
    """The sign-in request's public record: routing digests of the page, and the form's action."""
    try:
        from scan.auth_endpoint_probe import routing_digests
    except ModuleNotFoundError:  # package import layout
        from api.scan.auth_endpoint_probe import routing_digests
    record: dict[str, Any] = {}
    page = urllib.parse.urlsplit(endpoint_path)
    if page.query:
        record["endpoint_routing"] = sorted(routing_digests(page.query))
    if action_path is not None:
        action = urllib.parse.urlsplit(action_path)
        record["form_action_path"] = redact_path(action.path or "/")
        if action.query:
            record["form_action_has_query"] = True
            record["form_action_routing"] = sorted(routing_digests(action.query))
    return record


def _endpoint_args(
    endpoint_url: str,
    *,
    target: TargetBinding,
    relative_to: str | None = None,
) -> tuple[str, str, str]:
    base_origin = (
        relative_to
        if relative_to is not None
        else target.allowed_origins[0] if target.allowed_origins else ""
    )
    candidate = urllib.parse.urljoin(base_origin.rstrip("/") + "/", endpoint_url)
    try:
        parsed = urllib.parse.urlsplit(candidate)
        _ = parsed.port
    except ValueError as exc:
        raise SessionCredentialContractError(
            "session endpoint has an invalid authority"
        ) from exc
    origin = urllib.parse.urlunsplit((
        parsed.scheme.lower(), parsed.netloc.lower(), "", "", "",
    ))
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.fragment
        or parsed.hostname.lower().rstrip(".") != target.canonical_host
        or _origin_key(origin) not in {_origin_key(o) for o in target.allowed_origins}
    ):
        raise SessionCredentialContractError(
            "session endpoint is outside the frozen target binding"
        )
    path = urllib.parse.urlunsplit((
        "", "", parsed.path or "/", parsed.query, "",
    ))
    public_path = urllib.parse.urlunsplit((
        "", "", redact_path(parsed.path or "/"),
        "<redacted-query>" if parsed.query else "", "",
    ))
    return origin, path, public_path


def _form_fields(
    html: str,
    page_url: str,
    *,
    need_username: bool = True,
    need_password: bool = True,
) -> tuple[str, str, dict[str, str]]:
    """Find the login form, requiring only the fields the credential can actually fill.

    Demanding both a password input and a username-like input meant a profile holding one
    half of the pair -- which the credential contract accepts -- could be stored and then
    never used, failing at login with "target login form was not identified".
    """
    parser = _LoginFormParser()
    parser.feed(html)
    for form in parser.forms[:20]:
        inputs = [item for item in form.get("inputs") or [] if isinstance(item, dict)]
        password = next((
            str(item.get("name") or "") for item in inputs
            if item.get("type") == "password" and item.get("name")
        ), "")
        if need_password and not password:
            continue
        if any(
            item.get("type") != "hidden"
            and _ADDITIONAL_FACTOR_FIELD.search(str(item.get("name") or ""))
            for item in inputs
        ):
            raise SessionCredentialContractError(
                "target login form requires an unsupported additional factor"
            )
        username = next((
            str(item.get("name") or "") for item in inputs
            if item.get("name") and (
                item.get("type") == "email"
                or item.get("autocomplete") in {"username", "email"}
                or _USERNAME_FIELD.search(str(item.get("name") or ""))
            )
        ), "")
        if need_username and not username:
            continue
        if need_username and not need_password and not password:
            username_input = next((
                item for item in inputs if str(item.get("name") or "") == username
            ), {})
            form_cues = " ".join(str(form.get(key) or "") for key in (
                "action", "id", "name", "class",
            ))
            is_login_form = bool(
                _LOGIN_FORM_CUE.search(form_cues)
                or username_input.get("autocomplete") == "username"
                or _LOGIN_USERNAME_FIELD.search(username)
            )
            if not is_login_form:
                continue
        fields: dict[str, str] = {}
        for item in inputs:
            name = str(item.get("name") or "")
            if item.get("type") != "hidden" or not name:
                continue
            if len(fields) >= MAX_SESSION_FIELDS or not _FIELD_NAME.fullmatch(name):
                raise SessionCredentialContractError("login form fields are invalid")
            value = str(item.get("value") or "")
            if any(ord(character) < 32 or ord(character) == 127 for character in value):
                raise SessionCredentialContractError("login form fields are invalid")
            fields[name] = value[:4_000]
        action = urllib.parse.urljoin(page_url, str(form.get("action") or page_url))
        method = str(form.get("method") or "POST").upper()
        if method != "POST":
            raise SessionCredentialContractError(
                "login form must submit credentials with POST"
            )
        # Only the fields this credential will fill have to be well formed. A form may
        # legitimately carry the other half; it simply goes unfilled.
        for present, name in ((need_username, username), (need_password, password)):
            if present and not _FIELD_NAME.fullmatch(name):
                raise SessionCredentialContractError("login form fields are invalid")
        resolved = dict(fields)
        if need_password:
            resolved["__password_field__"] = password
        enctype = str(form.get("enctype") or "").strip().lower()
        if enctype:
            resolved["__enctype__"] = enctype
        return action, username, resolved
    raise SessionCredentialContractError("target login form was not identified")


def _session_headers(
    response: WorkerPrivateHTTPResponse,
    *,
    inherited_cookies: Mapping[str, str] | None = None,
) -> tuple[dict[str, str], list[str]]:
    headers = response.headers()
    cookies = {**dict(inherited_cookies or {}), **response.cookies()}
    result: dict[str, str] = {}
    authorization = str(headers.get("authorization") or "").strip()
    if (
        authorization
        and authorization.isascii()
        and len(authorization.encode("ascii")) <= 8_192
        and not any(ord(character) < 32 or ord(character) == 127
                    for character in authorization)
    ):
        result["Authorization"] = authorization
    try:
        payload = json.loads(response.body().decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        payload = None
    token_paths: list[tuple[str, ...]] = []
    if isinstance(payload, dict):
        # A JSON login returns the bearer in the response body. Search a bounded set of
        # well-known locations: the OAuth-standard access_token, common top-level aliases,
        # and one level of the containers real APIs nest an auth result under (Juice Shop
        # uses authentication.token). The set is fixed, not target-configurable, so it
        # cannot be steered into reading an arbitrary field.
        token = ""
        token_type = "Bearer"
        token_keys = ("access_token", "token", "jwt", "id_token", "authToken")
        containers = [((), payload)]
        for holder in ("authentication", "data", "result", "auth"):
            nested = payload.get(holder)
            if isinstance(nested, dict):
                containers.append(((holder,), nested))
        for path, scope in containers:
            for key in token_keys:
                value = scope.get(key)
                if isinstance(value, str) and value:
                    token = value
                    token_type = str(scope.get("token_type") or "Bearer")
                    token_paths = [(*path, key)]
                    break
            if token:
                break
        if (
            token
            and token.isascii()
            and len(token.encode("ascii")) <= 8_000
            and not any(ord(character) < 32 or ord(character) == 127
                        for character in token)
            and _TOKEN_TYPE.fullmatch(token_type)
        ):
            result["Authorization"] = f"{token_type} {token}"
    safe_cookies: dict[str, str] = {}
    for raw_name, raw_value in cookies.items():
        name, value = str(raw_name), str(raw_value)
        if (
            _COOKIE_NAME.fullmatch(name)
            and value
            and value.isascii()
            and len(value.encode("ascii")) <= 8_192
            and ";" not in value
            and not any(ord(character) < 32 or ord(character) == 127
                        for character in value)
        ):
            safe_cookies[name] = value
    if safe_cookies:
        cookie_header = "; ".join(
            f"{name}={safe_cookies[name]}" for name in sorted(safe_cookies)
        )
        if len(cookie_header.encode("ascii")) <= 8_192:
            result["Cookie"] = cookie_header
        else:
            safe_cookies = {}
    if authentication_failed_or_incomplete(
        payload, token_paths=token_paths, response_identity=bool(result),
    ):
        raise SessionCredentialContractError(
            "session exchange reports failed or incomplete authentication"
        )
    return result, sorted(safe_cookies)


def _session_timing(
    response: WorkerPrivateHTTPResponse,
    *,
    now: datetime,
) -> tuple[datetime, datetime]:
    """Return bounded expiry/refresh times without retaining token response values."""
    ttl = DEFAULT_SESSION_TTL_SECONDS
    try:
        payload = json.loads(response.body().decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        payload = None
    supplied_ttl = False
    if isinstance(payload, Mapping):
        raw_ttl = payload.get("expires_in")
        if (
            isinstance(raw_ttl, (int, float)) and not isinstance(raw_ttl, bool)
            and math.isfinite(raw_ttl)  # json accepts Infinity/NaN and 1e999; int() of them raises
        ):
            ttl = int(raw_ttl)
            supplied_ttl = True
        elif isinstance(raw_ttl, str) and raw_ttl.strip().isdigit():
            ttl = int(raw_ttl.strip())
            supplied_ttl = True
    if supplied_ttl and ttl <= 0:
        raise SessionCredentialContractError(
            "session exchange returned an expired identity"
        )
    ttl = max(MIN_SESSION_TTL_SECONDS, min(MAX_SESSION_TTL_SECONDS, ttl))
    expires_at = now + timedelta(seconds=ttl)
    refresh_lead = min(ttl, max(1, min(300, ttl // 10)))
    return expires_at, expires_at - timedelta(seconds=refresh_lead)


def _session_evidence_digest(observation: Mapping[str, Any]) -> str:
    return hashlib.sha256(json.dumps(
        dict(observation), sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("utf-8")).hexdigest()


def _bounded_form_size(value: Mapping[str, Any]) -> None:
    encoded = urllib.parse.urlencode({str(key): str(item) for key, item in value.items()})
    if len(encoded.encode("utf-8")) > MAX_SESSION_FORM_BYTES:
        raise SessionCredentialContractError("session request body exceeds its limit")


def _public_observation(
    credential: TargetBoundSessionCredential,
    *,
    public_path: str,
    established: bool,
    headers: Mapping[str, str],
    cookie_names: list[str],
    response_status: int | None,
    request_count: int,
    reason: str | None,
) -> dict[str, Any]:
    return {
        "kind": "credential_session",
        "lane": credential.lane,
        "auth_kind": credential.auth_kind,
        "status": "established" if established else "failed",
        "endpoint_path": public_path,
        "response_status": response_status,
        "request_count": request_count,
        "header_names": sorted(headers),
        "cookie_names": cookie_names,
        "reason": reason,
        "secret_values_visible": False,
    }


async def establish_target_bound_http_session(
    credential: TargetBoundSessionCredential,
    *,
    target: TargetBinding,
    request_executor: SessionRequestExecutor = execute_bound_http_request,
    now: datetime | None = None,
    session_ref: str | None = None,
) -> WorkerPrivateScanSession:
    """Perform one explicit, pinned form/OAuth exchange and retain values in memory."""
    _validate_material(credential)
    origin, endpoint_path, public_path = _endpoint_args(
        credential.endpoint_url, target=target,
    )
    request_count = 0
    latest: WorkerPrivateHTTPResponse | None = None
    established_at = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)

    def capture(response: WorkerPrivateHTTPResponse) -> None:
        nonlocal latest
        latest = response

    try:
        inherited_cookies: dict[str, str] = {}
        if credential.auth_kind == "form_login":
            get_result = await request_executor(
                origin,
                {"method": "GET", "path": endpoint_path},
                target=target,
                allow_write=False,
                timeout_seconds=15,
                private_response_sink=capture,
                principal_slot=credential.lane,
            )
            request_count += 1 if isinstance(get_result.get("request"), Mapping) else 0
            if not get_result.get("ok") or latest is None or latest.status_code != 200:
                raise SessionCredentialContractError("login page request failed")
            page = latest
            inherited_cookies = page.cookies()
            page_url = urllib.parse.urljoin(origin + "/", endpoint_path.lstrip("/"))
            action, username_field, form = _form_fields(
                page.body().decode("utf-8", errors="replace"), page_url,
                need_username=bool(credential.username),
                need_password=bool(credential.secret),
            )
            password_field = form.pop("__password_field__", "")
            form_enctype = form.pop("__enctype__", "")
            # A one-sided profile submits only the half it holds. Assigning unconditionally
            # posted the literal string "None" as the username, which the target reads as a
            # real account name and which no operator would ever see in the redacted receipt.
            if credential.username and username_field:
                form[username_field] = credential.username
            if credential.secret and password_field:
                form[password_field] = credential.secret
            _bounded_form_size(form)
            action_origin, action_path, _public_action = _endpoint_args(
                action, target=target, relative_to=origin,
            )
            try:
                from runtime.form_prefetch import encode_multipart_form, needs_multipart_form
            except ModuleNotFoundError:
                from ..runtime.form_prefetch import encode_multipart_form, needs_multipart_form
            post_trusted_headers: dict[str, str] = {"Origin": action_origin, "Referer": page_url}
            if needs_multipart_form(form_enctype, form):
                content_type, raw_multipart = encode_multipart_form(form)
                post_trusted_headers["Content-Type"] = content_type
                post_args: dict[str, Any] = {
                    "method": "POST", "path": action_path, "raw_body": raw_multipart,
                }
            else:
                post_args = {"method": "POST", "path": action_path, "form_body": form}
            latest = None
            post_result = await request_executor(
                action_origin,
                post_args,
                target=target,
                allow_write=True,
                cookies=inherited_cookies,
                trusted_headers=post_trusted_headers,
                timeout_seconds=15,
                private_response_sink=capture,
                principal_slot=credential.lane,
            )
            request_count += 1 if isinstance(post_result.get("request"), Mapping) else 0
        elif credential.auth_kind == "json_login":
            # A JSON API login: POST a JSON credential body to the endpoint and read the
            # bearer token back out of the response body (form_login parses an HTML form;
            # the OAuth kinds post a form-encoded grant; neither matches a JSON+JWT API,
            # which is the common modern case). The identity field key is inferred from the
            # username itself -- an address goes in "email", anything else in "username" --
            # so no per-target field configuration is required. The token is extracted from a
            # bounded set of well-known locations by ``_session_headers`` below.
            json_body: dict[str, str] = {}
            if credential.username:
                key = "email" if "@" in credential.username else "username"
                json_body[key] = credential.username
            if credential.secret:
                json_body["password"] = credential.secret
            if not json_body:
                raise SessionCredentialContractError(
                    "JSON login requires a username, a secret, or both"
                )
            post_result = await request_executor(
                origin,
                {"method": "POST", "path": endpoint_path, "json_body": json_body},
                target=target,
                allow_write=True,
                trusted_headers={"Accept": "application/json"},
                timeout_seconds=15,
                private_response_sink=capture,
                principal_slot=credential.lane,
            )
            request_count += 1 if isinstance(post_result.get("request"), Mapping) else 0
        else:
            form = {
                "grant_type": (
                    "client_credentials"
                    if credential.auth_kind == "oauth_client_credentials"
                    else "password"
                ),
            }
            if credential.client_id:
                form["client_id"] = credential.client_id
            if credential.auth_kind == "oauth_client_credentials":
                form["client_secret"] = credential.secret
            else:
                if credential.username:
                    form["username"] = credential.username
                if credential.secret:
                    form["password"] = credential.secret
            if credential.scopes:
                form["scope"] = " ".join(credential.scopes)
            _bounded_form_size(form)
            post_result = await request_executor(
                origin,
                {"method": "POST", "path": endpoint_path, "form_body": form},
                target=target,
                allow_write=True,
                trusted_headers={"Accept": "application/json"},
                timeout_seconds=15,
                private_response_sink=capture,
                principal_slot=credential.lane,
            )
            request_count += 1 if isinstance(post_result.get("request"), Mapping) else 0
        if not post_result.get("ok") or latest is None:
            raise SessionCredentialContractError("session exchange request failed")
        response_identity, _response_cookie_names = _session_headers(latest)
        headers, cookie_names = _session_headers(
            latest, inherited_cookies=inherited_cookies,
        )
        acceptable_status = (
            200 <= latest.status_code < 300
            or latest.status_code in _SUCCESS_REDIRECTS
        )
        if not acceptable_status or not headers or not response_identity:
            raise SessionCredentialContractError(
                "session exchange produced no usable identity"
            )
        observation = _public_observation(
            credential,
            public_path=public_path,
            established=True,
            headers=headers,
            cookie_names=cookie_names,
            response_status=latest.status_code,
            request_count=request_count,
            reason=None,
        )
        landing = _landing_path(
            latest, origin=action_origin if credential.auth_kind == "form_login" else origin,
        )
        if landing:
            observation["landing_path"] = landing
        # Where the sign-in request went, for the verifiers' paced, bounded probe set on it
        # (scan/auth_endpoint_probe.py): the page's query routing and, for a form, where it posts,
        # which may differ from the page. The redacted public path, and only digests of the
        # query's routing pairs, never its values.
        observation.update(_sign_in_request_record(
            endpoint_path, action_path if credential.auth_kind == "form_login" else None,
        ))
        expires_at, refresh_after = _session_timing(
            latest, now=established_at,
        )
        opaque_session_ref = str(session_ref or uuid.uuid4())
        try:
            uuid.UUID(opaque_session_ref)
        except (TypeError, ValueError, AttributeError) as exc:
            raise SessionCredentialContractError(
                "session reference is invalid"
            ) from exc
        principal = credential.principal or credential.lane
        observation.update({
            "session_ref": opaque_session_ref,
            "profile_id": credential.profile_id,
            "profile_version": credential.profile_version or None,
            "principal": principal,
            "established_at": established_at.isoformat(),
            "expires_at": expires_at.isoformat(),
            "refresh_after": refresh_after.isoformat(),
            "compatible_capabilities": sorted(
                set(credential.compatible_capabilities)
            ),
        })
        evidence_digest = _session_evidence_digest(observation)
        observation["evidence_receipt_digest"] = evidence_digest
        return WorkerPrivateScanSession(
            lane=credential.lane,
            auth_kind=credential.auth_kind,
            binding_digest=credential.binding_digest,
            established=True,
            observation=observation,
            error=None,
            request_count=request_count,
            _headers=headers,
            session_ref=opaque_session_ref,
            profile_id=credential.profile_id,
            profile_version=credential.profile_version,
            principal=principal,
            established_at=established_at,
            expires_at=expires_at,
            refresh_after=refresh_after,
            compatible_capabilities=tuple(sorted(
                set(credential.compatible_capabilities)
            )),
            evidence_receipt_digest=evidence_digest,
        )
    except SessionCredentialContractError as exc:
        reason = str(exc)
        observation = _public_observation(
            credential,
            public_path=public_path,
            established=False,
            headers={},
            cookie_names=[],
            response_status=latest.status_code if latest is not None else None,
            request_count=request_count,
            reason=reason,
        )
        return WorkerPrivateScanSession(
            lane=credential.lane,
            auth_kind=credential.auth_kind,
            binding_digest=credential.binding_digest,
            established=False,
            observation=observation,
            error=reason,
            request_count=request_count,
            _headers={},
        )
