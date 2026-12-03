"""Bounded same-origin HTTP experiments for adaptive research episodes."""

from __future__ import annotations

import asyncio
import json
import re
import time
from difflib import SequenceMatcher
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

try:
    from runtime import origin_pace
except ModuleNotFoundError:  # package import layout
    from api.runtime import origin_pace

try:
    from runtime.archive_body_masking import (
        CUT_LOOKAHEAD_CHARS, URL_BEARING_HEADERS, active_withheld_values, bounded_masked_text,
        bounded_public_url, decode_cut, is_withheld_key, mask_before_cut, mask_body_text,
        mask_known_values, mask_selected_string, mask_selected_value, mask_url_userinfo, withhold_url_userinfo,
    )
except ModuleNotFoundError:  # package import layout
    from api.runtime.archive_body_masking import (
        CUT_LOOKAHEAD_CHARS, URL_BEARING_HEADERS, active_withheld_values, bounded_masked_text,
        bounded_public_url, decode_cut, is_withheld_key, mask_before_cut, mask_body_text,
        mask_known_values, mask_selected_string, mask_selected_value, mask_url_userinfo, withhold_url_userinfo,
    )

try:
    from runtime.html_outline import html_outline, looks_like_html
except ModuleNotFoundError:  # package import layout
    from api.runtime.html_outline import html_outline, looks_like_html


HTTP_EXPERIMENT_VERSION = "http-experiment-2026-07-12.v4"
ALLOWED_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
FORBIDDEN_HEADERS = {"authorization", "cookie", "host", "proxy-authorization", "x-api-key"}
MAX_STEPS = 4
MAX_BODY_BYTES = 32_768
MAX_REQUEST_JSON_BYTES = 16_384
# What a planner is shown of a response body. It was 2,000 characters of the 32 KiB that was read:
# a planner looking for a reflected value, an error message or a link in an ordinary page saw
# its first screen and nothing else.
MAX_RESPONSE_SAMPLE = 16_000
MAX_EXTRACTS_PER_STEP = 8
MAX_VARIABLES = 20
VARIABLE_PATTERN = re.compile(r"\$\{([A-Za-z][A-Za-z0-9_]{0,63})\}")
SENSITIVE_TOKENS = {"authorization", "cookie", "secret", "token", "password", "passwd", "api_key", "apikey"}


class ExperimentContractError(ValueError):
    pass


def _contains_control_character(value: Any) -> bool:
    """Reject C0/DEL characters before values reach URL/header codecs.

    Target-derived values are allowed to flow between bounded experiment steps, so this must cover
    more than CR/LF.  In particular httpx.InvalidURL is not an HTTPError and NUL/ESC/DEL can make
    request construction raise outside the normal transport exception hierarchy.
    """
    return any(ord(character) < 0x20 or ord(character) == 0x7F for character in str(value))


def _mapping_contains_control_character(value: Any) -> bool:
    if isinstance(value, dict):
        return any(
            _contains_control_character(key) or _mapping_contains_control_character(nested)
            for key, nested in value.items()
        )
    if isinstance(value, (list, tuple)):
        return any(_mapping_contains_control_character(nested) for nested in value)
    return _contains_control_character(value)


def _origin(value: str) -> tuple[str, str, int]:
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ExperimentContractError("target_url_must_be_absolute_http")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return parsed.scheme, parsed.hostname.lower(), port


def _bounded_json_size(value: Any, *, limit: int = MAX_REQUEST_JSON_BYTES) -> None:
    try:
        encoded = json.dumps(value, separators=(",", ":"), default=str).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ExperimentContractError("request_value_not_json_serializable") from exc
    if len(encoded) > limit:
        raise ExperimentContractError("request_value_exceeds_size_limit")


def _sensitive_name(value: Any) -> bool:
    normalized = re.sub(r"[^a-z0-9_]+", "_", str(value or "").strip().lower())
    return any(token in normalized for token in SENSITIVE_TOKENS)


def _normalize_extracts(index: int, value: Any) -> list[dict[str, str]]:
    extracts = value if isinstance(value, list) else []
    if len(extracts) > MAX_EXTRACTS_PER_STEP:
        raise ExperimentContractError(f"step_{index}_too_many_extracts")
    normalized: list[dict[str, str]] = []
    for item in extracts:
        if not isinstance(item, dict):
            raise ExperimentContractError(f"step_{index}_extract_must_be_object")
        name = str(item.get("name") or "").strip()
        source = str(item.get("source") or "json").strip().lower()
        selector = str(item.get("path") if source == "json" else item.get("header") or "").strip()
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", name):
            raise ExperimentContractError(f"step_{index}_extract_name_invalid")
        if _sensitive_name(name) or _sensitive_name(selector):
            raise ExperimentContractError(f"step_{index}_extract_sensitive_value_forbidden")
        if source not in {"json", "header"}:
            raise ExperimentContractError(f"step_{index}_extract_source_not_allowed")
        if source == "json" and not selector.startswith("$."):
            raise ExperimentContractError(f"step_{index}_extract_json_path_invalid")
        if source == "header" and (not selector or selector.lower() in {"set-cookie", *FORBIDDEN_HEADERS}):
            raise ExperimentContractError(f"step_{index}_extract_header_forbidden")
        normalized.append({"name": name, "source": source, "selector": selector[:300]})
    return normalized


def _render_variables(value: Any, variables: dict[str, str]) -> Any:
    if isinstance(value, str):
        def replace(match: re.Match[str]) -> str:
            name = match.group(1)
            if name not in variables:
                raise ExperimentContractError(f"variable_not_available:{name}")
            return variables[name]
        return VARIABLE_PATTERN.sub(replace, value)
    if isinstance(value, list):
        return [_render_variables(item, variables) for item in value]
    if isinstance(value, dict):
        rendered: dict[str, Any] = {}
        for key, item in value.items():
            rendered_key = _render_variables(str(key), variables)
            if rendered_key in rendered:
                raise ExperimentContractError(f"rendered_key_ambiguous:{rendered_key}")
            rendered[rendered_key] = _render_variables(item, variables)
        return rendered
    return value


def _variable_references(value: Any) -> set[str]:
    if isinstance(value, str):
        return set(VARIABLE_PATTERN.findall(value))
    if isinstance(value, list):
        return set().union(*(_variable_references(item) for item in value)) if value else set()
    if isinstance(value, dict):
        references: set[str] = set()
        for key, item in value.items():
            references.update(_variable_references(str(key)))
            references.update(_variable_references(item))
        return references
    return set()


def _normalize_scalar_mapping(index: int, field: str, value: Any, *, max_items: int) -> dict[str, Any]:
    raw = value if isinstance(value, dict) else {}
    normalized: dict[str, Any] = {}
    for key, item in list(raw.items())[:max_items]:
        name = str(key).strip()[:120]
        if not name:
            raise ExperimentContractError(f"step_{index}_{field}_key_invalid")
        if _contains_control_character(name):
            raise ExperimentContractError(f"step_{index}_{field}_contains_control_character")
        if name in normalized:
            raise ExperimentContractError(f"step_{index}_{field}_key_ambiguous")
        if _sensitive_name(name):
            raise ExperimentContractError(f"step_{index}_{field}_sensitive_key_forbidden")
        values = item if isinstance(item, list) else [item]
        if not values or any(nested is None or isinstance(nested, (dict, list)) for nested in values):
            raise ExperimentContractError(f"step_{index}_{field}_value_must_be_scalar")
        normalized_values = [str(nested)[:1000] for nested in values]
        if any(_contains_control_character(nested) for nested in normalized_values):
            raise ExperimentContractError(f"step_{index}_{field}_contains_control_character")
        normalized[name] = normalized_values if isinstance(item, list) else normalized_values[0]
    return normalized


def _sensitive_object_key(value: Any) -> str | None:
    if isinstance(value, dict):
        for key, item in value.items():
            if _sensitive_name(key):
                return str(key)
            nested = _sensitive_object_key(item)
            if nested:
                return nested
    elif isinstance(value, list):
        for item in value:
            nested = _sensitive_object_key(item)
            if nested:
                return nested
    return None


def _json_path_get(value: Any, path: str) -> Any:
    current = value
    for token in path[2:].split("."):
        match = re.fullmatch(r"([^\[\]]+)(?:\[(\d+)\])?", token)
        if not match or not isinstance(current, dict) or match.group(1) not in current:
            raise ExperimentContractError(f"extract_path_missing:{path}")
        current = current[match.group(1)]
        if match.group(2) is not None:
            if not isinstance(current, list) or int(match.group(2)) >= len(current):
                raise ExperimentContractError(f"extract_path_missing:{path}")
            current = current[int(match.group(2))]
    if current is None or isinstance(current, (dict, list)):
        raise ExperimentContractError(f"extract_value_must_be_scalar:{path}")
    return current


def normalize_experiment(target_url: str, raw: Any) -> dict[str, Any]:
    payload = raw if isinstance(raw, dict) else {}
    steps = payload.get("steps") if isinstance(payload.get("steps"), list) else []
    if not 2 <= len(steps) <= MAX_STEPS:
        raise ExperimentContractError("experiment_requires_2_to_4_steps")
    target_origin = _origin(target_url)
    normalized_steps: list[dict[str, Any]] = []
    labels: set[str] = set()
    declared_variables: set[str] = set()
    for index, item in enumerate(steps):
        if not isinstance(item, dict):
            raise ExperimentContractError(f"step_{index}_must_be_object")
        label = str(item.get("label") or f"step_{index + 1}").strip()[:80]
        if not label or label in labels:
            raise ExperimentContractError("step_labels_must_be_unique")
        labels.add(label)
        method = str(item.get("method") or "GET").strip().upper()
        if method not in ALLOWED_METHODS:
            raise ExperimentContractError(f"step_{index}_method_not_allowed")
        path = str(item.get("path") or "").strip()
        if len(path.encode("utf-8")) > 2000:
            raise ExperimentContractError(f"step_{index}_path_exceeds_size_limit")
        parsed_path = urlparse(path)
        if not path.startswith("/") or parsed_path.scheme or parsed_path.netloc or path.startswith("//"):
            raise ExperimentContractError(f"step_{index}_path_must_be_relative")
        if _contains_control_character(path):
            raise ExperimentContractError(f"step_{index}_path_contains_control_character")
        query = _normalize_scalar_mapping(index, "query", item.get("query"), max_items=30)
        headers = item.get("headers") if isinstance(item.get("headers"), dict) else {}
        normalized_headers: dict[str, str] = {}
        normalized_header_names: set[str] = set()
        for key, value in list(headers.items())[:20]:
            name = str(key).strip()
            lower_name = name.lower()
            if not name or lower_name in FORBIDDEN_HEADERS or _sensitive_name(name):
                raise ExperimentContractError(f"step_{index}_header_forbidden:{name.lower()}")
            if lower_name in normalized_header_names:
                raise ExperimentContractError(f"step_{index}_header_ambiguous:{lower_name}")
            header_value = str(value)[:1000]
            if _contains_control_character(name) or _contains_control_character(header_value):
                raise ExperimentContractError(f"step_{index}_header_contains_control_character")
            if not name.isascii() or not header_value.isascii():
                raise ExperimentContractError(f"step_{index}_header_not_ascii")
            normalized_headers[name[:120]] = header_value
            normalized_header_names.add(lower_name)
        body = item.get("json_body")
        form_body = (
            _normalize_scalar_mapping(index, "form_body", item.get("form_body"), max_items=50)
            if isinstance(item.get("form_body"), dict)
            else None
        )
        if body is not None and form_body is not None:
            raise ExperimentContractError(f"step_{index}_multiple_body_types")
        sensitive_body_key = _sensitive_object_key(body)
        if sensitive_body_key:
            raise ExperimentContractError(f"step_{index}_json_body_sensitive_key_forbidden")
        if (body is not None or form_body is not None) and method not in {"POST", "PUT", "PATCH", "DELETE"}:
            raise ExperimentContractError(f"step_{index}_body_not_allowed_for_method")
        _bounded_json_size(query)
        _bounded_json_size(body)
        _bounded_json_size(form_body)
        extracts = _normalize_extracts(index, item.get("extract"))
        extract_names = [spec["name"] for spec in extracts]
        if len(set(extract_names)) != len(extract_names) or any(name in declared_variables for name in extract_names):
            raise ExperimentContractError(f"step_{index}_extract_name_ambiguous")
        if len(declared_variables) + len(extract_names) > MAX_VARIABLES:
            raise ExperimentContractError("experiment_variable_limit_exceeded")
        select_json: list[str] = []
        for selected in (item.get("select_json") or [])[:20]:
            selected_path = str(selected).strip()[:300]
            if not selected_path.startswith("$."):
                raise ExperimentContractError(f"step_{index}_selected_json_path_invalid")
            if _sensitive_name(selected_path):
                raise ExperimentContractError(f"step_{index}_selected_json_sensitive_value_forbidden")
            select_json.append(selected_path)
        select_headers: list[str] = []
        for selected in (item.get("select_headers") or [])[:20]:
            selected_name = str(selected).strip().lower()[:120]
            if (
                not selected_name
                or selected_name in {"set-cookie", *FORBIDDEN_HEADERS}
                or _sensitive_name(selected_name)
            ):
                raise ExperimentContractError(f"step_{index}_selected_header_forbidden")
            select_headers.append(selected_name)
        role = str(item.get("role") or ("control" if index == 0 else "mutation")).strip().lower()
        if role not in {"control", "mutation", "verify"}:
            raise ExperimentContractError(f"step_{index}_role_not_allowed")
        if index == 0 and role != "control":
            raise ExperimentContractError("first_step_must_be_control")
        if index > 0 and role == "control":
            raise ExperimentContractError(f"step_{index}_additional_control_not_allowed")
        compare_to = str(item.get("compare_to") or normalized_steps[0]["label"] if normalized_steps else "").strip()
        if index and compare_to not in labels:
            raise ExperimentContractError(f"step_{index}_compare_to_must_reference_prior_step")
        url = urljoin(target_url, path)
        if _origin(url) != target_origin:
            raise ExperimentContractError(f"step_{index}_resolved_outside_target_origin")
        references = set().union(
            _variable_references(path),
            _variable_references(query),
            _variable_references(normalized_headers),
            _variable_references(body),
            _variable_references(form_body),
        )
        missing = sorted(references - declared_variables)
        if missing:
            raise ExperimentContractError(f"step_{index}_variable_not_declared:{missing[0]}")
        normalized_steps.append({
            "label": label,
            "method": method,
            "path": path,
            "query": query,
            "headers": normalized_headers,
            "json_body": body,
            "form_body": form_body,
            "extract": extracts,
            "select_json": select_json,
            "select_headers": select_headers,
            "role": role,
            "compare_to": compare_to,
            "url": url,
        })
        declared_variables.update(extract_names)
    timeout_seconds = max(1, min(int(payload.get("timeout_seconds") or 10), 15))
    return {
        "version": HTTP_EXPERIMENT_VERSION,
        "target_url": target_url,
        "objective": str(payload.get("objective") or "").strip()[:1000],
        "expected_signal": str(payload.get("expected_signal") or "").strip()[:1000],
        "falsifier": str(payload.get("falsifier") or "").strip()[:1000],
        "timeout_seconds": timeout_seconds,
        "steps": normalized_steps,
    }


def _masked_body(value: str, *, window: bool = False, edges: bool = True) -> str:
    """The masked-archive body masking over the whole bounded body (N56: SQL dump rows, markup
    pairs, table cells, assignments, provider formats). Inside a Hunt worker withheld values
    become ``[withheld:n]`` references, and every echo of a value the request sent is withheld.
    ``window``: the body may start anywhere in a resource (a ranged response), or opens like
    JSON but is not, so the text passes run over it whatever its first character."""
    text = mask_body_text(value, window=window, edges=edges)
    # A bare bearer credential in prose, which no assignment names. A reference is kept.
    return re.sub(r"(?i)(bearer\s+)(?!\[withheld:)[a-z0-9._~+/=-]+", r"\1<redacted>", text)


_CONTENT_RANGE_RE = re.compile(r"\s*bytes\s+(\d+)-(\d+)/(\d+|\*)\s*$", re.I)


def _partial_range(response: httpx.Response, body_bytes: int) -> str | None:
    """The byte range a response holds when it may be part of a resource, else ``None``: any
    response that names a range (a 206, or a 200 or a 416 with ``Content-Range``: a proxy or a
    server may answer a Range either way) unless the range is the whole resource and the body is
    that long. A 206 is always one: only a Range is answered with it."""
    content_range = str(response.headers.get("content-range") or "")
    if response.status_code != 206 and not content_range:
        return None
    if response.status_code == 206:
        return _range_label(content_range)  # only a Range is answered with a 206
    match = _CONTENT_RANGE_RE.match(content_range)
    if match and match.group(3) != "*":
        first, last, total = (int(match.group(index)) for index in (1, 2, 3))
        if first == 0 and last + 1 == total and body_bytes == total:
            return None
    return _range_label(content_range)


def _range_label(content_range: str) -> str:
    match = _CONTENT_RANGE_RE.match(content_range)
    return f"bytes {match.group(1)}-{match.group(2)}" if match else "a byte range"


# A lookahead waits at most this long for bytes past the ceiling: a stream that pauses there (a
# long poll, server-sent events, a tarpit) costs the request no more than this.
LOOKAHEAD_WAIT_SECONDS = 0.5


async def read_capped_body(response: httpx.Response) -> tuple[bytes, bytes, bool]:
    """A streamed body up to one byte past ``MAX_BODY_BYTES``, what follows it up to
    ``CUT_LOOKAHEAD_CHARS`` bytes (read only to mask the body where it is cut, within
    ``LOOKAHEAD_WAIT_SECONDS``), and whether the stream ended within what was read. A pause or an
    error past the ceiling ends the lookahead, not the request; the masking then withholds what
    the cut may have split (``mask_before_cut``, ``after_complete``)."""
    body = bytearray()
    lookahead = bytearray()
    ended = True
    chunks = response.aiter_bytes().__aiter__()
    async for chunk in chunks:
        room = MAX_BODY_BYTES + 1 - len(body)
        body.extend(chunk[:room])
        lookahead.extend(chunk[room:][:CUT_LOOKAHEAD_CHARS])
        if len(body) > MAX_BODY_BYTES:
            ended = False
            break
    if not ended and len(lookahead) < CUT_LOOKAHEAD_CHARS:
        try:
            async with asyncio.timeout(LOOKAHEAD_WAIT_SECONDS):
                ended = True
                async for chunk in chunks:
                    lookahead.extend(chunk[:CUT_LOOKAHEAD_CHARS - len(lookahead)])
                    if len(lookahead) >= CUT_LOOKAHEAD_CHARS:
                        ended = False
                        break
        except (TimeoutError, httpx.HTTPError):
            ended = False
    return bytes(body), bytes(lookahead), ended


def _hunt_selected_value(value: Any) -> Any:
    """A selected value inside a Hunt: withheld parts are references. One the collector cannot
    reference (over its size or count limit) is ``***``; it carries its keyed digest, so two
    different values still compare different."""
    masked = mask_selected_value(withhold_url_userinfo(value))
    if isinstance(masked, str) and isinstance(value, str) and "***" in masked:
        return f"{masked} (withheld {_body_digest(value.encode('utf-8'))})"
    return masked


def _compared_value(value: Any) -> Any:
    """A selected value outside a Hunt: as it is, or, where the masking would withhold anything
    in it, ``***`` and its keyed digest, so two different secrets still compare different."""
    if isinstance(value, str):
        if mask_selected_string(value) == value:
            return value
        return f"*** (withheld {_body_digest(value.encode('utf-8'))})"
    if isinstance(value, dict):
        return {
            key: (f"*** (withheld {_body_digest(json.dumps(item, ensure_ascii=False, sort_keys=True).encode('utf-8'))})"
                  if is_withheld_key(str(key)) and item not in (None, "", [], {})
                  else _compared_value(item))
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_compared_value(item) for item in value]
    return value


def _body_digest(data: bytes) -> str:
    """The public digest of a response body or an extracted value: installation-keyed and
    memory-hard (``keyed_response_digest``), never a plain SHA-256, which would be an offline
    guessing oracle for any secret in it, recognised by the masking or not."""
    try:
        from capabilities.secret_material import keyed_response_digest
    except ModuleNotFoundError:  # package import layout
        from api.capabilities.secret_material import keyed_response_digest
    return keyed_response_digest(data)


def _semantically_populated(value: Any) -> bool:
    """Return whether decoded content carries at least one concrete value.

    Empty JSON containers and nulls are shells, regardless of their serialized byte
    length. Scalars such as ``0`` and ``False`` are real values and must not be
    discarded merely because they are falsey in Python.
    """
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, dict):
        return any(_semantically_populated(item) for item in value.values())
    if isinstance(value, (list, tuple, set)):
        return any(_semantically_populated(item) for item in value)
    return True


def response_summary(
    response: httpx.Response,
    body: bytes,
    *,
    selected_json_paths: list[str] | None = None,
    selected_headers: list[str] | None = None,
    elapsed_ms: int | None = None,
    lookahead: bytes = b"",
    lookahead_complete: bool | None = None,
    body_truncated: bool = False,
) -> dict[str, Any]:
    """``body`` may run past ``MAX_BODY_BYTES``; ``lookahead`` is what followed it when a reader
    cut it. Both are read only to mask the bounded text where it is cut, and never shown.
    ``lookahead_complete``: what was read runs to the end of the response (``None``: it does when
    it is shorter than the lookahead). ``body_truncated``: the reader cut ``body`` (at its ceiling,
    or a deadline cut it short)."""
    truncated = len(body) > MAX_BODY_BYTES
    bounded = body[:MAX_BODY_BYTES]
    after = (body[MAX_BODY_BYTES:] + bytes(lookahead or b""))[:CUT_LOOKAHEAD_CHARS]
    text, after_text = decode_cut(bounded, after, response.encoding or "utf-8")
    parsed_json: Any = None
    try:
        parsed_json = json.loads(text)
    except (TypeError, ValueError):
        pass
    json_keys = sorted(str(key)[:120] for key in parsed_json.keys())[:100] if isinstance(parsed_json, dict) else []
    selected_json: dict[str, Any] = {}
    # A selected value is masked by its shape too (a bare JWT, a bearer credential, a
    # credential-shaped token), not only by its name. Inside a Hunt a withheld value is a
    # reference, as in the body sample. Elsewhere selected values are compared (a changed
    # password must still read as a change): a withheld one shows as its keyed digest.
    in_hunt = active_withheld_values() is not None
    for path in selected_json_paths or []:
        try:
            value = _json_path_get(parsed_json, path)
            selected_json[path] = _hunt_selected_value(value) if in_hunt else _compared_value(value)
        except ExperimentContractError:
            selected_json[path] = None
    # A URL-bearing header's secret parameters are withheld (inside a Hunt) before it is cut; any
    # other header's URL userinfo password too (``X-Cache-Backend: redis://:pw@h``), in a Hunt.
    selected_response_headers = {
        name: (
            bounded_public_url(str(response.headers.get(name) or ""), 1000)
            if str(name).lower() in URL_BEARING_HEADERS
            else (mask_url_userinfo(str(response.headers.get(name) or "")) if in_hunt
                  else str(response.headers.get(name) or ""))[:1000]
        )
        for name in selected_headers or []
    }
    # A ranged response starting past byte 0 is a window cut at any offset; a body that opens like
    # JSON but does not parse is not (only) JSON. A range from byte 0 that parses is whole JSON.
    range_start = re.match(r"\s*bytes\s+(\d+)-", str(response.headers.get("content-range") or ""), re.I)
    window = (
        bool(range_start and int(range_start.group(1)) > 0)
        or (parsed_json is None and text.lstrip()[:1] in ("{", "["))
    )
    partial = _partial_range(response, len(body))
    if partial is not None:
        # The request chose where the server cuts: a label just before the window, or a closing
        # quote just after it, is outside what the masking can read, and the value between shows
        # as plain text. artifact.inspect reads a window with what surrounds it.
        body_sample = (
            f"[ranged body withheld: {partial} answers a byte range, and the masking cannot read "
            "what lies outside it; artifact.inspect reads a window (offset, max_bytes) with its "
            "surroundings]"
        )
    else:
        rest = len(body) - MAX_BODY_BYTES + len(lookahead or b"")
        complete = not (truncated or body_truncated) or (
            rest < CUT_LOOKAHEAD_CHARS if lookahead_complete is None else lookahead_complete)
        masked_text = mask_before_cut(text, after_text, lambda value: _masked_body(value, window=window),
                                      after_complete=complete)
        body_sample = bounded_masked_text(masked_text, MAX_RESPONSE_SAMPLE)
    summary = {
        "status": response.status_code,
        "content_type": str(response.headers.get("content-type") or "")[:200],
        "content_length": len(bounded),
        "content_length_header": int(response.headers["content-length"]) if str(response.headers.get("content-length") or "").isdigit() else None,
        "bytes_observed": len(body),
        # Keyed whether or not anything was withheld (see ``_body_digest``); the name is kept for
        # the readers that compare it.
        "body_sha256": _body_digest(bounded),
        "body_digest_scope": "prefix" if truncated else "complete",
        "body_sample": body_sample,
        "json_type": type(parsed_json).__name__ if parsed_json is not None else None,
        "json_keys": json_keys,
        "content_semantically_populated": (
            _semantically_populated(parsed_json)
            if parsed_json is not None
            else bool(text.strip())
        ),
        "truncated": truncated,
        "location": bounded_public_url(str(response.headers.get("location") or ""), 500) or None,
        "elapsed_ms": elapsed_ms,
        "selected_json": selected_json,
        "selected_headers": selected_response_headers,
    }
    if in_hunt and partial is None and looks_like_html(summary["content_type"], text):
        # The page as the planner needs it: a sample cut from byte 0 is often all CSS. Built from
        # the page as the body sample's masking left it (``masked_text``): a value withheld there
        # by its context (a password field, an ``id="api_key"`` element, a password column) loses
        # that context when tags are stripped, so it must already be withheld. No derived view
        # shows what the body sample withholds.
        # Every outline string is cut from the page as masked whole (edges included), so a
        # known value's fragment at a string's start or end is no cut value: a field named
        # ``password`` was withheld as the head of a found ``password...`` secret, and the saved
        # login's sign-in request posted the marker as the field name (401).
        outline = html_outline(
            masked_text, _response_url(response),
            mask_text=lambda value: _masked_body(value, edges=False), bound_text=bounded_masked_text,
            mask_url=lambda value, limit: bounded_public_url(mask_known_values(value, edges=False), limit),
            mask_field_value=_masked_field_value,
        )
        if outline:
            summary["html"] = outline
    withheld = active_withheld_values()
    if withheld is not None and isinstance(summary["body_sample"], str):
        # A value the page outline withheld by its field's name (a hidden ``csrf_token``) is
        # withheld in the body sample too, under the same reference: the sample is long enough to
        # reach the forms of a page, and no view may show what another withholds.
        for value, number in sorted(withheld._numbers.items(), key=lambda item: -len(item[0])):
            if len(value) >= 6 and value in summary["body_sample"]:
                summary["body_sample"] = summary["body_sample"].replace(value, f"[withheld:{number}]")
        body_sample = summary["body_sample"]
    if withheld is not None:
        # Every marker the summary shows has its entry: the body sample's, the URL fields', the
        # selected values' and the page outline's.
        entries = withheld.entries(
            body_sample, summary["location"], json.dumps(selected_response_headers, ensure_ascii=False),
            json.dumps(selected_json, ensure_ascii=False, default=str),
            json.dumps(summary.get("html") or {}, ensure_ascii=False, default=str))
        if entries:
            summary["withheld_values"] = entries
    return summary


def _masked_field_value(name: str, value: str) -> Any:
    """A hidden form field's value, masked by its name and by its shape (a CSRF token named
    ``csrf_token`` is withheld as a reference the planner can bind, never shown)."""
    masked = _hunt_selected_value({name: value})
    return masked.get(name) if isinstance(masked, dict) else masked


def _response_url(response: Any) -> str:
    try:
        return str(response.url or "")
    except Exception:  # noqa: BLE001 - a response built without its request has no URL
        return ""


def compare_summaries(control: dict[str, Any], candidate: dict[str, Any]) -> dict[str, Any]:
    if not control or not candidate:
        return {
            "comparable": False,
            "status_changed": None,
            "status_delta": [control.get("status") if control else None, candidate.get("status") if candidate else None],
            "length_delta": None,
            "body_changed": None,
            "body_similarity": None,
            "json_keys_added": [],
            "json_keys_removed": [],
            "selected_json_changed": {},
            "selected_headers_changed": {},
            "timing_delta_ms": None,
        }
    control_keys = set(control.get("json_keys") or [])
    candidate_keys = set(candidate.get("json_keys") or [])
    left = str(control.get("body_sample") or "")
    right = str(candidate.get("body_sample") or "")
    return {
        "comparable": True,
        "status_changed": control.get("status") != candidate.get("status"),
        "status_delta": [control.get("status"), candidate.get("status")],
        "length_delta": int(candidate.get("content_length") or 0) - int(control.get("content_length") or 0),
        "body_changed": control.get("body_sha256") != candidate.get("body_sha256"),
        "body_similarity": round(SequenceMatcher(None, left, right).ratio(), 4),
        "json_keys_added": sorted(candidate_keys - control_keys)[:100],
        "json_keys_removed": sorted(control_keys - candidate_keys)[:100],
        "selected_json_changed": {
            key: [control.get("selected_json", {}).get(key), candidate.get("selected_json", {}).get(key)]
            for key in sorted(set(control.get("selected_json") or {}) | set(candidate.get("selected_json") or {}))
            if control.get("selected_json", {}).get(key) != candidate.get("selected_json", {}).get(key)
        },
        "selected_headers_changed": {
            key: [control.get("selected_headers", {}).get(key), candidate.get("selected_headers", {}).get(key)]
            for key in sorted(set(control.get("selected_headers") or {}) | set(candidate.get("selected_headers") or {}))
            if control.get("selected_headers", {}).get(key) != candidate.get("selected_headers", {}).get(key)
        },
        "timing_delta_ms": int(candidate.get("elapsed_ms") or 0) - int(control.get("elapsed_ms") or 0),
    }


# --------------------------------------------------------------------------------------
# Bounded same-origin redirect following (Deep Hunt http_request follow_redirects).
# Pure helpers so hop validation, method rewrite, and the hop cap stay host-testable;
# the pinned-address executor wiring lives in api.py.
# --------------------------------------------------------------------------------------

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
MAX_REDIRECT_HOPS = 3


def _same_origin_parts(value: Any) -> tuple[str, str, int] | None:
    """Strict origin tuple (scheme, lowercase host, effective port) or None if unusable.

    Default ports normalize to the scheme default (80/443), so ``https://a.test/`` and
    ``https://a.test:443/`` compare equal while any explicit port change compares unequal.
    """
    try:
        parsed = urlparse(str(value or ""))
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return None
        port = parsed.port  # raises ValueError on a malformed authority such as host:bad
        if port is None:
            port = 443 if parsed.scheme == "https" else 80
        return parsed.scheme, parsed.hostname.lower().rstrip("."), port
    except (ValueError, UnicodeError):
        return None


def validate_next_hop(current_url: str, location: Any) -> str | None:
    """Resolve one redirect Location against the current URL under STRICT same-origin.

    Scheme, host, AND port must all match (another port on the same host is a different
    origin and is rejected). Returns the absolute next-hop URL, or None when the hop is
    cross-origin, malformed, non-HTTP(S), or contains control characters.
    """
    if not isinstance(location, str):
        return None
    text = location.strip()
    if not text or _contains_control_character(text):
        return None
    current = _same_origin_parts(current_url)
    if current is None:
        return None
    try:
        joined = urljoin(str(current_url), text)
    except (ValueError, UnicodeError):
        return None
    target = _same_origin_parts(joined)
    if target is None or target != current:
        return None
    if not (urlparse(joined).path or "").startswith("/"):
        return None
    return joined


def rewrite_method_for_redirect(method: str, status: int) -> str:
    """301/302/303 rewrite the next hop to GET (request body dropped); 307/308 repeat."""
    try:
        code = int(status)
    except (TypeError, ValueError):
        return str(method or "GET").strip().upper()
    if code in (301, 302, 303):
        return "GET"
    return str(method or "GET").strip().upper()


async def execute_experiment(target_url: str, raw: Any, *, transport: httpx.AsyncBaseTransport | None = None) -> dict[str, Any]:
    experiment = normalize_experiment(target_url, raw)
    observations: list[dict[str, Any]] = []
    variables: dict[str, str] = {}
    attempted_requests = 0
    timeout = httpx.Timeout(experiment["timeout_seconds"])
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, trust_env=False, transport=transport) as client:
        for step in experiment["steps"]:
            request_view: dict[str, Any] = {
                "method": step["method"],
                "path": step["path"],
                "query_keys": sorted(step["query"]),
                "body_kind": "json" if step["json_body"] is not None else "form" if step["form_body"] is not None else None,
            }
            summary: dict[str, Any] | None = None
            try:
                rendered_path = _render_variables(step["path"], variables)
                rendered_url = urljoin(target_url, rendered_path)
                if not str(rendered_path).startswith("/") or str(rendered_path).startswith("//") or _origin(rendered_url) != _origin(target_url):
                    raise ExperimentContractError("rendered_path_outside_target_origin")
                rendered_query = _render_variables(step["query"], variables)
                rendered_headers = _render_variables(step["headers"], variables)
                rendered_json = _render_variables(step["json_body"], variables)
                rendered_form = _render_variables(step["form_body"], variables)
                if len(str(rendered_path).encode("utf-8")) > 4000:
                    raise ExperimentContractError("rendered_path_exceeds_size_limit")
                if _contains_control_character(rendered_path):
                    raise ExperimentContractError("rendered_path_contains_control_character")
                _bounded_json_size(rendered_query)
                _bounded_json_size(rendered_json)
                _bounded_json_size(rendered_form)
                rendered_header_names: set[str] = set()
                for name, value in rendered_headers.items():
                    lower_name = str(name).strip().lower()
                    if (
                        not lower_name
                        or lower_name in FORBIDDEN_HEADERS
                        or _sensitive_name(lower_name)
                        or lower_name in rendered_header_names
                        or len(str(name).encode("utf-8")) > 120
                        or _contains_control_character(name)
                        or not str(name).isascii()
                    ):
                        raise ExperimentContractError(f"rendered_header_forbidden:{lower_name}")
                    if (
                        len(str(value).encode("utf-8")) > 1000
                        or _contains_control_character(value)
                        or not str(value).isascii()
                    ):
                        raise ExperimentContractError(f"rendered_header_invalid:{name}")
                    rendered_header_names.add(lower_name)
                for field_name, rendered_value in (
                    ("query", rendered_query),
                    ("json_body", rendered_json),
                    ("form_body", rendered_form),
                ):
                    if _sensitive_object_key(rendered_value):
                        raise ExperimentContractError(f"rendered_{field_name}_sensitive_key_forbidden")
                if _mapping_contains_control_character(rendered_query):
                    raise ExperimentContractError("rendered_query_contains_control_character")
                request_view = {
                    "method": step["method"],
                    # The path as written: an extracted value rendered into it (a token, an id
                    # taken from a response) is shown by its ``${name}``, never its value.
                    "path": step["path"],
                    "query_keys": sorted(rendered_query),
                    "body_kind": "json" if rendered_json is not None else "form" if rendered_form is not None else None,
                }
                started = time.perf_counter()
                request = client.build_request(
                    step["method"],
                    rendered_url,
                    params=rendered_query,
                    headers=rendered_headers,
                    json=rendered_json if rendered_json is not None else None,
                    data=rendered_form if rendered_form is not None else None,
                )
                attempted_requests += 1
                await origin_pace.take(str(request.url))  # the Hunt's aggregate rate at this origin
                response = await client.send(request, stream=True)
                try:
                    body, lookahead, ended = await read_capped_body(response)
                finally:
                    await response.aclose()
                elapsed_ms = round((time.perf_counter() - started) * 1000)
                summary = response_summary(
                    response,
                    body,
                    lookahead=lookahead,
                    lookahead_complete=ended,
                    selected_json_paths=step["select_json"],
                    selected_headers=step["select_headers"],
                    elapsed_ms=elapsed_ms,
                )
                parsed_json: Any = None
                try:
                    parsed_json = json.loads(body[:MAX_BODY_BYTES].decode(response.encoding or "utf-8", errors="replace"))
                except (TypeError, ValueError):
                    pass
                extracted: dict[str, str] = {}
                for spec in step["extract"]:
                    value = (
                        _json_path_get(parsed_json, spec["selector"])
                        if spec["source"] == "json"
                        else response.headers.get(spec["selector"])
                    )
                    if value is None:
                        raise ExperimentContractError(f"extract_value_missing:{spec['name']}")
                    rendered_value = str(value)[:1000]
                    if _contains_control_character(rendered_value):
                        raise ExperimentContractError(f"extract_value_contains_control_character:{spec['name']}")
                    extracted[spec["name"]] = rendered_value
                variables.update(extracted)
                observations.append({
                    "label": step["label"],
                    "role": step["role"],
                    "compare_to": step["compare_to"],
                    "request": request_view,
                    "response": summary,
                    "extracted": {
                        name: {
                            # Keyed: a plain digest of an extracted token is an offline
                            # guessing oracle for it.
                            "sha256": _body_digest(value.encode("utf-8")),
                            "length": len(value),
                        }
                        for name, value in extracted.items()
                    },
                    "error": None,
                })
            except (httpx.InvalidURL, httpx.HTTPError, ExperimentContractError, UnicodeError, ValueError) as exc:
                observations.append({
                    "label": step["label"],
                    "role": step["role"],
                    "compare_to": step["compare_to"],
                    "request": request_view,
                    "response": summary,
                    "extracted": {},
                    "error": str(exc) if isinstance(exc, ExperimentContractError) else type(exc).__name__,
                })
    by_label = {item["label"]: item for item in observations}
    comparisons = []
    for item in observations[1:]:
        control_item = by_label.get(item.get("compare_to")) or observations[0]
        comparison = compare_summaries(
            {} if control_item.get("error") else control_item.get("response") or {},
            {} if item.get("error") else item.get("response") or {},
        )
        comparisons.append({
            "control": control_item["label"],
            "candidate": item["label"],
            "candidate_role": item["role"],
            "side_effect_check": item["role"] == "verify",
            "control_error": control_item.get("error"),
            "candidate_error": item.get("error"),
            **comparison,
        })
    return {
        "version": HTTP_EXPERIMENT_VERSION,
        "objective": experiment["objective"],
        "expected_signal": experiment["expected_signal"],
        "falsifier": experiment["falsifier"],
        "request_count": attempted_requests,
        "step_count": len(observations),
        "observations": observations,
        "comparisons": comparisons,
        "variable_names": sorted(variables),
        "finding_created": False,
        "proof_state": "unverified_experiment_signal",
    }
