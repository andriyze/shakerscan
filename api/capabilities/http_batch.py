"""Target-pinned batched, differential, and concurrent-burst HTTP replay helper.

Built directly on ``execute_bound_http_request`` so every request in a batch
inherits frozen DNS pinning, destination validation, secret redaction, and
optional per-principal credential injection while returning a compact diff
table (cutting multi-principal BOLA/BFLA, fuzzing, and race-condition checks
from up to 20 LLM turns down to 1).
"""
from __future__ import annotations

import asyncio
from typing import Any, Callable, Mapping, Sequence

try:
    from capabilities.http import execute_bound_http_request
except ModuleNotFoundError:  # package import layout
    from .http import execute_bound_http_request

MAX_BATCH_REQUESTS = 20
MAX_BATCH_MARKERS = 10
READ_ONLY_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
ALLOWED_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})


class HttpBatchInputError(ValueError):
    """Raised when a batch HTTP replay specification violates bounds or policy."""


async def execute_http_batch(
    base_url: str,
    requests_spec: Sequence[Mapping[str, Any]],
    *,
    target: Any,
    allow_state_changing: bool = False,
    concurrent: bool = False,
    markers: Sequence[str] = (),
    principal_headers_map: Mapping[str, Mapping[str, str]] | None = None,
    principal_cookies_map: Mapping[str, Mapping[str, str]] | None = None,
    timeout_seconds: int = 15,
    executor: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Execute up to 20 target-bound requests sequentially or concurrently and diff results."""
    if not isinstance(requests_spec, Sequence) or not requests_spec:
        raise HttpBatchInputError("requests must be a non-empty list")
    if len(requests_spec) > MAX_BATCH_REQUESTS:
        raise HttpBatchInputError(f"requests exceeds maximum batch size of {MAX_BATCH_REQUESTS}")

    clean_markers = [
        str(m) for m in (markers or ())[:MAX_BATCH_MARKERS] if isinstance(m, str) and m
    ]
    validated_items: list[tuple[str, str, dict[str, Any]]] = []
    for idx, item in enumerate(requests_spec):
        if not isinstance(item, Mapping):
            raise HttpBatchInputError(f"request[{idx}] must be an object")
        method = str(item.get("method") or "GET").strip().upper()
        if method not in ALLOWED_METHODS:
            raise HttpBatchInputError(f"request[{idx}] has unsupported method '{method}'")
        if method not in READ_ONLY_METHODS and not allow_state_changing:
            raise HttpBatchInputError(
                f"request[{idx}] method '{method}' requires allow_state_changing_http authority"
            )
        path = str(item.get("path") or "/").strip()
        if not path.startswith("/"):
            raise HttpBatchInputError(f"request[{idx}] path must start with '/'")
        principal = str(item.get("as_principal") or "anonymous").strip().lower()
        label = str(item.get("label") or f"req-{idx + 1}")[:80]
        args = {
            "method": method,
            "path": path,
            **({k: item[k] for k in ("query", "headers", "json_body", "form_body", "raw_body", "content_type", "follow_redirects", "origin") if k in item}),
        }
        validated_items.append((label, principal, args))

    send = executor or execute_bound_http_request
    headers_by_principal = principal_headers_map or {}
    cookies_by_principal = principal_cookies_map or {}

    async def _run_item(label: str, principal: str, args: dict[str, Any]) -> dict[str, Any]:
        resp = await send(
            base_url,
            args,
            target=target,
            trusted_headers=dict(headers_by_principal.get(principal) or {}),
            cookies=dict(cookies_by_principal.get(principal) or {}),
            principal_slot=principal,
            timeout_seconds=timeout_seconds,
        )
        response_obj = resp.get("response") if isinstance(resp, Mapping) else {}
        if not isinstance(response_obj, Mapping):
            response_obj = {}
        body_sample = str(response_obj.get("body_sample") or "")
        matched = [m for m in clean_markers if m in body_sample]
        resp_headers = response_obj.get("headers") if isinstance(response_obj.get("headers"), Mapping) else {}
        location = resp_headers.get("location") or resp_headers.get("Location")
        return {
            "label": label,
            "method": args["method"],
            "path": args["path"],
            "principal": principal,
            "ok": bool(resp.get("ok")) if isinstance(resp, Mapping) else False,
            "status": response_obj.get("status"),
            "body_bytes": response_obj.get("body_bytes"),
            "body_sha256": response_obj.get("body_sha256"),
            "location": str(location)[:200] if location else None,
            "matched_markers": matched,
            "error": resp.get("error") if isinstance(resp, Mapping) else None,
        }

    if concurrent and len(validated_items) > 1:
        entries = list(await asyncio.gather(*(_run_item(l, p, a) for l, p, a in validated_items)))
    else:
        entries = [await _run_item(l, p, a) for l, p, a in validated_items]

    baseline_status = entries[0].get("status")
    baseline_hash = entries[0].get("body_sha256")
    for entry in entries:
        entry["differs_from_first"] = (
            entry.get("status") != baseline_status
            or entry.get("body_sha256") != baseline_hash
        )

    unique_statuses = sorted({int(e["status"]) for e in entries if isinstance(e.get("status"), int)})
    unique_hashes = sorted({str(e["body_sha256"]) for e in entries if e.get("body_sha256")})
    return {
        "ok": True,
        "concurrent": bool(concurrent),
        "total_requests": len(entries),
        "unique_status_codes": unique_statuses,
        "unique_body_hashes": unique_hashes,
        "any_diff_from_first": any(e["differs_from_first"] for e in entries),
        "entries": entries,
    }
