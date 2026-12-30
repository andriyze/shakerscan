"""Synchronized concurrent HTTP batch capability for race-condition, TOCTOU, and burst testing.

Every request in the batch runs through ``execute_bound_http_request`` so frozen DNS,
same-origin target scope, credential/header policy, redaction, and the HTTP archive apply
identically to single ``http.request`` calls.
"""
from __future__ import annotations

import asyncio
from collections import Counter
import time
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import parse_qsl

try:
    from agent_tools import scanner_credential_redaction_values, validate_same_origin_path
    from runtime.archive_body_masking import active_withheld_values, bounded_masked_text, mask_body_text
    from runtime.hunt_http_contract import http_request_writes, measure_http_dispatches, validate_http_request_input
    from runtime.models import TargetBinding
except ModuleNotFoundError:  # package import layout
    from api.agent_tools import scanner_credential_redaction_values, validate_same_origin_path
    from api.runtime.archive_body_masking import active_withheld_values, bounded_masked_text, mask_body_text
    from api.runtime.hunt_http_contract import http_request_writes, measure_http_dispatches, validate_http_request_input
    from api.runtime.models import TargetBinding

from .http import MAX_REDIRECT_HOPS, execute_bound_http_request

MIN_BATCH_REQUESTS = 2
MAX_BATCH_REQUESTS = 20


def expand_concurrent_batch_requests(values: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Expand ``requests`` or ``request`` + ``count`` into 2..20 validated HTTP request dicts."""
    has_list = "requests" in values and values.get("requests") is not None
    has_template = "request" in values and values.get("request") is not None
    if has_list == has_template:
        raise ValueError("http.concurrent_batch requires either 'requests' (list) or 'request' + 'count'")
    if has_list:
        raw_items = values["requests"]
        if not isinstance(raw_items, list) or not (MIN_BATCH_REQUESTS <= len(raw_items) <= MAX_BATCH_REQUESTS):
            raise ValueError(
                f"http.concurrent_batch 'requests' must contain {MIN_BATCH_REQUESTS} to {MAX_BATCH_REQUESTS} items"
            )
        expanded = [dict(item) for item in raw_items if isinstance(item, Mapping)]
        if len(expanded) != len(raw_items):
            raise ValueError("every entry in http.concurrent_batch 'requests' must be an object")
    else:
        template = values["request"]
        if not isinstance(template, Mapping):
            raise ValueError("http.concurrent_batch 'request' must be an object")
        count = values.get("count")
        if isinstance(count, bool) or not isinstance(count, int) or not (MIN_BATCH_REQUESTS <= count <= MAX_BATCH_REQUESTS):
            raise ValueError(
                f"http.concurrent_batch 'count' must be an integer between {MIN_BATCH_REQUESTS} and {MAX_BATCH_REQUESTS}"
            )
        expanded = [dict(template) for _ in range(count)]

    top_origin = values.get("origin")
    for item in expanded:
        if top_origin and "origin" not in item:
            item["origin"] = top_origin
        validate_http_request_input(item)
        validate_same_origin_path(item.get("path"))
        if item.get("form_prefetch") and item.get("form_page"):
            validate_same_origin_path(item["form_page"])
    return expanded


def batch_uses_write_method(values: Mapping[str, Any]) -> bool:
    """Return True if any request in the batch uses a state-changing HTTP method."""
    return any(http_request_writes(item) for item in expand_concurrent_batch_requests(values))


def batch_origins(values: Mapping[str, Any]) -> list[str]:
    """Return distinct non-empty origins declared on the batch or any of its request items."""
    origins: list[str] = []
    for item in expand_concurrent_batch_requests(values):
        origin = str(item.get("origin") or "").strip()
        if origin and origin not in origins:
            origins.append(origin)
    return origins


def batch_budget_requirements(values: Mapping[str, Any], *, max_redirect_hops: int = MAX_REDIRECT_HOPS) -> dict[str, int]:
    """Exact budget envelope required for one ``http.concurrent_batch`` call."""
    items = expand_concurrent_batch_requests(values)
    http_requests = sum(
        1 + (max_redirect_hops if item.get("follow_redirects") is True else 0)
        + int(item.get("form_prefetch") is True and item["method"] == "POST" and "form_body" in item)
        for item in items
    )
    writes = sum(http_request_writes(item) for item in items)
    budget = {
        "http_requests": http_requests,
        "active_actions": 1,
        "tool_wall_seconds": 30,
    }
    if writes > 0:
        budget["state_changing_requests"] = writes
    return budget


async def execute_concurrent_http_batch(
    base_url: str,
    values: Mapping[str, Any],
    *,
    target: TargetBinding,
    policy: Mapping[str, Any],
    trusted_headers: Mapping[str, Any] | None = None,
    principal_slot: str = "anonymous",
    transaction_recorder: Callable[[dict[str, Any]], None] | None = None,
    timeout_seconds: int = 15,
    cancelled: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Release 2..20 bound HTTP requests concurrently through an asyncio barrier."""
    items = expand_concurrent_batch_requests(values)
    allow_write = policy.get("allow_state_changing_http") is True
    allow_identity = policy.get("allow_identity_headers") is True
    allow_proxy_override = policy.get("allow_proxy_override_headers") is True
    allow_crafted_auth = policy.get("allow_crafted_auth_headers") is True
    direct_origins: Sequence[str] = tuple(policy.get("direct_origin_addresses") or ())
    synchronized = values.get("synchronized", True) is not False
    has_writes = any(http_request_writes(item) for item in items)
    unstarted = {"http_requests": 0, "active_actions": 0, "tool_wall_seconds": 1}
    if has_writes:
        unstarted["state_changing_requests"] = 0

    if trusted_headers:
        # Never forward one origin's managed credentials or session to a different bound service.
        expected_origin = str(values.get("origin") or base_url).strip().rstrip("/").lower()
        for item in items:
            item_origin = str(item.get("origin") or base_url).strip().rstrip("/").lower()
            if item_origin != expected_origin:
                raise ValueError(
                    "authenticated http.concurrent_batch cannot mix origins or override the session origin"
                )

    is_cancelled = cancelled or (lambda: False)
    if is_cancelled():
        return {
            "ok": False,
            "status": "cancelled",
            "execution_started": False,
            "error": "cancelled",
            "budget_consumed": unstarted,
        }
    if policy.get("active_testing") is not True or (has_writes and not allow_write):
        return {"ok": False, "status": "blocked", "execution_started": False,
                "error": "HTTP batch authority withdrawn", "budget_consumed": unstarted}

    collector = active_withheld_values()
    if collector is not None:
        # A response can echo another item's query or the shared principal's credentials.
        private = list(scanner_credential_redaction_values(trusted_headers))
        for item in items:
            query = str(item["path"]).partition("?")[2].partition("#")[0]
            private.extend(value for _, value in parse_qsl(query))
            if isinstance(item.get("query"), Mapping):
                for value in item["query"].values():
                    private.extend(value if isinstance(value, list) else [value])
        collector.bind_unreferenced(private)

    ready_count = 0
    release_gate = asyncio.Event()
    total = len(items)
    started = time.perf_counter()
    dispatched_requests = 0
    dispatched_writes: set[int] = set()

    async def run_one(index: int, item: Mapping[str, Any]) -> dict[str, Any]:
        nonlocal ready_count, dispatched_requests
        if synchronized:
            ready_count += 1
            if ready_count >= total:
                release_gate.set()
            else:
                wait_deadline = time.perf_counter() + 2.0
                while not release_gate.is_set() and time.perf_counter() < wait_deadline:
                    if is_cancelled():
                        release_gate.set()
                        raise asyncio.CancelledError()
                    try:
                        await asyncio.wait_for(release_gate.wait(), timeout=0.05)
                    except asyncio.TimeoutError:
                        continue
        if is_cancelled():
            raise asyncio.CancelledError()
        t0 = time.perf_counter()
        method = str(item.get("method") or "GET").upper()
        is_write = http_request_writes(item)
        with measure_http_dispatches(is_cancelled) as usage:
            try:
                res = await execute_bound_http_request(
                    base_url, item, target=target, allow_write=allow_write and is_write,
                    trusted_headers=trusted_headers, allow_identity_headers=allow_identity,
                    allow_proxy_override_headers=allow_proxy_override,
                    allow_crafted_auth_headers=allow_crafted_auth,
                    direct_origin_addresses=direct_origins, transaction_recorder=transaction_recorder,
                    principal_slot=principal_slot, timeout_seconds=timeout_seconds,
                )
                usage.reconcile(res, write=is_write)
            except Exception as exc:
                # One malformed item must not drop its peers' receipts or expose its contents.
                res = {"ok": False, "error": f"request_error:{type(exc).__name__}"}
            finally:
                dispatched_requests += usage.requests
                if usage.writes:
                    dispatched_writes.add(index)
        elapsed_ms = round((time.perf_counter() - t0) * 1000)
        resp = res.get("response") if isinstance(res.get("response"), Mapping) else {}
        return {
            "index": index,
            "ok": bool(res.get("ok")),
            "method": method,
            "path": str(item.get("path") or "/").partition("?")[0].partition("#")[0],
            "status": resp.get("status"),
            "elapsed_ms": elapsed_ms,
            "body_sha256": resp.get("body_sha256"),
            "body_bytes": resp.get("body_bytes"),
            "body_sample": bounded_masked_text(mask_body_text(str(resp.get("body_sample") or ""), edges=False), 512),
            **({"error": res["error"]} if res.get("error") else {}),
            **({"headers_rejected": res["headers_rejected"]} if res.get("headers_rejected") else {}),
        }

    tasks = [asyncio.create_task(run_one(i, item)) for i, item in enumerate(items)]
    was_cancelled = False
    try:
        pending = set(tasks)
        while pending:
            done, pending = await asyncio.wait(pending, timeout=0.05)
            if any(task.cancelled() for task in done) or (pending and is_cancelled()):
                was_cancelled = True
                release_gate.set()
                for task in pending:
                    task.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                break
    except asyncio.CancelledError:
        was_cancelled = True
        release_gate.set()
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise

    outcomes: list[dict[str, Any]] = []
    for task in tasks:
        if task.done() and not task.cancelled():
            exc = task.exception()
            if exc is None:
                outcomes.append(task.result())
            elif not isinstance(exc, asyncio.CancelledError):
                raise exc

    total_elapsed_ms = round((time.perf_counter() - started) * 1000)
    status_counts = Counter(
        str(entry["status"]) if entry.get("status") is not None else "error"
        for entry in outcomes
    )
    distinct_statuses = sorted(status_counts.keys())
    distinct_hashes = sorted({
        str(entry["body_sha256"])
        for entry in outcomes
        if entry.get("body_sha256")
    })
    write_successes = sum(
        1
        for entry in outcomes
        if entry["index"] in dispatched_writes
        and isinstance(entry.get("status"), int)
        and 200 <= int(entry["status"]) < 300
    )
    rate_limited_count = sum(1 for entry in outcomes if entry.get("status") == 429)
    # Heuristic signal for the AI brain (never auto-promoted to verified without proof):
    # multiple concurrent 2xx writes or mixed status/body divergence under concurrency.
    race_signal = (write_successes > 1) or (len(distinct_statuses) > 1 and rate_limited_count == 0)
    budget_consumed: dict[str, int] = {
        "http_requests": dispatched_requests,
        "active_actions": int(dispatched_requests > 0),
        "tool_wall_seconds": max(1, round(total_elapsed_ms / 1000)),
    }
    if has_writes:
        budget_consumed["state_changing_requests"] = len(dispatched_writes)
    entries = collector.entries(*(entry["body_sample"] for entry in outcomes)) if collector and outcomes else []
    return {
        "ok": not was_cancelled,
        "status": "cancelled" if was_cancelled else ("success" if all(e.get("ok") for e in outcomes) else "partial"),
        "execution_started": dispatched_requests > 0,
        **({"error": "cancelled"} if was_cancelled else {}),
        "observation": {
            "kind": "http_concurrent_batch",
            "total_requests": total,
            "completed_requests": len(outcomes),
            "synchronized": synchronized,
            "elapsed_ms": total_elapsed_ms,
            "status_counts": dict(sorted(status_counts.items())),
            "distinct_status_codes": distinct_statuses,
            "distinct_body_hashes_count": len(distinct_hashes),
            "write_2xx_count": write_successes,
            "rate_limited_429_count": rate_limited_count,
            "race_anomaly_signal": race_signal,
            "results": outcomes,
            **({"withheld_values": entries} if entries else {}),
        },
        "budget_consumed": budget_consumed,
    }
