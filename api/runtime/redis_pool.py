"""Shared process-local Redis connection pools.

Previously ``get_redis()`` called ``redis.from_url(...)`` on every invocation, allocating a new
``ConnectionPool`` and opening a fresh TCP socket + AUTH handshake per call. This module caches
one thread-safe ``redis.Redis`` client per connection configuration and reuses its underlying pool
across calls in the same process.

If a caller or test monkeypatches ``redis_module.from_url``, the cache is bypassed automatically
so unit-test doubles continue to work without special hooks.
"""
from __future__ import annotations

import os
import threading
from typing import Any

import redis

_DEFAULT_FROM_URL = redis.from_url
_LOCK = threading.Lock()
_CLIENTS: dict[tuple[Any, ...], Any] = {}


def _default_max_connections() -> int:
    raw = str(os.environ.get("SHAKERSCAN_REDIS_MAX_CONNECTIONS") or "").strip()
    if raw.isdigit() and int(raw) > 0:
        return int(raw)
    return 32


def get_pooled_redis(
    url: str,
    *,
    decode_responses: bool = False,
    socket_timeout: float | None = None,
    socket_connect_timeout: float | None = None,
    max_connections: int | None = None,
    health_check_interval: int = 30,
    redis_module: Any = redis,
) -> Any:
    """Return a cached pooled Redis client for ``url`` and socket options."""
    from_url = getattr(redis_module, "from_url", _DEFAULT_FROM_URL)
    kwargs: dict[str, Any] = {}
    if decode_responses:
        kwargs["decode_responses"] = True
    if socket_timeout is not None:
        kwargs["socket_timeout"] = socket_timeout
    if socket_connect_timeout is not None:
        kwargs["socket_connect_timeout"] = socket_connect_timeout

    if from_url is not _DEFAULT_FROM_URL:
        return from_url(url, **kwargs)

    pool_limit = max_connections if max_connections is not None else _default_max_connections()
    key = (
        str(url),
        bool(decode_responses),
        socket_timeout,
        socket_connect_timeout,
        int(pool_limit),
        int(health_check_interval),
    )
    with _LOCK:
        client = _CLIENTS.get(key)
        if client is not None:
            return client
        pool = redis.BlockingConnectionPool.from_url(
            url,
            max_connections=pool_limit,
            timeout=1.0,
            health_check_interval=health_check_interval,
            **kwargs,
        )
        client = redis.Redis(connection_pool=pool)
        _CLIENTS[key] = client
        return client


def clear_redis_pools() -> None:
    """Close and forget all cached Redis pools (tests / shutdown)."""
    with _LOCK:
        clients = list(_CLIENTS.values())
        _CLIENTS.clear()
    for client in clients:
        try:
            pool = getattr(client, "connection_pool", None)
            if pool is not None:
                pool.disconnect()
        except Exception:  # noqa: BLE001 - best-effort cleanup
            pass


__all__ = ["clear_redis_pools", "get_pooled_redis"]
