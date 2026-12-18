"""Request-scoped tenant identity for managed / Enterprise multi-tenant deployments.

Standalone open-source deployments keep ``SHAKERSCAN_TRUST_TENANT_HEADER`` off (the default):
incoming ``X-ShakerScan-Internal-Tenant`` headers are stripped and ignored, every request runs in
the ``default`` tenant, and no extra database role switch runs on connection acquire.

When ``SHAKERSCAN_TRUST_TENANT_HEADER=true`` (set by Enterprise deployments where the engine is
only reachable behind the authenticating gateway), ``TenantContextMiddleware`` validates
``X-ShakerScan-Internal-Tenant`` and binds a request-scoped ``ContextVar``. The ``asyncpg`` pool's
``setup`` hook then activates the non-superuser ``shakerscan_tenant_app`` role and sets
``shakerscan.tenant_id`` so PostgreSQL Row-Level Security enforces hard tenant isolation across
every query automatically. ``asyncpg`` runs ``RESET ALL`` when releasing the connection back to
the pool, clearing both role and tenant setting cleanly.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
import json
import os
import re
import sys
import types
from typing import Any, Iterator
import weakref

DEFAULT_TENANT = "default"
TRUST_ENV = "SHAKERSCAN_TRUST_TENANT_HEADER"
TENANT_HEADER = b"x-shakerscan-internal-tenant"
SCOPE_KEY = "shakerscan.tenant_id"
TENANT_ID_RE = re.compile(r"^(?:default|(?:tnt|prj)_[0-9a-f]{16})$")

# Shared across both import layouts (``tenant_context`` in container vs ``api.tenant_context`` in tests).
_STATE = sys.modules.setdefault(
    "_shakerscan_tenant_context_state",
    types.SimpleNamespace(
        current_tenant=ContextVar("shakerscan_current_tenant", default=None),
        rls_ready=False,
        tenanted_conns=weakref.WeakSet(),
    ),
)
_current_tenant: ContextVar[str | None] = _STATE.current_tenant


def trust_tenant_header() -> bool:
    raw = str(os.environ.get(TRUST_ENV, "") or "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def mark_rls_ready(ready: bool = True) -> None:
    _STATE.rls_ready = bool(ready)


def is_rls_ready() -> bool:
    return bool(_STATE.rls_ready)


def normalize_tenant_id(value: Any) -> str:
    """Validate and normalize a tenant identifier or raise ``ValueError``."""
    cleaned = str(value or "").strip().lower()
    if not cleaned:
        return DEFAULT_TENANT
    if not TENANT_ID_RE.fullmatch(cleaned):
        raise ValueError(f"invalid tenant identifier: {value!r}")
    return cleaned


def active_tenant_id() -> str:
    """The current request's tenant ID, or ``'default'`` outside a tenant-scoped request."""
    return _current_tenant.get() or DEFAULT_TENANT


def rls_tenant_for_acquire() -> str | None:
    """Tenant ID to enforce via PostgreSQL RLS on pool acquire, or ``None`` for unscoped work."""
    if not _STATE.rls_ready:
        return None
    return _current_tenant.get()


@contextmanager
def tenant_scope(tenant_id: str) -> Iterator[str]:
    """Bind ``tenant_id`` for all DB pool acquisitions inside this block."""
    normalized = normalize_tenant_id(tenant_id)
    token = _current_tenant.set(normalized)
    try:
        yield normalized
    finally:
        _current_tenant.reset(token)


@contextmanager
def unscoped_tenant() -> Iterator[None]:
    """Clear the active tenant context for detached background work spawned from a request."""
    token = _current_tenant.set(None)
    try:
        yield
    finally:
        _current_tenant.reset(token)


async def apply_connection_tenant(connection: Any) -> None:
    """Pool ``setup`` hook: activate ``shakerscan_tenant_app`` + ``shakerscan.tenant_id``, and
    always ``RESET ROLE`` when an unscoped caller reuses a connection that previously ran under a
    tenant (PostgreSQL's ``RESET ALL`` on asyncpg release resets custom GUCs but NOT ``ROLE``)."""
    tenanted: weakref.WeakSet = _STATE.tenanted_conns
    raw_conn = getattr(connection, "_con", connection)
    tenant = rls_tenant_for_acquire()
    if tenant is None:
        if raw_conn in tenanted:
            await connection.execute("RESET ROLE")
            await connection.execute("SELECT set_config('shakerscan.tenant_id', '', false)")
            tenanted.discard(raw_conn)
        return
    await connection.execute("SET ROLE shakerscan_tenant_app")
    await connection.execute("SELECT set_config('shakerscan.tenant_id', $1, false)", tenant)
    tenanted.add(raw_conn)


class TenantContextMiddleware:
    """Pure ASGI middleware that strips ``X-ShakerScan-Internal-Tenant`` and binds tenant scope."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") not in {"http", "websocket"}:
            await self.app(scope, receive, send)
            return

        raw_headers = list(scope.get("headers") or ())
        found: list[bytes] = []
        cleaned_headers: list[tuple[bytes, bytes]] = []
        for name, value in raw_headers:
            if name.lower() == TENANT_HEADER:
                found.append(value)
            else:
                cleaned_headers.append((name, value))

        new_scope = dict(scope)
        new_scope["headers"] = cleaned_headers

        if not trust_tenant_header():
            new_scope[SCOPE_KEY] = DEFAULT_TENANT
            await self.app(new_scope, receive, send)
            return

        if len(found) > 1:
            await self._reject(send, "repeated tenant header")
            return

        raw_value = found[0].decode("ascii", errors="ignore").strip() if found else ""
        try:
            tenant = normalize_tenant_id(raw_value)
        except ValueError:
            await self._reject(send, "invalid tenant header")
            return

        new_scope[SCOPE_KEY] = tenant
        with tenant_scope(tenant):
            await self.app(new_scope, receive, send)

    @staticmethod
    async def _reject(send: Any, detail: str) -> None:
        body = json.dumps({"detail": detail}).encode("utf-8")
        await send({
            "type": "http.response.start",
            "status": 400,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        })
        await send({"type": "http.response.body", "body": body})


__all__ = [
    "DEFAULT_TENANT",
    "SCOPE_KEY",
    "TENANT_HEADER",
    "TENANT_ID_RE",
    "TRUST_ENV",
    "TenantContextMiddleware",
    "active_tenant_id",
    "apply_connection_tenant",
    "is_rls_ready",
    "mark_rls_ready",
    "normalize_tenant_id",
    "rls_tenant_for_acquire",
    "tenant_scope",
    "trust_tenant_header",
    "unscoped_tenant",
]
