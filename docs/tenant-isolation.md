# Engine Tenant Isolation Architecture

**Status:** Implemented — database-enforced logical multi-tenancy (`SHAKERSCAN_TRUST_TENANT_HEADER`).

ShakerScan's open-source engine supports optional, database-enforced logical multi-tenancy for
managed deployments (such as ShakerScan Enterprise) while remaining zero-overhead and single-tenant
(`default`) in standalone open-source installations.

## Threat Model & Trust Boundary

- **Standalone open-source (`SHAKERSCAN_TRUST_TENANT_HEADER` unset / `false`, default):**
  - The engine ignores any `X-ShakerScan-Internal-Tenant` HTTP header.
  - Every request operates in the `'default'` tenant with no additional connection-setup queries.
- **Managed / Enterprise (`SHAKERSCAN_TRUST_TENANT_HEADER=true`):**
  - The engine runs behind a trusted gateway on a private/loopback network link.
  - The gateway strips any client-supplied `X-ShakerScan-Internal-Tenant` header on ingress,
    validates the user's membership and role in the active tenant, and injects the verified
    `X-ShakerScan-Internal-Tenant` header on every request forwarded to the engine.
  - Accepted tenant IDs match `^(?:default|(?:tnt|prj)_[0-9a-f]{16})$`. Malformed values are
    rejected with HTTP `400`.

## Database Enforcement (PostgreSQL Row-Level Security)

Tenant isolation is enforced inside PostgreSQL rather than relying solely on per-query `WHERE`
clauses:

1. **Dedicated non-superuser role (`shakerscan_tenant_app`):**
   - Created idempotently during startup schema initialization with
     `NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`.
   - Granted DML access (`SELECT, INSERT, UPDATE, DELETE`) on schema tables and `USAGE, SELECT`
     on sequences.
2. **Per-request connection scoping (`api/tenant_context.py` + `api/request_guards.py`):**
   - `TenantContextMiddleware` resolves the active tenant ID into a request-scoped `ContextVar`.
   - When `SHAKERSCAN_TRUST_TENANT_HEADER=true` (or an explicit `tenant_scope()` is active), the
     `asyncpg` pool `setup(connection)` hook runs:
     ```sql
     SET ROLE shakerscan_tenant_app;
     SELECT set_config('shakerscan.tenant_id', $1, false);
     ```
   - `asyncpg` automatically executes `RESET ALL` when returning a connection to the pool, clearing
     both the active role and `shakerscan.tenant_id` before reuse.
3. **Row-Level Security policies (`api/tenant_schema.py`):**
   - Every tenant-owned table carries `tenant_id TEXT NOT NULL DEFAULT current_tenant_id()` where
     `current_tenant_id()` returns `COALESCE(NULLIF(current_setting('shakerscan.tenant_id', true), ''), 'default')`.
   - Each tenant-owned table enables RLS with:
     ```sql
     CREATE POLICY tenant_isolation ON <table>
     FOR ALL TO shakerscan_tenant_app
     USING (tenant_id = current_tenant_id())
     WITH CHECK (tenant_id = current_tenant_id());
     ```
   - Installation-global tables (`app_settings`, `app_schema_migrations`, `nodes`,
     `fleet_node_events`, `node_credentials`, `node_join_tokens`, `target_inventory_groups`,
     `target_url_classes`) remain unscoped.
4. **Independent URLs / Hostnames / IPs across Tenants:**
   - Top-level uniqueness constraints are tenant-scoped:
     - `targets`: `UNIQUE (tenant_id, url)` and `UNIQUE (tenant_id, canonical_key)`
     - `ai_targets`: `UNIQUE (tenant_id, endpoint_url)`
     - `device_targets`: `UNIQUE (tenant_id, primary_locator) WHERE is_active = true`
   - Two different customers/engagements can independently add, authorize, scan, and hunt the
     exact same URL, hostname, or IP with zero collisions or shared findings/credentials.
5. **Worker & Child-Row Tenant Propagation:**
   - Background workers (`worker.py`, `gungnir_worker.py`, `broker_worker.py`) connect as the DB
     owner role without `CURRENT_TENANT` set so one shared worker fleet serves all tenants.
   - A `BEFORE INSERT` trigger (`shakerscan_sync_child_tenant_id()`) on child tables automatically
     inherits `NEW.tenant_id` from the parent `target_id`, `device_target_id`, `ai_target_id`,
     `scan_id`, `hunt_run_id`, `finding_id`, `profile_id`, or `collection_id` row. Workers cannot
     accidentally write a tenant's findings, endpoints, or transactions into `'default'`.
6. **In-Memory Cache Isolation:**
   - All API-process caches (exposure overview, analytics, service ranking) include the active
     `tenant_id` in their cache keys so cached summaries never bleed across tenants.
