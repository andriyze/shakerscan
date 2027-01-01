"""PostgreSQL schema & Row-Level Security (RLS) setup for multi-tenant engine isolation.

Idempotent startup migration invoked at the end of ``ensure_verification_schema(pool)``:
1. Installs ``current_tenant_id()`` SQL helper and non-superuser role ``shakerscan_tenant_app``.
2. Adds ``tenant_id TEXT NOT NULL DEFAULT current_tenant_id()`` to every tenant-owned table.
3. Upgrades root-asset uniqueness constraints (``targets``, ``ai_targets``, ``device_targets``)
   to include ``tenant_id`` so different tenants may independently own the exact same URL/host/IP.
4. Installs ``BEFORE INSERT`` parent->child tenant-propagation triggers so background workers
   (which run as the DB owner across all tenants) always write child rows into their parent's
   exact tenant.
5. Enables PostgreSQL Row-Level Security on every tenant-owned table for ``shakerscan_tenant_app``.
"""
from __future__ import annotations

import logging
from typing import Any

try:
    import tenant_context
except ModuleNotFoundError:  # pragma: no cover - package import layout
    from . import tenant_context

logger = logging.getLogger("shakerscan.api.tenant_schema")

TENANT_ROLE = "shakerscan_tenant_app"

# Root asset tables (top-level owners; rows receive tenant_id from current_tenant_id() default).
ROOT_TENANT_TABLES: tuple[str, ...] = (
    "targets",
    "device_targets",
    "ai_targets",
)

# Child/operational tables: (table_name, ((fk_column, parent_table), ...))
# When a background worker inserts a row without an active request tenant, the BEFORE INSERT
# trigger copies tenant_id from the first non-null parent FK in order.
CHILD_TENANT_TABLES: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = (
    ("scans", (("target_id", "targets"), ("device_target_id", "device_targets"), ("ai_target_id", "ai_targets"))),
    ("hunt_runs", (("target_id", "targets"), ("device_target_id", "device_targets"))),
    ("findings", (("target_id", "targets"), ("device_target_id", "device_targets"), ("ai_target_id", "ai_targets"), ("scan_id", "scans"))),
    ("credential_profiles", (("target_id", "targets"),)),
    ("credential_profile_versions", (("profile_id", "credential_profiles"),)),
    ("credential_profile_bindings", (("profile_id", "credential_profiles"),)),
    ("request_collections", (("target_id", "targets"), ("device_target_id", "device_targets"))),
    ("request_collection_requests", (("collection_id", "request_collections"),)),
    ("request_collection_environments", (("collection_id", "request_collections"),)),
    ("request_collection_bindings", (("collection_id", "request_collections"),)),
    ("request_collection_selections", (("collection_id", "request_collections"),)),
    ("request_collection_capture_batches", (("target_id", "targets"), ("device_target_id", "device_targets"))),
    ("target_endpoints", (("target_id", "targets"),)),
    ("target_interpretations", (("target_id", "targets"),)),
    ("target_instruction_proposals", (("target_id", "targets"),)),
    ("target_operator_decisions", (("target_id", "targets"),)),
    ("assessment_notes", (("target_id", "targets"),)),
    ("assessment_snapshots", (("target_id", "targets"),)),
    ("assessment_reviews", (("target_id", "targets"), ("snapshot_id", "assessment_snapshots"))),
    ("target_release_markers", (("target_id", "targets"),)),
    ("target_principals", (("target_id", "targets"),)),
    ("target_principal_provisioning_attempts", (("target_id", "targets"),)),
    ("target_device_profiles", (("target_id", "targets"),)),
    ("target_liveness", (("target_id", "targets"),)),
    ("target_credential_profiles", (("target_id", "targets"),)),
    ("target_endpoint_expectations", (("target_id", "targets"),)),
    ("target_invariant_contracts", (("target_id", "targets"),)),
    ("hypotheses", (("target_id", "targets"),)),
    ("investigation_candidates", (("target_id", "targets"), ("hunt_run_id", "hunt_runs"))),
    ("hunt_actions", (("hunt_run_id", "hunt_runs"),)),
    ("hunt_budget_amendments", (("hunt_run_id", "hunt_runs"),)),
    ("hunt_credential_uses", (("hunt_run_id", "hunt_runs"),)),
    ("hunt_default_credential_attempts", (("hunt_run_id", "hunt_runs"),)),
    ("hunt_permission_requests", (("hunt_run_id", "hunt_runs"),)),
    ("hunt_permission_grants", (("hunt_run_id", "hunt_runs"),)),
    ("scan_capability_actions", (("scan_id", "scans"),)),
    ("scan_stage_checkpoints", (("scan_id", "scans"),)),
    ("scan_action_plan_revisions", (("scan_id", "scans"),)),
    ("scan_action_attempt_checkpoints", (("scan_id", "scans"),)),
    ("scan_artifacts", (("scan_id", "scans"),)),
    ("scan_observation_manifests", (("scan_id", "scans"),)),
    ("scan_work_manifests", (("scan_id", "scans"),)),
    ("finding_verifications", (("finding_id", "findings"),)),
    ("finding_hunt_verifications", (("finding_id", "findings"),)),
    ("finding_scan_observations", (("finding_id", "findings"), ("scan_id", "scans"))),
    ("finding_exceptions", (("finding_id", "findings"),)),
    ("http_transactions", (("scan_id", "scans"), ("hunt_run_id", "hunt_runs"), ("target_id", "targets"))),
    ("http_archive_stats", (("scan_id", "scans"), ("hunt_run_id", "hunt_runs"))),
    ("evidence_objects", (("finding_id", "findings"), ("scan_id", "scans"), ("target_id", "targets"))),
    ("evidence_instances", (("finding_id", "findings"),)),
    ("evidence_retention_previews", (("target_id", "targets"),)),
    ("application_graph_nodes", (("target_id", "targets"), ("device_target_id", "device_targets"))),
    ("application_graph_edges", (("target_id", "targets"),)),
    ("device_services", (("device_target_id", "device_targets"),)),
    ("device_interfaces", (("device_target_id", "device_targets"),)),
    ("device_locator_history", (("device_target_id", "device_targets"),)),
    ("device_policies", (("device_target_id", "device_targets"),)),
    ("device_credential_profiles", (("device_target_id", "device_targets"),)),
    ("device_request_collections", (("device_target_id", "device_targets"),)),
    ("device_agent_runs", (("device_target_id", "device_targets"),)),
    ("device_agent_actions", (("run_id", "device_agent_runs"),)),
    ("device_credential_attempts", (("scan_id", "scans"),)),
    ("ai_surfaces", (("ai_target_id", "ai_targets"),)),
    ("ai_surface_attempts", (("ai_target_id", "ai_targets"),)),
    ("ai_target_credentials", (("ai_target_id", "ai_targets"),)),
    ("ai_target_principals", (("ai_target_id", "ai_targets"),)),
    ("discovered_secrets", (("target_id", "targets"),)),
    ("discovered_secret_grants", (("secret_id", "discovered_secrets"),)),
    ("discovered_secret_uses", (("secret_id", "discovered_secrets"),)),
    ("auth_sessions", (("target_id", "targets"), ("hunt_run_id", "hunt_runs"))),
    ("authenticated_profile_revisions", (("target_id", "targets"),)),
    ("authentication_validations", (("target_id", "targets"),)),
    ("authentication_validation_requests", (("target_id", "targets"),)),
    ("exposure_target_facts", (("target_id", "targets"),)),
    ("exposure_ai_target_facts", (("ai_target_id", "ai_targets"),)),
    ("finding_summary_counts", (("target_id", "targets"),)),
    ("finding_summary_deltas", (("target_id", "targets"),)),
    ("scan_summary_counts", ()),
    ("scan_summary_deltas", ()),
    ("schedules", (("target_id", "targets"),)),
    ("discovery_runs", ()),
    ("campaigns", ()),
    ("campaign_actions", ()),
    ("scan_campaigns", (("target_id", "targets"),)),
    ("approval_receipts", (("target_id", "targets"),)),
    ("scope_receipts", (("target_id", "targets"),)),
    ("budget_reservations", (("hunt_run_id", "hunt_runs"), ("scan_id", "scans"))),
    ("tool_receipts", (("scan_id", "scans"), ("hunt_id", "hunt_runs"))),
    ("export_events", (("target_id", "targets"),)),
    ("asm_endpoint_attempts", (("endpoint_id", "target_endpoints"), ("scan_id", "scans"))),
    ("agent_hunt_runs", (("target_id", "targets"),)),
    ("agent_context_packs", (("target_id", "targets"),)),
    ("agent_decision_traces", (("target_id", "targets"),)),
    ("hunt_skill_archive", (("hunt_run_id", "hunt_runs"),)),
    ("hunt_skill_events", (("hunt_run_id", "hunt_runs"),)),
    ("hunt_preauthorizations", (("hunt_run_id", "hunt_runs"),)),
    ("hunt_permission_baselines", (("hunt_run_id", "hunt_runs"),)),
    ("hunt_permission_events", (("hunt_run_id", "hunt_runs"),)),
    ("hunt_coverage_angle_events", (("hunt_run_id", "hunt_runs"),)),
    ("knowledge_continue_events", (("target_id", "targets"),)),
    ("model_intake_submissions", (("scan_id", "scans"),)),
    ("model_intake_submission_events", (("submission_id", "model_intake_submissions"),)),
    ("model_intake_subjects", (("submission_id", "model_intake_submissions"),)),
    ("model_intake_evidence_records", (("submission_id", "model_intake_submissions"),)),
    ("model_intake_runner_jobs", (("submission_id", "model_intake_submissions"),)),
    ("model_intake_agent_sessions", (("submission_id", "model_intake_submissions"),)),
    ("model_intake_evidence_manifests", (("submission_id", "model_intake_submissions"),)),
    ("model_intake_approval_receipts", (("submission_id", "model_intake_submissions"),)),
    ("model_intake_policy_decisions", (("submission_id", "model_intake_submissions"),)),
    ("model_intake_deployment_bindings", (("submission_id", "model_intake_submissions"),)),
    ("model_intake_admissions", (("scan_id", "scans"), ("submission_id", "model_intake_submissions"))),
    ("model_intake_agent_actions", (("session_id", "model_intake_agent_sessions"),)),
    ("model_intake_admission_events", (("admission_id", "model_intake_admissions"),)),
    ("public_api_idempotency", ()),
)

ALL_TENANT_TABLES: tuple[str, ...] = ROOT_TENANT_TABLES + tuple(tbl for tbl, _ in CHILD_TENANT_TABLES)

_BOOTSTRAP_SQL = f"""
CREATE OR REPLACE FUNCTION current_tenant_id() RETURNS text
LANGUAGE sql STABLE AS $$
    SELECT COALESCE(NULLIF(current_setting('shakerscan.tenant_id', true), ''), 'default')
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{TENANT_ROLE}') THEN
        CREATE ROLE {TENANT_ROLE} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END $$;

CREATE OR REPLACE FUNCTION shakerscan_sync_child_tenant_id() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    i int;
    col_name text;
    parent_tbl text;
    parent_id_text text;
    parent_tid text;
    row_json jsonb;
BEGIN
    row_json := to_jsonb(NEW);
    -- Walk (fk_col, parent_table) pairs in TG_ARGV; first non-null parent wins.
    i := 0;
    WHILE i + 1 < TG_NARGS LOOP
        col_name := TG_ARGV[i];
        parent_tbl := TG_ARGV[i + 1];
        parent_id_text := row_json ->> col_name;
        IF parent_id_text IS NOT NULL AND parent_id_text <> '' THEN
            EXECUTE format('SELECT tenant_id FROM %I WHERE id::text = $1 LIMIT 1', parent_tbl)
                INTO parent_tid
                USING parent_id_text;
            IF parent_tid IS NOT NULL THEN
                NEW.tenant_id := parent_tid;
                RETURN NEW;
            ELSIF current_user = '{TENANT_ROLE}' THEN
                -- Under tenant RLS, an invisible parent row belongs to another tenant (or does not
                -- exist). Reject before PostgreSQL's owner-level FK check can link across tenants.
                RAISE EXCEPTION 'referenced % row is outside active tenant scope', parent_tbl
                    USING ERRCODE = '42501';
            END IF;
        END IF;
        i := i + 2;
    END LOOP;
    IF NEW.tenant_id IS NULL OR NEW.tenant_id = '' THEN
        NEW.tenant_id := current_tenant_id();
    END IF;
    RETURN NEW;
END $$;
"""


async def _table_exists(conn: Any, table: str) -> bool:
    """True only for base/partitioned tables (never views such as unified ``device_targets``)."""
    return bool(await conn.fetchval(
        """SELECT EXISTS (
               SELECT 1 FROM pg_class c
               JOIN pg_namespace n ON n.oid = c.relnamespace
               WHERE n.nspname = current_schema() AND c.relname = $1 AND c.relkind IN ('r', 'p')
           )""",
        table,
    ))


async def _existing_columns(conn: Any, table: str) -> set[str]:
    rows = await conn.fetch(
        """SELECT column_name FROM information_schema.columns
           WHERE table_schema = current_schema() AND table_name = $1""",
        table,
    )
    return {str(r["column_name"]) for r in rows}


async def _constraint_exists(conn: Any, table: str, constraint: str) -> bool:
    return bool(await conn.fetchval(
        """SELECT EXISTS (
               SELECT 1 FROM pg_constraint con
               JOIN pg_class rel ON rel.oid = con.conrelid
               JOIN pg_namespace n ON n.oid = rel.relnamespace
               WHERE n.nspname = current_schema() AND rel.relname = $1 AND con.conname = $2
           )""",
        table,
        constraint,
    ))


async def _index_exists(conn: Any, index_name: str) -> bool:
    return bool(await conn.fetchval(
        """SELECT EXISTS (
               SELECT 1 FROM pg_class c
               JOIN pg_namespace n ON n.oid = c.relnamespace
               WHERE n.nspname = current_schema() AND c.relname = $1 AND c.relkind IN ('i', 'I')
           )""",
        index_name,
    ))


async def _ensure_tenant_column(conn: Any, table: str) -> bool:
    """Add ``tenant_id`` and its default only when missing, avoiding ACCESS EXCLUSIVE locks on restarts."""
    row = await conn.fetchrow(
        """SELECT a.attnotnull, pg_get_expr(d.adbin, d.adrelid) AS col_default
           FROM pg_attribute a
           JOIN pg_class c ON c.oid = a.attrelid
           JOIN pg_namespace n ON n.oid = c.relnamespace
           LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
           WHERE n.nspname = current_schema() AND c.relname = $1
             AND a.attname = 'tenant_id' AND NOT a.attisdropped""",
        table,
    )
    if row is None:
        await conn.execute(
            f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT current_tenant_id()"
        )
        return True
    col_default = str(row["col_default"] or "")
    if "current_tenant_id()" not in col_default:
        await conn.execute(
            f"ALTER TABLE {table} ALTER COLUMN tenant_id SET DEFAULT current_tenant_id()"
        )
    return False


async def _upgrade_root_unique_constraints(conn: Any, *, drop_legacy_global: bool = False) -> None:
    """Install per-tenant unique indexes and, when managed multi-tenancy is enabled, drop the
    legacy global constraints so separate tenants can own the same URL/hostname independently.

    On standalone single-tenant OSS (``drop_legacy_global=False``), keeping the legacy global
    constraints alongside the tenant-scoped ones preserves rolling back to 2.23.x whose SQL uses
    ``ON CONFLICT (canonical_key)``.
    """
    if await _table_exists(conn, "targets"):
        target_cols = await _existing_columns(conn, "targets")
        if drop_legacy_global:
            if await _constraint_exists(conn, "targets", "targets_url_key"):
                await conn.execute("ALTER TABLE targets DROP CONSTRAINT IF EXISTS targets_url_key")
            if await _index_exists(conn, "idx_targets_canonical_key"):
                await conn.execute("DROP INDEX IF EXISTS idx_targets_canonical_key")
        if not await _index_exists(conn, "idx_targets_tenant_url"):
            await conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_targets_tenant_url ON targets(tenant_id, url)"
            )
        if "canonical_key" in target_cols and not await _index_exists(conn, "idx_targets_tenant_canonical_key"):
            await conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_targets_tenant_canonical_key "
                "ON targets(tenant_id, canonical_key)"
            )
    if await _table_exists(conn, "ai_targets"):
        if drop_legacy_global and await _constraint_exists(conn, "ai_targets", "ai_targets_endpoint_url_key"):
            await conn.execute("ALTER TABLE ai_targets DROP CONSTRAINT IF EXISTS ai_targets_endpoint_url_key")
        if not await _index_exists(conn, "idx_ai_targets_tenant_endpoint_url"):
            await conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_ai_targets_tenant_endpoint_url "
                "ON ai_targets(tenant_id, endpoint_url)"
            )
    if await _table_exists(conn, "device_targets"):
        if drop_legacy_global and await _index_exists(conn, "idx_device_targets_active_locator"):
            await conn.execute("DROP INDEX IF EXISTS idx_device_targets_active_locator")
        if not await _index_exists(conn, "idx_device_targets_tenant_active_locator"):
            await conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_device_targets_tenant_active_locator "
                "ON device_targets(tenant_id, primary_locator) WHERE is_active = true"
            )


async def _restore_standalone_keys(conn: Any, tables: set[str]) -> None:
    """Repair early 2.24 standalone upgrades without merging or rewriting tenant data."""
    keys = (
        ("targets", "targets_url_key", "ALTER TABLE targets ADD CONSTRAINT targets_url_key UNIQUE(url)"),
        ("targets", "idx_targets_canonical_key",
         "CREATE UNIQUE INDEX idx_targets_canonical_key ON targets(canonical_key)"),
        ("ai_targets", "ai_targets_endpoint_url_key",
         "ALTER TABLE ai_targets ADD CONSTRAINT ai_targets_endpoint_url_key UNIQUE(endpoint_url)"),
        ("device_targets", "idx_device_targets_active_locator",
         "CREATE UNIQUE INDEX idx_device_targets_active_locator ON device_targets(primary_locator) WHERE is_active = true"),
    )
    for table, name, ddl in keys:
        if table not in tables or await _index_exists(conn, name):
            continue
        if name == "idx_targets_canonical_key" and "canonical_key" not in await _existing_columns(conn, table):
            continue
        if not await conn.fetchval(f"SELECT EXISTS (SELECT FROM {table} WHERE tenant_id <> 'default')"):
            await conn.execute(ddl)


async def _upgrade_scan_summary_tenant_pk(conn: Any) -> None:
    """Ensure finding/scan summary tables and triggers carry tenant_id cleanly."""
    if await _table_exists(conn, "finding_summary_counts"):
        pk_cols = await conn.fetch(
            """SELECT a.attname FROM pg_index i
               JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
               WHERE i.indrelid = 'finding_summary_counts'::regclass AND i.indisprimary"""
        )
        if "tenant_id" not in {str(r["attname"]) for r in pk_cols}:
            await conn.execute("ALTER TABLE finding_summary_counts DROP CONSTRAINT IF EXISTS finding_summary_counts_pkey")
            await conn.execute(
                "ALTER TABLE finding_summary_counts ADD PRIMARY KEY "
                "(tenant_id, target_id, status, severity, source, model_intake_tool, ai_target)"
            )
    if not await _table_exists(conn, "scan_summary_counts"):
        return
    pk_cols = await conn.fetch(
        """SELECT a.attname FROM pg_index i
           JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
           WHERE i.indrelid = 'scan_summary_counts'::regclass AND i.indisprimary"""
    )
    if "tenant_id" not in {str(r["attname"]) for r in pk_cols}:
        await conn.execute("ALTER TABLE scan_summary_counts DROP CONSTRAINT IF EXISTS scan_summary_counts_pkey")
        await conn.execute(
            "ALTER TABLE scan_summary_counts ADD PRIMARY KEY (tenant_id, status, run_kind, shard)"
        )
    # Upgrade scan & finding summary triggers and summary_compact() to preserve tenant_id.
    await conn.execute("""
CREATE OR REPLACE FUNCTION finding_summary_insert_rows() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO finding_summary_deltas(tenant_id, target_id, status, severity, source, model_intake_tool, ai_target, n)
    SELECT COALESCE(r.tenant_id, 'default'), COALESCE(r.target_id, '00000000-0000-0000-0000-000000000000'::uuid),
           COALESCE(r.status, ''), COALESCE(r.severity, ''),
           COALESCE(r.source, ''), COALESCE(r.tool = 'model_intake', false), r.ai_target_id IS NOT NULL,
           CASE WHEN TG_OP = 'DELETE' THEN -count(*) ELSE count(*) END
    FROM changed_rows r
    GROUP BY 1, 2, 3, 4, 5, 6, 7;
    RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION finding_summary_update_row() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO finding_summary_deltas(tenant_id, target_id, status, severity, source, model_intake_tool, ai_target, n)
    VALUES (COALESCE(OLD.tenant_id, 'default'), COALESCE(OLD.target_id, '00000000-0000-0000-0000-000000000000'::uuid),
            COALESCE(OLD.status, ''), COALESCE(OLD.severity, ''),
            COALESCE(OLD.source, ''), COALESCE(OLD.tool = 'model_intake', false), OLD.ai_target_id IS NOT NULL, -1),
           (COALESCE(NEW.tenant_id, 'default'), COALESCE(NEW.target_id, '00000000-0000-0000-0000-000000000000'::uuid),
            COALESCE(NEW.status, ''), COALESCE(NEW.severity, ''),
            COALESCE(NEW.source, ''), COALESCE(NEW.tool = 'model_intake', false), NEW.ai_target_id IS NOT NULL, 1);
    RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION scan_summary_insert_rows() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO scan_summary_deltas(tenant_id, status, run_kind, shard, n)
    SELECT COALESCE(r.tenant_id, 'default'), COALESCE(r.status, ''), COALESCE(r.run_kind, ''),
           COALESCE(r.scan_role = 'shard', false),
           CASE WHEN TG_OP = 'DELETE' THEN -count(*) ELSE count(*) END
    FROM changed_rows r
    GROUP BY 1, 2, 3, 4;
    RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION scan_summary_update_row() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO scan_summary_deltas(tenant_id, status, run_kind, shard, n)
    VALUES (COALESCE(OLD.tenant_id, 'default'), COALESCE(OLD.status, ''), COALESCE(OLD.run_kind, ''),
            COALESCE(OLD.scan_role = 'shard', false), -1),
           (COALESCE(NEW.tenant_id, 'default'), COALESCE(NEW.status, ''), COALESCE(NEW.run_kind, ''),
            COALESCE(NEW.scan_role = 'shard', false), 1);
    RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION summary_compact() RETURNS bigint
LANGUAGE plpgsql AS $$
DECLARE folded bigint := 0; scan_folded bigint := 0;
BEGIN
    IF NOT pg_try_advisory_xact_lock(2110, 1) THEN
        RETURN -1;
    END IF;
    WITH gone AS (DELETE FROM finding_summary_deltas RETURNING *),
         summed AS (
             SELECT tenant_id, target_id, status, severity, source, model_intake_tool, ai_target, sum(n)::bigint AS n
             FROM gone GROUP BY 1, 2, 3, 4, 5, 6, 7),
         merged AS (
             INSERT INTO finding_summary_counts AS c
                 (tenant_id, target_id, status, severity, source, model_intake_tool, ai_target, n)
             SELECT tenant_id, target_id, status, severity, source, model_intake_tool, ai_target, n
             FROM summed WHERE n <> 0
             ON CONFLICT (tenant_id, target_id, status, severity, source, model_intake_tool, ai_target)
             DO UPDATE SET n = c.n + EXCLUDED.n
             RETURNING 1)
    SELECT count(*) INTO folded FROM gone;
    IF folded > 0 THEN
        DELETE FROM finding_summary_counts WHERE n = 0;
    END IF;
    WITH gone AS (DELETE FROM scan_summary_deltas RETURNING *),
         summed AS (
             SELECT tenant_id, status, run_kind, shard, sum(n)::bigint AS n
             FROM gone GROUP BY 1, 2, 3, 4),
         merged AS (
             INSERT INTO scan_summary_counts AS c (tenant_id, status, run_kind, shard, n)
             SELECT tenant_id, status, run_kind, shard, n
             FROM summed WHERE n <> 0
             ON CONFLICT (tenant_id, status, run_kind, shard)
             DO UPDATE SET n = c.n + EXCLUDED.n
             RETURNING 1)
    SELECT count(*) INTO scan_folded FROM gone;
    IF scan_folded > 0 THEN
        DELETE FROM scan_summary_counts WHERE n = 0;
    END IF;
    RETURN folded + scan_folded;
END $$;
""")


async def _enable_security_invoker_views(conn: Any) -> None:
    """Ensure PostgreSQL views (such as ``device_targets``) evaluate RLS as the calling role."""
    views = await conn.fetch(
        """SELECT c.relname FROM pg_class c
           JOIN pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = current_schema() AND c.relkind = 'v'
             AND NOT ('security_invoker=true' = ANY(COALESCE(c.reloptions, '{}')))"""
    )
    for row in views:
        view_name = str(row["relname"])
        await conn.execute(f'ALTER VIEW "{view_name}" SET (security_invoker = true)')


async def ensure_tenant_bootstrap(pool_or_conn: Any) -> None:
    """Early bootstrap before unified migrations run: install ``current_tenant_id()``, add
    ``tenant_id`` to root tables if present, and upgrade ``targets``/``ai_targets`` uniqueness
    constraints so ``ON CONFLICT (tenant_id, canonical_key)`` works inside migrations."""
    acquire = getattr(pool_or_conn, "acquire", None)
    if callable(acquire):
        async with acquire() as conn:
            await _bootstrap_on_conn(conn)
    else:
        await _bootstrap_on_conn(pool_or_conn)


async def _bootstrap_on_conn(conn: Any) -> None:
    await conn.execute(_BOOTSTRAP_SQL)
    for table in (*ROOT_TENANT_TABLES, "device_services"):
        if await _table_exists(conn, table):
            await _ensure_tenant_column(conn, table)
    await _upgrade_root_unique_constraints(
        conn, drop_legacy_global=tenant_context.trust_tenant_header()
    )


async def ensure_tenant_schema(pool_or_conn: Any) -> None:
    """Install tenant_id columns, per-tenant unique indexes, propagation triggers, and RLS."""
    acquire = getattr(pool_or_conn, "acquire", None)
    if callable(acquire):
        async with acquire() as conn:
            await _install_serialized(conn)
    else:
        await _install_serialized(pool_or_conn)
    tenant_context.mark_rls_ready(True)


async def _install_serialized(conn: Any) -> None:
    # API and worker startup share the migration lock. Publish the policy
    # changes together and let PostgreSQL release the lock on rollback.
    async with conn.transaction():
        await conn.execute("SELECT pg_advisory_xact_lock(8675309)")
        await _ensure_on_conn(conn)


async def _repair_asm_ownership(conn: Any, table: str, col: str, parent: str) -> None:
    """Adopt rows created before the ASM propagation triggers, including on upgrades.

    The marker and repair share the schema transaction. Only the primary FK chosen by
    CHILD_TENANT_TABLES is authoritative; an unbound campaign has no owner to infer.
    """
    if await _table_exists(conn, "app_schema_migrations"):
        claimed = await conn.fetchval(
            "INSERT INTO app_schema_migrations(name) VALUES ($1) "
            "ON CONFLICT (name) DO NOTHING RETURNING name",
            f"repair_{table}_tenant_from_{col}_v1",
        )
        if not claimed:
            return
    await conn.execute(
        f"UPDATE {table} AS child SET tenant_id = owner.tenant_id FROM {parent} AS owner "
        f"WHERE child.{col} = owner.id AND child.tenant_id IS DISTINCT FROM owner.tenant_id"
    )


async def _ensure_on_conn(conn: Any) -> None:
    await conn.execute(_BOOTSTRAP_SQL)

    present_tables: set[str] = set()
    new_children: set[str] = set()
    for table in ALL_TENANT_TABLES:
        if not await _table_exists(conn, table):
            continue
        present_tables.add(table)
        if await _ensure_tenant_column(conn, table):
            new_children.add(table)
        if not await _index_exists(conn, f"idx_{table}_tenant_id"):
            await conn.execute(
                f"CREATE INDEX IF NOT EXISTS idx_{table}_tenant_id ON {table}(tenant_id)"
            )

    multi_tenant = tenant_context.trust_tenant_header()
    await _upgrade_root_unique_constraints(conn, drop_legacy_global=multi_tenant)
    if multi_tenant and "public_api_idempotency" in present_tables:
        scoped = await conn.fetchval("""
            SELECT EXISTS (SELECT 1 FROM pg_index i JOIN pg_attribute a
                ON a.attrelid=i.indrelid AND a.attnum=ANY(i.indkey)
                WHERE i.indrelid='public_api_idempotency'::regclass
                AND i.indisprimary AND a.attname='tenant_id')
        """)
        if not scoped:
            await conn.execute("""
                ALTER TABLE public_api_idempotency
                    DROP CONSTRAINT public_api_idempotency_pkey,
                    ADD PRIMARY KEY (tenant_id, method, path, key_sha256)
            """)
    if not multi_tenant:
        await _restore_standalone_keys(conn, present_tables)
    # Early 2.24 converted standalone keys too. Startup reinstalls legacy
    # compaction SQL, so restore its tenant-aware version for scoped keys.
    scoped_summaries = await conn.fetchval("""
        SELECT EXISTS (SELECT FROM pg_index i JOIN pg_attribute a
            ON a.attrelid=i.indrelid AND a.attnum=ANY(i.indkey)
            WHERE i.indrelid IN (to_regclass('scan_summary_counts'), to_regclass('finding_summary_counts'))
              AND i.indisprimary AND a.attname='tenant_id')
    """)
    if multi_tenant or scoped_summaries:
        # 2.23 reinstalls its own compactor on rollback. Keep its conflict
        # targets available only on standalone databases upgraded from 2.24.
        for table, columns in (
            ("scan_summary_counts", "status, run_kind, shard"),
            ("finding_summary_counts", "target_id, status, severity, source, model_intake_tool, ai_target"),
        ):
            index = f"idx_{table}_standalone"
            if multi_tenant:
                if await _index_exists(conn, index):
                    await conn.execute(f"DROP INDEX {index}")
            elif table in present_tables and not await _index_exists(conn, index):
                if not await conn.fetchval(f"SELECT EXISTS (SELECT FROM {table} WHERE tenant_id <> 'default')"):
                    await conn.execute(f"CREATE UNIQUE INDEX {index} ON {table} ({columns})")
        await _upgrade_scan_summary_tenant_pk(conn)
    await _enable_security_invoker_views(conn)

    # Install BEFORE INSERT parent->child propagation triggers on every present child table
    # only when missing or when its argument list changed, avoiding table locks on restart.
    for table, fk_pairs in CHILD_TENANT_TABLES:
        if table not in present_tables or not fk_pairs:
            continue
        cols = await _existing_columns(conn, table)
        valid_pairs = [(col, parent) for col, parent in fk_pairs if col in cols and parent in present_tables]
        if not valid_pairs:
            continue
        repair_asm = table in {"scan_campaigns", "asm_endpoint_attempts"} and valid_pairs[0] == fk_pairs[0]
        # The ASM repair below covers both new columns and existing, misassigned rows.
        if table in new_children and not repair_asm:
            col, parent = valid_pairs[0]
            await conn.execute(
                f"UPDATE {table} c SET tenant_id=p.tenant_id FROM {parent} p "
                f"WHERE c.{col}::text=p.id::text AND c.tenant_id IS DISTINCT FROM p.tenant_id"
            )
        args = ", ".join(f"'{col}', '{parent}'" for col, parent in valid_pairs)
        trig_name = f"trg_{table}_sync_tenant_id"
        expected_call = f"shakerscan_sync_child_tenant_id({args})"
        existing_def = await conn.fetchval(
            """SELECT pg_get_triggerdef(t.oid) FROM pg_trigger t
               JOIN pg_class c ON c.oid = t.tgrelid
               JOIN pg_namespace n ON n.oid = c.relnamespace
               WHERE n.nspname = current_schema() AND c.relname = $1
                 AND t.tgname = $2 AND NOT t.tgisinternal""",
            table,
            trig_name,
        )
        if not existing_def or expected_call not in str(existing_def):
            await conn.execute(f"DROP TRIGGER IF EXISTS {trig_name} ON {table}")
            await conn.execute(
                f"CREATE TRIGGER {trig_name} BEFORE INSERT ON {table} "
                f"FOR EACH ROW EXECUTE FUNCTION {expected_call}"
            )
        if repair_asm:
            await _repair_asm_ownership(conn, table, *valid_pairs[0])

    # Grant DML privileges on the active schema to shakerscan_tenant_app only where missing,
    # avoiding table-wide SHARE ROW EXCLUSIVE locks during rolling restarts or concurrent index builds.
    schema_name = str(await conn.fetchval("SELECT current_schema()") or "public")
    q_schema = '"' + schema_name.replace('"', '""') + '"'
    if not await conn.fetchval("SELECT has_schema_privilege($1, $2, 'USAGE')", TENANT_ROLE, schema_name):
        await conn.execute(f"GRANT USAGE ON SCHEMA {q_schema} TO {TENANT_ROLE}")
    ungranted_tables = await conn.fetch(
        """SELECT c.relname FROM pg_class c
           JOIN pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = current_schema() AND c.relkind IN ('r', 'p', 'v')
             AND NOT (
                 has_table_privilege($1, c.oid, 'SELECT')
                 AND (
                     c.relkind = 'v'
                     OR (
                         has_table_privilege($1, c.oid, 'INSERT')
                         AND has_table_privilege($1, c.oid, 'UPDATE')
                         AND has_table_privilege($1, c.oid, 'DELETE')
                     )
                 )
             )""",
        TENANT_ROLE,
    )
    for row in ungranted_tables:
        rel = str(row["relname"]).replace('"', '""')
        await conn.execute(f'GRANT SELECT, INSERT, UPDATE, DELETE ON {q_schema}."{rel}" TO {TENANT_ROLE}')
    ungranted_seqs = await conn.fetch(
        """SELECT c.relname FROM pg_class c
           JOIN pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = current_schema() AND c.relkind = 'S'
             AND NOT (
                 has_sequence_privilege($1, c.oid, 'USAGE')
                 AND has_sequence_privilege($1, c.oid, 'SELECT')
             )""",
        TENANT_ROLE,
    )
    for row in ungranted_seqs:
        seq = str(row["relname"]).replace('"', '""')
        await conn.execute(f'GRANT USAGE, SELECT ON SEQUENCE {q_schema}."{seq}" TO {TENANT_ROLE}')
    if ungranted_tables or ungranted_seqs or new_children:
        await conn.execute(f"GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA {q_schema} TO {TENANT_ROLE}")
        await conn.execute(
            f"ALTER DEFAULT PRIVILEGES IN SCHEMA {q_schema} GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {TENANT_ROLE}"
        )
        await conn.execute(
            f"ALTER DEFAULT PRIVILEGES IN SCHEMA {q_schema} GRANT USAGE, SELECT ON SEQUENCES TO {TENANT_ROLE}"
        )

    # Enable Row-Level Security and create the policy on each present tenant-owned table only
    # when not already installed, keeping restarts lock-free.
    rls_rows = await conn.fetch(
        """SELECT c.relname, c.relrowsecurity FROM pg_class c
           JOIN pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = current_schema() AND c.relkind IN ('r', 'p')"""
    )
    rls_state = {str(r["relname"]): bool(r["relrowsecurity"]) for r in rls_rows}
    policy_rows = await conn.fetch(
        """SELECT tablename, qual, with_check FROM pg_policies
           WHERE schemaname = current_schema() AND policyname = 'tenant_isolation'"""
    )
    policy_state = {
        str(r["tablename"]): (str(r["qual"] or ""), str(r["with_check"] or ""))
        for r in policy_rows
    }
    for table in sorted(present_tables):
        if not rls_state.get(table):
            await conn.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        existing_policy = policy_state.get(table)
        if existing_policy and "current_tenant_id()" in existing_policy[0] and "current_tenant_id()" in existing_policy[1]:
            continue
        await conn.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {table}")
        await conn.execute(
            f"CREATE POLICY tenant_isolation ON {table} "
            f"FOR ALL TO {TENANT_ROLE} "
            f"USING (tenant_id = current_tenant_id()) "
            f"WITH CHECK (tenant_id = current_tenant_id())"
        )

    logger.info("Tenant isolation schema & RLS ensured across %d tables", len(present_tables))


__all__ = ["ALL_TENANT_TABLES", "ROOT_TENANT_TABLES", "TENANT_ROLE", "ensure_tenant_schema"]
