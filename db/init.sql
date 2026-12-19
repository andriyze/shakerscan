-- ShakerScan - PostgreSQL Schema
-- Open Source Edition (no auth, single-user)

CREATE TABLE app_schema_migrations (
    name TEXT PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================
-- TARGETS - Assets to scan
-- ============================================================
CREATE TABLE targets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    -- Target identification
    url TEXT UNIQUE NOT NULL,
    -- Host-level identity for web targets and full subject identity for Model Intake
    -- artifacts (auto-maintained by trg_targets_canonical_key below).
    canonical_key TEXT,
    name TEXT,
    root_domain TEXT,
    is_root BOOLEAN DEFAULT false,  -- true for root domains, false for subdomains

    -- Discovery metadata
    discovery_source TEXT DEFAULT 'manual',  -- manual, subfinder, gungnir-monitor, import, model-intake
    parent_target_id UUID REFERENCES targets(id) ON DELETE SET NULL,

    -- Scan configuration
    is_active BOOLEAN DEFAULT true,
    scan_options JSONB DEFAULT '{}',

    -- Ownership/accountability metadata for the exposure inventory
    -- (owner, environment, risk_tier, data_classification), mirroring
    -- ai_targets.metadata_json
    metadata_json JSONB NOT NULL DEFAULT '{}',

    -- Continuous ASM policy (docs §16 Phase 3/4): the background dispatcher
    -- auto-drains/refreshes this target's endpoint inventory when enabled.
    asm_enabled BOOLEAN NOT NULL DEFAULT false,
    asm_config JSONB NOT NULL DEFAULT '{}',   -- batch_size, stale_days, intervals, caps, time windows
    asm_last_test_at TIMESTAMPTZ,
    asm_last_recon_at TIMESTAMPTZ,

    -- Statistics (updated after each scan)
    last_scan_id UUID,
    last_scanned_at TIMESTAMPTZ,
    last_score INTEGER,
    last_grade TEXT,
    last_assurance_score INTEGER,
    total_scans INTEGER DEFAULT 0,
    active_findings_count INTEGER DEFAULT 0,

    -- Timestamps
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- Canonical de-dupe: a web target is the host asset, while a Model Intake target is
-- the exact artifact subject. Concrete web scheme/port origins stay on scans.
CREATE OR REPLACE FUNCTION targets_set_canonical_key() RETURNS trigger AS $$
DECLARE
    raw TEXT;
    authority TEXT;
    host_part TEXT;
    port_part TEXT;
    scheme_part TEXT;
BEGIN
    raw := lower(btrim(COALESCE(NEW.url, '')));
    scheme_part := substring(raw FROM '^(https?)://');
    raw := regexp_replace(raw, '^https?://', '');
    IF lower(COALESCE(NEW.discovery_source, '')) = 'model-intake' THEN
        NEW.canonical_key := 'artifact:' || rtrim(raw, '/');
    ELSE
        authority := regexp_replace(raw, '[/?#].*$', '');
        authority := regexp_replace(authority, '^.*@', '');
        IF authority ~ '^\[[^]]+\]' THEN
            host_part := substring(authority FROM '^\[([^]]+)\]');
            port_part := substring(authority FROM '^\[[^]]+\]:([0-9]+)$');
        ELSE
            host_part := regexp_replace(authority, ':[0-9]+$', '');
            port_part := substring(authority FROM ':([0-9]+)$');
        END IF;
        -- A port that is not the scheme's default is part of the asset: a service on
        -- https://host:8443 is not the application behind https://host.
        IF port_part IS NULL
           OR (scheme_part = 'https' AND port_part = '443')
           OR (scheme_part = 'http' AND port_part = '80')
           OR (scheme_part IS NULL AND port_part IN ('80', '443')) THEN
            port_part := NULL;
        END IF;
        host_part := rtrim(host_part, '.');
        IF host_part ~ '^www\.[^.]+\..+' THEN
            host_part := substring(host_part FROM 5);
        END IF;
        NEW.canonical_key := 'web:' || host_part
            || COALESCE(':' || port_part, '');
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER trg_targets_canonical_key
    BEFORE INSERT OR UPDATE OF url, discovery_source ON targets
    FOR EACH ROW EXECUTE FUNCTION targets_set_canonical_key();
CREATE UNIQUE INDEX idx_targets_canonical_key ON targets(canonical_key);

-- ============================================================
-- SCANS - Individual scan runs
-- ============================================================
CREATE TABLE scans (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    -- Target reference
    target_id UUID REFERENCES targets(id) ON DELETE SET NULL,
    target_url TEXT NOT NULL,

    -- Job tracking
    job_id TEXT UNIQUE,
    worker_id TEXT,
    executing_node_id UUID,
    execution_context JSONB NOT NULL DEFAULT '{}'::jsonb,
    scan_job_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    scan_job_digest TEXT,

    -- Status
    status TEXT NOT NULL DEFAULT 'pending',  -- pending, running, completed, failed
    progress INTEGER DEFAULT 0,  -- 0-100
    current_phase TEXT,  -- dns, tls, http, discovery, active, ai

    -- Scan configuration
    options JSONB DEFAULT '{}',
    scan_type TEXT DEFAULT 'quick',  -- quick, standard, thorough, full
    scan_generation TEXT NOT NULL DEFAULT 'legacy',
    policy_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    budget_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    budget_used_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    scan_action_plan_json JSONB,
    scan_action_plan_digest TEXT,
    scan_action_plan_schema TEXT,
    scan_continuation_allocation_json JSONB,
    scan_continuation_allocation_digest TEXT,
    scan_continuation_applied_at TIMESTAMPTZ,
    coverage_status TEXT,
    coverage_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- Root-domain hourly test budget state (api/domain_rate.py): waits, reductions, work class.
    domain_rate_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    run_kind TEXT NOT NULL DEFAULT 'web_dast',  -- web_dast, ai_api, ai_widget, ai_rag, ai_trace, ai_mcp, model_intake
    subject_ref TEXT,

    -- Results
    result JSONB,
    score INTEGER,
    grade TEXT,
    -- How much of the application was examined, scored independently of how bad the
    -- findings are. A clean scan that looked nowhere must not read as a safe one.
    assurance_score INTEGER,
    findings_count INTEGER DEFAULT 0,

    -- Delta (change detection)
    baseline_scan_id UUID REFERENCES scans(id) ON DELETE SET NULL,
    delta JSONB,

    -- Timing
    created_at TIMESTAMPTZ DEFAULT NOW(),
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    duration_seconds INTEGER,

    -- Error handling
    error_message TEXT,
    CONSTRAINT scans_run_kind_check CHECK (run_kind IN (
        'web_dast','ai_api','ai_widget','ai_rag','ai_trace','ai_mcp',
        'model_intake','device_posture','device_probe','device_web_dast'
    )),
    retry_count INTEGER DEFAULT 0,

    -- Parallel scan orchestration (parent/shard/merge fan-out)
    parent_scan_id UUID REFERENCES scans(id) ON DELETE SET NULL,
    scan_role TEXT NOT NULL DEFAULT 'standalone',  -- standalone, parent, shard
    shard_index INTEGER,
    shard_count INTEGER
);

-- Content-free checkpoints for the canonical fixed Scan graph. Private stage
-- outputs remain worker-local or in their dedicated evidence/receipt stores.
CREATE TABLE scan_stage_checkpoints (
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    job_id TEXT NOT NULL,
    stage_index SMALLINT NOT NULL CHECK (stage_index >= 0 AND stage_index < 32),
    stage_name TEXT NOT NULL CHECK (stage_name ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}$'),
    status TEXT NOT NULL CHECK (
        status IN ('completed','partial','skipped','failed','cancelled')
    ),
    execution_plan_digest TEXT NOT NULL CHECK (execution_plan_digest ~ '^[0-9a-f]{64}$'),
    target_binding_digest TEXT NOT NULL CHECK (target_binding_digest ~ '^[0-9a-f]{64}$'),
    history_digest TEXT NOT NULL CHECK (history_digest ~ '^[0-9a-f]{64}$'),
    stage_row_digest TEXT NOT NULL CHECK (stage_row_digest ~ '^[0-9a-f]{64}$'),
    stage_row_json JSONB NOT NULL CHECK (
        jsonb_typeof(stage_row_json) = 'object'
        AND stage_row_json - ARRAY[
            'index','name','enabled','status','reason','adapter',
            'capability_names','output_keys','elapsed_ms'
        ]::text[] = '{}'::jsonb
    ),
    worker_id TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (scan_id, job_id, stage_index),
    CONSTRAINT scan_stage_checkpoints_stage_unique
        UNIQUE (scan_id, job_id, stage_name)
);
CREATE INDEX idx_scan_stage_checkpoints_scan
    ON scan_stage_checkpoints(scan_id, updated_at DESC);

-- Immutable executable action graph. Observation bodies remain in private
-- manifests; this table is only the content-addressed scheduler index.
CREATE TABLE scan_capability_actions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    action_id TEXT NOT NULL,
    stage TEXT NOT NULL,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0 AND ordinal < 512),
    capability_name TEXT NOT NULL,
    adapter_name TEXT NOT NULL,
    adapter_version TEXT NOT NULL,
    output_schema TEXT NOT NULL,
    action_digest CHAR(64) NOT NULL CHECK (action_digest ~ '^[0-9a-f]{64}$'),
    execution_plan_digest CHAR(64) NOT NULL CHECK (execution_plan_digest ~ '^[0-9a-f]{64}$'),
    target_binding_digest CHAR(64) NOT NULL CHECK (target_binding_digest ~ '^[0-9a-f]{64}$'),
    input_binding_digest CHAR(64) NOT NULL CHECK (input_binding_digest ~ '^[0-9a-f]{64}$'),
    requested_budget JSONB NOT NULL CHECK (jsonb_typeof(requested_budget) = 'object'),
    placement_json JSONB NOT NULL CHECK (jsonb_typeof(placement_json) = 'object'),
    dependencies_json JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(dependencies_json) = 'array'),
    required BOOLEAN NOT NULL,
    supporting BOOLEAN NOT NULL,
    status TEXT NOT NULL DEFAULT 'planned' CHECK (status IN (
        'planned','leased','running','success','partial','skipped','blocked',
        'failed','cancelled','timed_out'
    )),
    reason_code TEXT,
    reservation_id TEXT,
    reservation_owner_kind TEXT GENERATED ALWAYS AS ('scan'::text) STORED,
    reservation_owner_id TEXT GENERATED ALWAYS AS (scan_id::text) STORED,
    receipt_id TEXT,
    receipt_hash CHAR(64),
    observation_manifest_id UUID,
    result_digest CHAR(64),
    result_json JSONB,
    receipt_json JSONB,
    backend_name TEXT,
    worker_id TEXT,
    lease_id UUID,
    lease_token_hash CHAR(64),
    lease_expires_at TIMESTAMPTZ,
    attempt INTEGER NOT NULL DEFAULT 0 CHECK (attempt >= 0),
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT scan_capability_actions_action_unique UNIQUE (scan_id, action_id),
    CONSTRAINT scan_capability_actions_ordinal_unique UNIQUE (scan_id, ordinal),
    CONSTRAINT scan_capability_actions_terminal_result_check CHECK (
        status NOT IN ('success','partial','failed','timed_out')
        OR (receipt_hash ~ '^[0-9a-f]{64}$' AND result_digest ~ '^[0-9a-f]{64}$')
    )
);
CREATE INDEX idx_scan_capability_actions_scan_status
    ON scan_capability_actions(scan_id, status, ordinal);
CREATE INDEX idx_scan_capability_actions_lease_expiry
    ON scan_capability_actions(lease_expires_at)
    WHERE status IN ('leased','running');
CREATE INDEX idx_scan_capability_actions_reservation
    ON scan_capability_actions(reservation_id)
    WHERE reservation_id IS NOT NULL;

CREATE TABLE scan_action_plan_revisions (
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    revision INTEGER NOT NULL CHECK (revision BETWEEN 0 AND 9),
    plan_digest CHAR(64) NOT NULL CHECK (plan_digest ~ '^[0-9a-f]{64}$'),
    parent_plan_digest CHAR(64) CHECK (
        parent_plan_digest IS NULL OR parent_plan_digest ~ '^[0-9a-f]{64}$'
    ),
    continuation_allocation_digest CHAR(64) CHECK (
        continuation_allocation_digest IS NULL
        OR continuation_allocation_digest ~ '^[0-9a-f]{64}$'
    ),
    revision_schema TEXT,
    discovery_result_digest CHAR(64) CHECK (
        discovery_result_digest IS NULL
        OR discovery_result_digest ~ '^[0-9a-f]{64}$'
    ),
    work_manifest_refs_json JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (
        jsonb_typeof(work_manifest_refs_json) = 'array'
    ),
    continuation_plan_digest CHAR(64) CHECK (
        continuation_plan_digest IS NULL
        OR continuation_plan_digest ~ '^[0-9a-f]{64}$'
    ),
    revision_digest CHAR(64) CHECK (
        revision_digest IS NULL OR revision_digest ~ '^[0-9a-f]{64}$'
    ),
    plan_json JSONB NOT NULL CHECK (jsonb_typeof(plan_json) = 'object'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (scan_id, revision),
    UNIQUE (scan_id, plan_digest),
    CONSTRAINT scan_action_plan_revisions_multi_round_shape_check CHECK (
        (
            revision=0
            AND parent_plan_digest IS NULL
            AND continuation_allocation_digest IS NULL
            AND discovery_result_digest IS NULL
            AND work_manifest_refs_json='[]'::jsonb
            AND continuation_plan_digest IS NULL
        )
        OR
        (
            revision BETWEEN 1 AND 9
            AND parent_plan_digest IS NOT NULL
            AND continuation_allocation_digest IS NOT NULL
            AND discovery_result_digest IS NOT NULL
            AND jsonb_array_length(work_manifest_refs_json) > 0
            AND continuation_plan_digest IS NOT NULL
        )
    )
);

CREATE TABLE scan_work_manifests (
    id UUID PRIMARY KEY,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('endpoint','candidate','request','template')),
    schema_version TEXT NOT NULL,
    content_schema TEXT NOT NULL,
    target_binding_digest CHAR(64) NOT NULL CHECK (target_binding_digest ~ '^[0-9a-f]{64}$'),
    source_action_ids JSONB NOT NULL CHECK (jsonb_typeof(source_action_ids)='array'),
    status TEXT NOT NULL CHECK (status IN ('complete','partial','cancelled')),
    reason_code TEXT,
    entry_count INTEGER NOT NULL CHECK (entry_count >= 0 AND entry_count <= 100000),
    manifest_digest CHAR(64) NOT NULL CHECK (manifest_digest ~ '^[0-9a-f]{64}$'),
    content_json JSONB NOT NULL CHECK (jsonb_typeof(content_json)='object'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT scan_work_manifest_identity_unique UNIQUE (scan_id, kind, manifest_digest),
    CONSTRAINT scan_work_manifest_reason_check CHECK (
        (status='complete' AND reason_code IS NULL)
        OR (status<>'complete' AND reason_code IS NOT NULL)
    )
);
CREATE INDEX idx_scan_work_manifests_scan_kind
    ON scan_work_manifests(scan_id, kind, created_at DESC);

CREATE TABLE scan_observation_manifests (
    id UUID PRIMARY KEY,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    action_id TEXT NOT NULL,
    capability_name TEXT NOT NULL,
    output_schema TEXT NOT NULL,
    manifest_digest CHAR(64) NOT NULL CHECK (manifest_digest ~ '^[0-9a-f]{64}$'),
    content_sha256 CHAR(64) NOT NULL CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),
    observation_count INTEGER NOT NULL CHECK (observation_count >= 0 AND observation_count <= 100000),
    size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0 AND size_bytes <= 67108864),
    object_key TEXT NOT NULL,
    manifest_json JSONB NOT NULL CHECK (jsonb_typeof(manifest_json)='object'),
    observations_json JSONB NOT NULL CHECK (jsonb_typeof(observations_json)='array'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT scan_observation_identity_unique UNIQUE (scan_id, action_id, content_sha256)
);
CREATE INDEX idx_scan_observation_manifests_scan_action
    ON scan_observation_manifests(scan_id, action_id, created_at DESC);

-- ============================================================
-- AI TARGETS - Chat/RAG/agent/MCP surfaces for AI Gate scans
-- ============================================================
CREATE TABLE ai_targets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    name TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT 'api_chat',
    endpoint_url TEXT UNIQUE NOT NULL,
    method TEXT NOT NULL DEFAULT 'POST',
    headers_template JSONB NOT NULL DEFAULT '{}',
    request_template JSONB NOT NULL DEFAULT '{}',
    response_path TEXT,
    streaming_mode TEXT NOT NULL DEFAULT 'json',
    rate_limit_rps INTEGER,
    token_budget INTEGER,
    request_budget INTEGER,
    production_mode BOOLEAN DEFAULT false,

    last_scanned_at TIMESTAMPTZ,
    last_scan_id UUID REFERENCES scans(id) ON DELETE SET NULL,
    metadata_json JSONB NOT NULL DEFAULT '{}',
    is_active BOOLEAN DEFAULT true,

    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),

    CONSTRAINT ai_targets_target_type_check
        CHECK (target_type IN ('api_chat', 'widget', 'rag', 'agent_trace', 'mcp_trace')),
    CONSTRAINT ai_targets_method_check
        CHECK (method IN ('GET', 'POST', 'PUT', 'PATCH')),
    CONSTRAINT ai_targets_streaming_mode_check
        CHECK (streaming_mode IN ('json', 'sse'))
);

CREATE TABLE ai_target_credentials (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    ai_target_id UUID UNIQUE NOT NULL REFERENCES ai_targets(id) ON DELETE CASCADE,
    auth_kind TEXT NOT NULL DEFAULT 'none',
    header_name TEXT,
    secret_value TEXT,
    secret_preview TEXT,
    metadata_json JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    rotated_at TIMESTAMPTZ,

    CONSTRAINT ai_target_credentials_auth_kind_check
        CHECK (auth_kind IN (
            'none', 'bearer', 'api_key_header', 'custom_header',
            'basic_auth', 'cookie', 'multi_header', 'query_param'
        ))
);

-- Canonical target-bound credentials shared by Scan and Hunt. Secret material is
-- stored only in immutable encrypted versions; public profile rows are content-free.
CREATE TABLE credential_profiles (
    id UUID PRIMARY KEY,
    target_kind TEXT NOT NULL CHECK (target_kind IN ('web','api','network','device')),
    target_id UUID NOT NULL,
    name TEXT NOT NULL,
    auth_kind TEXT NOT NULL CHECK (auth_kind IN (
        'authorization_header','bearer_token','api_key_header','cookie','basic_auth',
        'form_login','oauth_client_credentials','oauth_password','json_login','custom_headers','query_parameter',
        'ssh_password','ssh_private_key','ssh_private_key_with_passphrase'
    )),
    principal_label TEXT,
    principal_slot TEXT NOT NULL CHECK (principal_slot IN ('primary','secondary','service','ssh')),
    configuration_json JSONB NOT NULL CHECK (jsonb_typeof(configuration_json) = 'object'),
    current_version INTEGER NOT NULL DEFAULT 1 CHECK (current_version > 0),
    record_version INTEGER NOT NULL DEFAULT 1 CHECK (record_version > 0),
    is_active BOOLEAN NOT NULL DEFAULT true,
    expires_at TIMESTAMPTZ,
    rotated_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT credential_profiles_target_name_unique
        UNIQUE (target_kind, target_id, name),
    CONSTRAINT credential_profiles_id_target_unique
        UNIQUE (id, target_kind, target_id),
    CONSTRAINT credential_profiles_id_auth_unique
        UNIQUE (id, auth_kind),
    CONSTRAINT credential_profiles_expiry_check
        CHECK (expires_at IS NULL OR expires_at > created_at)
);
CREATE UNIQUE INDEX idx_credential_profiles_target_name_ci
    ON credential_profiles(target_kind, target_id, lower(name));
CREATE INDEX idx_credential_profiles_target_active
    ON credential_profiles(target_kind, target_id, is_active, expires_at);

CREATE TABLE credential_profile_versions (
    profile_id UUID NOT NULL,
    version INTEGER NOT NULL CHECK (version > 0),
    auth_kind TEXT NOT NULL,
    encrypted_secret TEXT NOT NULL CHECK (encrypted_secret LIKE 'enc:fernet:%'),
    encrypted_metadata TEXT NOT NULL CHECK (encrypted_metadata LIKE 'enc:fernet:%'),
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (profile_id, version),
    CONSTRAINT credential_profile_versions_profile_auth_fk
        FOREIGN KEY (profile_id, auth_kind)
        REFERENCES credential_profiles(id, auth_kind) ON DELETE CASCADE
);

CREATE TABLE credential_profile_bindings (
    id UUID PRIMARY KEY,
    profile_id UUID NOT NULL REFERENCES credential_profiles(id) ON DELETE CASCADE,
    binding_kind TEXT NOT NULL CHECK (binding_kind IN ('target','scan','hunt')),
    binding_id TEXT NOT NULL,
    allowed_capabilities JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(allowed_capabilities) = 'array'),
    is_active BOOLEAN NOT NULL DEFAULT true,
    -- A 'target' binding other than the profile's own target is a share an operator granted.
    granted_by TEXT,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT credential_profile_bindings_unique
        UNIQUE (profile_id, binding_kind, binding_id)
);
CREATE INDEX idx_credential_profile_bindings_consumer
    ON credential_profile_bindings(binding_kind, binding_id, is_active);

CREATE TABLE auth_sessions (
    id UUID PRIMARY KEY,
    owner_kind TEXT NOT NULL CHECK (owner_kind IN ('scan','hunt')),
    owner_id UUID NOT NULL,
    target_kind TEXT NOT NULL CHECK (target_kind IN ('web','api','network','device')),
    target_id UUID NOT NULL,
    target_binding_digest TEXT NOT NULL CHECK (
        target_binding_digest ~ '^[0-9a-f]{64}$'
    ),
    service_origin TEXT,
    profile_id UUID NOT NULL REFERENCES credential_profiles(id) ON DELETE CASCADE,
    profile_version INTEGER NOT NULL CHECK (profile_version > 0),
    principal_slot TEXT NOT NULL CHECK (
        principal_slot IN ('primary','secondary','service')
    ),
    principal_label TEXT,
    auth_kind TEXT NOT NULL CHECK (
        auth_kind IN ('form_login','oauth_client_credentials','oauth_password','json_login')
    ),
    compatible_capabilities JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (
        jsonb_typeof(compatible_capabilities) = 'array'
    ),
    encrypted_headers TEXT NOT NULL CHECK (
        encrypted_headers LIKE 'enc:fernet:%'
    ),
    status TEXT NOT NULL DEFAULT 'active' CHECK (
        status IN ('active','revoked','expired')
    ),
    established_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    refresh_after TIMESTAMPTZ NOT NULL,
    last_refreshed_at TIMESTAMPTZ,
    refresh_count INTEGER NOT NULL DEFAULT 0 CHECK (refresh_count >= 0),
    revoked_at TIMESTAMPTZ,
    revocation_reason TEXT,
    evidence_receipt_digest TEXT NOT NULL CHECK (
        evidence_receipt_digest ~ '^[0-9a-f]{64}$'
    ),
    evidence_receipt_id UUID,
    source_action_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT auth_sessions_expiry_check CHECK (
        established_at < expires_at
        AND refresh_after >= established_at
        AND refresh_after < expires_at
    )
);
CREATE INDEX idx_auth_sessions_owner_active
    ON auth_sessions(owner_kind, owner_id, principal_slot, status, expires_at);
CREATE INDEX idx_auth_sessions_profile_active
    ON auth_sessions(profile_id, profile_version, status, expires_at);

INSERT INTO app_schema_migrations(name)
VALUES ('v2_credential_profiles_v1')
ON CONFLICT (name) DO NOTHING;

INSERT INTO app_schema_migrations(name)
VALUES ('v2_credential_query_parameter_v1')
ON CONFLICT (name) DO NOTHING;
INSERT INTO app_schema_migrations(name)
VALUES ('v2_credential_profile_grants_v1')
ON CONFLICT (name) DO NOTHING;

INSERT INTO app_schema_migrations(name)
VALUES ('v2_auth_sessions_v1')
ON CONFLICT (name) DO NOTHING;

ALTER TABLE scans
ADD COLUMN ai_target_id UUID REFERENCES ai_targets(id) ON DELETE SET NULL;

-- ============================================================
-- CONNECTED DEVICES - Network-connected device posture assets
-- ============================================================
CREATE TABLE device_policies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,
    description TEXT,
    device_class TEXT NOT NULL DEFAULT 'generic',
    environment TEXT NOT NULL DEFAULT 'production',
    rules JSONB NOT NULL DEFAULT '[]'::jsonb,
    is_builtin BOOLEAN NOT NULL DEFAULT false,
    is_active BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO device_policies (name, description, device_class, rules, is_builtin)
VALUES (
    'connected-device-default-v1',
    'Safe baseline: forbid cleartext administration, flag unknown services, and require secure SSH.',
    'generic',
    '[
      {"action":"deny","transport":"tcp","ports":[23,2323],"service":"any","severity":"critical","reason":"Cleartext remote administration is forbidden."},
      {"action":"deny","transport":"tcp","ports":[21],"service":"any","severity":"high","reason":"Cleartext file transfer is forbidden."},
      {"action":"require","transport":"tcp","service":"ssh","requirements":{"password_auth":false,"weak_algorithms":false},"severity":"high"},
      {"action":"allow","transport":"tcp","service":"http","encrypted":false,"severity":"medium"},
      {"action":"allow","transport":"tcp","service":"https","encrypted":true},
      {"action":"review","transport":"any","service":"unknown","severity":"medium","reason":"An unclassified listening service requires review."}
    ]'::jsonb,
    true
)
ON CONFLICT (name) DO NOTHING;

INSERT INTO device_policies (name, description, device_class, rules, is_builtin)
VALUES
(
    'connected-device-default-v2',
    'Fail-closed generic baseline: block cleartext administration, require hardened SSH, review cleartext web and unknown services.',
    'generic',
    '[
      {"action":"deny","transport":"tcp","ports":[23,2323],"service":"any","severity":"critical","reason":"Cleartext remote administration is forbidden."},
      {"action":"deny","transport":"tcp","ports":[21],"service":"any","severity":"high","reason":"Cleartext file transfer is forbidden."},
      {"action":"require","transport":"tcp","service":"ssh","requirements":{"password_auth":false,"weak_algorithms":false,"publickey_auth":true},"severity":"high"},
      {"action":"allow","transport":"tcp","service":"https","encrypted":true},
      {"action":"review","transport":"tcp","service":"http","encrypted":false,"severity":"medium","reason":"Cleartext device management should be isolated or upgraded to HTTPS."},
      {"action":"review","transport":"any","service":"unknown","severity":"medium","reason":"An unclassified listening service requires review."}
    ]'::jsonb,
    true
),
(
    'media-device-baseline-v1',
    'Smart TV, streaming, and conference display service baseline.',
    'media',
    '[
      {"action":"deny","transport":"tcp","ports":[21,23,2323],"service":"any","severity":"critical","reason":"Legacy cleartext administration is forbidden."},
      {"action":"require","transport":"tcp","service":"ssh","requirements":{"password_auth":false,"weak_algorithms":false,"publickey_auth":true},"severity":"high"},
      {"action":"allow","transport":"tcp","service":"https","encrypted":true},
      {"action":"review","transport":"tcp","service":"http","encrypted":false,"severity":"medium","reason":"Cleartext media-device web management requires network isolation."},
      {"action":"allow","transport":"udp","ports":[1900],"service":"upnp"},
      {"action":"allow","transport":"udp","ports":[5353],"service":"mdns"},
      {"action":"review","transport":"any","service":"unknown","severity":"medium","reason":"Unexpected media-device service."}
    ]'::jsonb,
    true
),
(
    'camera-baseline-v1',
    'IP camera and video endpoint baseline.',
    'camera',
    '[
      {"action":"deny","transport":"tcp","ports":[21,23,2323],"service":"any","severity":"critical","reason":"Legacy cleartext administration is forbidden."},
      {"action":"require","transport":"tcp","service":"ssh","requirements":{"password_auth":false,"weak_algorithms":false,"publickey_auth":true},"severity":"high"},
      {"action":"allow","transport":"tcp","service":"https","encrypted":true},
      {"action":"review","transport":"tcp","service":"http","encrypted":false,"severity":"high","reason":"Camera management traffic is unencrypted."},
      {"action":"review","transport":"tcp","service":"rtsp","severity":"medium","reason":"Confirm RTSP authentication and network isolation."},
      {"action":"review","transport":"any","service":"unknown","severity":"high","reason":"Unexpected camera service."}
    ]'::jsonb,
    true
),
(
    'printer-baseline-v1',
    'Printer and multifunction-device baseline.',
    'printer',
    '[
      {"action":"deny","transport":"tcp","ports":[21,23,2323],"service":"any","severity":"high","reason":"Legacy cleartext administration is forbidden."},
      {"action":"require","transport":"tcp","service":"ssh","requirements":{"password_auth":false,"weak_algorithms":false,"publickey_auth":true},"severity":"high"},
      {"action":"allow","transport":"tcp","service":"https","encrypted":true},
      {"action":"review","transport":"tcp","service":"http","encrypted":false,"severity":"medium","reason":"Printer management is unencrypted."},
      {"action":"review","transport":"tcp","ports":[631,9100],"service":"any","severity":"low","reason":"Confirm print service access is limited to print networks."},
      {"action":"review","transport":"udp","ports":[161],"service":"snmp","severity":"medium","reason":"Confirm SNMPv3 and restricted management access."},
      {"action":"review","transport":"any","service":"unknown","severity":"medium","reason":"Unexpected printer service."}
    ]'::jsonb,
    true
),
(
    'network-appliance-baseline-v1',
    'Router, access point, NAS, and network appliance baseline.',
    'router',
    '[
      {"action":"deny","transport":"tcp","ports":[21,23,2323],"service":"any","severity":"critical","reason":"Legacy cleartext administration is forbidden."},
      {"action":"require","transport":"tcp","service":"ssh","requirements":{"password_auth":false,"weak_algorithms":false,"publickey_auth":true},"severity":"high"},
      {"action":"allow","transport":"tcp","service":"https","encrypted":true},
      {"action":"review","transport":"tcp","service":"http","encrypted":false,"severity":"high","reason":"Network appliance management is unencrypted."},
      {"action":"allow","transport":"any","ports":[53],"service":"domain"},
      {"action":"review","transport":"udp","ports":[161],"service":"snmp","severity":"medium","reason":"Confirm SNMPv3 and management-plane isolation."},
      {"action":"review","transport":"any","service":"unknown","severity":"high","reason":"Unexpected network appliance service."}
    ]'::jsonb,
    true
)
ON CONFLICT (name) DO NOTHING;

CREATE TABLE device_targets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    primary_locator TEXT NOT NULL,
    device_class TEXT NOT NULL DEFAULT 'generic',
    manufacturer TEXT,
    model TEXT,
    firmware_version TEXT,
    stable_identity TEXT,
    identity_confidence TEXT NOT NULL DEFAULT 'low',
    environment TEXT NOT NULL DEFAULT 'production',
    policy_id UUID REFERENCES device_policies(id) ON DELETE SET NULL,
    sensor_affinity TEXT,
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_scanned_at TIMESTAMPTZ,
    last_scan_id UUID REFERENCES scans(id) ON DELETE SET NULL,
    last_score INTEGER,
    last_grade TEXT,
    active_findings_count INTEGER NOT NULL DEFAULT 0,
    locator_generation INTEGER NOT NULL DEFAULT 1,
    is_active BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT device_targets_identity_confidence_check CHECK (identity_confidence IN ('low','medium','high','verified'))
);
CREATE UNIQUE INDEX idx_device_targets_active_locator
ON device_targets(primary_locator) WHERE is_active=true;

CREATE TABLE device_interfaces (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    device_target_id UUID NOT NULL REFERENCES device_targets(id) ON DELETE CASCADE,
    interface_type TEXT NOT NULL DEFAULT 'network',
    locator_type TEXT NOT NULL DEFAULT 'ip',
    locator TEXT NOT NULL,
    mac_address TEXT,
    hostname TEXT,
    network_zone TEXT,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    CONSTRAINT device_interfaces_locator_unique UNIQUE (device_target_id, interface_type, locator_type, locator)
);

CREATE TABLE device_locator_history (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    device_target_id UUID NOT NULL REFERENCES device_targets(id) ON DELETE CASCADE,
    previous_locator TEXT,
    locator TEXT NOT NULL,
    locator_type TEXT NOT NULL,
    change_reason TEXT,
    change_source TEXT NOT NULL DEFAULT 'operator',
    changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_device_locator_history_device
ON device_locator_history(device_target_id, changed_at DESC);

INSERT INTO device_locator_history (
    device_target_id, previous_locator, locator, locator_type, change_reason, change_source
)
SELECT id, NULL, primary_locator,
       CASE WHEN primary_locator ~ '^([0-9]{1,3}\.){3}[0-9]{1,3}$' OR primary_locator LIKE '%:%' THEN 'ip' ELSE 'hostname' END,
       'Initial registered locator', 'registration'
FROM device_targets;

CREATE TABLE device_credential_profiles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    device_target_id UUID NOT NULL REFERENCES device_targets(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    auth_kind TEXT NOT NULL,
    username TEXT,
    secret_value TEXT NOT NULL,
    secret_preview TEXT,
    login_path TEXT,
    port INTEGER CHECK (port IS NULL OR port BETWEEN 1 AND 65535),
    expires_at TIMESTAMPTZ,
    is_active BOOLEAN NOT NULL DEFAULT true,
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    rotated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT device_credential_profiles_kind_check CHECK (auth_kind IN (
        'ssh_password','ssh_private_key','web_authorization_header','web_cookie','web_form'
    )),
    CONSTRAINT device_credential_profiles_name_unique UNIQUE (device_target_id, name)
);
CREATE INDEX idx_device_credential_profiles_active
ON device_credential_profiles(device_target_id, is_active, expires_at);

CREATE TABLE device_request_collections (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    device_target_id UUID NOT NULL REFERENCES device_targets(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    format TEXT NOT NULL DEFAULT 'postman_collection',
    document_sha256 TEXT NOT NULL,
    encrypted_payload TEXT NOT NULL,
    summary_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_active BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT device_request_collections_format_check CHECK (format IN ('postman_collection','har','openapi')),
    CONSTRAINT device_request_collections_name_unique UNIQUE (device_target_id, name)
);
CREATE INDEX idx_device_request_collections_active
ON device_request_collections(device_target_id, is_active, updated_at DESC);

CREATE TABLE request_collections (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id UUID REFERENCES targets(id) ON DELETE CASCADE,
    device_target_id UUID REFERENCES device_targets(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    format TEXT NOT NULL,
    schema_version TEXT NOT NULL DEFAULT 'request-collection/v2',
    encrypted_payload TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    request_count INTEGER NOT NULL DEFAULT 0,
    safe_request_count INTEGER NOT NULL DEFAULT 0,
    potentially_mutating_request_count INTEGER NOT NULL DEFAULT 0,
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_active BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT request_collections_target_check CHECK (
        (target_id IS NOT NULL AND device_target_id IS NULL) OR
        (device_target_id IS NOT NULL AND target_id IS NULL)
    ),
    CONSTRAINT request_collections_target_name_unique UNIQUE NULLS NOT DISTINCT (target_id, device_target_id, name)
);
CREATE INDEX idx_request_collections_web ON request_collections(target_id, updated_at DESC) WHERE target_id IS NOT NULL AND is_active=true;
CREATE INDEX idx_request_collections_device ON request_collections(device_target_id, updated_at DESC) WHERE device_target_id IS NOT NULL AND is_active=true;

CREATE TABLE request_collection_requests (
    collection_id UUID NOT NULL REFERENCES request_collections(id) ON DELETE CASCADE,
    request_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    folder TEXT,
    name TEXT,
    method TEXT NOT NULL,
    redacted_url TEXT,
    normalized_path TEXT,
    body_mode TEXT,
    auth_type TEXT,
    tags_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    content_type TEXT,
    body_field_names_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    safe_method BOOLEAN NOT NULL DEFAULT false,
    supported BOOLEAN NOT NULL DEFAULT true,
    PRIMARY KEY (collection_id, request_id)
);
CREATE INDEX idx_request_collection_requests_page ON request_collection_requests(collection_id, ordinal);

CREATE TABLE request_collection_environments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    collection_id UUID NOT NULL REFERENCES request_collections(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    encrypted_payload TEXT NOT NULL CHECK (encrypted_payload LIKE 'enc:fernet:%'),
    payload_sha256 TEXT NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
    variable_count INTEGER NOT NULL DEFAULT 0 CHECK (variable_count >= 0),
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(metadata_json) = 'object'),
    is_active BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT request_collection_environments_name_unique UNIQUE (collection_id, name),
    CONSTRAINT request_collection_environments_identity_unique UNIQUE (id, collection_id)
);
CREATE INDEX idx_request_collection_environments_active
ON request_collection_environments(collection_id, is_active, lower(name));

CREATE TABLE request_collection_bindings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    collection_id UUID NOT NULL REFERENCES request_collections(id) ON DELETE CASCADE,
    target_kind TEXT NOT NULL CHECK (target_kind IN ('web','api','device')),
    target_id UUID NOT NULL,
    allowed_origins JSONB NOT NULL CHECK (jsonb_typeof(allowed_origins) = 'array' AND jsonb_array_length(allowed_origins) > 0),
    environment_id UUID,
    is_active BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT request_collection_bindings_target_unique UNIQUE (collection_id, target_kind, target_id),
    CONSTRAINT request_collection_bindings_identity_unique UNIQUE (id, collection_id),
    CONSTRAINT request_collection_bindings_environment_fk FOREIGN KEY (environment_id, collection_id)
        REFERENCES request_collection_environments(id, collection_id)
);
CREATE INDEX idx_request_collection_bindings_target
ON request_collection_bindings(target_kind, target_id, is_active);

CREATE TABLE request_collection_selections (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    collection_id UUID NOT NULL REFERENCES request_collections(id) ON DELETE CASCADE,
    binding_id UUID NOT NULL,
    name TEXT NOT NULL,
    replay_policy TEXT NOT NULL CHECK (
        replay_policy IN ('discovery_only','safe_reads','safe_authentication','confirmed_active')
    ),
    selector_json JSONB NOT NULL CHECK (jsonb_typeof(selector_json) = 'object'),
    selection_digest TEXT NOT NULL CHECK (selection_digest ~ '^[0-9a-f]{64}$'),
    selected_request_count INTEGER NOT NULL DEFAULT 0 CHECK (selected_request_count >= 0),
    selected_mutating_count INTEGER NOT NULL DEFAULT 0 CHECK (selected_mutating_count >= 0),
    is_active BOOLEAN NOT NULL DEFAULT true,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT request_collection_selections_binding_fk FOREIGN KEY (binding_id, collection_id)
        REFERENCES request_collection_bindings(id, collection_id) ON DELETE CASCADE
);
CREATE INDEX idx_request_collection_selections_active
ON request_collection_selections(collection_id, binding_id, is_active, lower(name));
CREATE UNIQUE INDEX idx_request_collection_selections_current_name
ON request_collection_selections(binding_id, lower(name))
WHERE is_active=true AND revoked_at IS NULL;

-- Browser-capture batches (2.11): api/capture/schema.py, installed by the startup migration too.
CREATE TABLE request_collection_capture_batches (
    collection_id UUID NOT NULL REFERENCES request_collections(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL CHECK (seq >= 1),
    batch_sha256 TEXT NOT NULL CHECK (batch_sha256 ~ '^[0-9a-f]{64}$'),
    first_ordinal INTEGER NOT NULL CHECK (first_ordinal >= 0),
    entry_count INTEGER NOT NULL DEFAULT 0 CHECK (entry_count >= 0),
    stored_bytes BIGINT NOT NULL DEFAULT 0 CHECK (stored_bytes >= 0),
    encrypted_entries TEXT
        CHECK (encrypted_entries IS NULL OR encrypted_entries LIKE 'enc:fernet:%'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (collection_id, seq)
);

CREATE TABLE device_credential_attempts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    device_target_id UUID NOT NULL REFERENCES device_targets(id) ON DELETE CASCADE,
    credential_profile_id UUID NOT NULL REFERENCES device_credential_profiles(id) ON DELETE CASCADE,
    scan_id UUID REFERENCES scans(id) ON DELETE SET NULL,
    outcome TEXT NOT NULL,
    attempted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT device_credential_attempts_outcome_check CHECK (outcome IN ('succeeded','rejected','error')),
    CONSTRAINT device_credential_attempts_scan_profile_unique UNIQUE (scan_id, credential_profile_id)
);
CREATE INDEX idx_device_credential_attempts_profile_time
ON device_credential_attempts(credential_profile_id, attempted_at DESC);

ALTER TABLE scans
ADD COLUMN device_target_id UUID REFERENCES device_targets(id) ON DELETE SET NULL;

CREATE TABLE device_services (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    device_target_id UUID NOT NULL REFERENCES device_targets(id) ON DELETE CASCADE,
    scan_id UUID REFERENCES scans(id) ON DELETE SET NULL,
    interface_id UUID REFERENCES device_interfaces(id) ON DELETE SET NULL,
    transport TEXT NOT NULL,
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    state TEXT NOT NULL DEFAULT 'open',
    service_name TEXT NOT NULL DEFAULT 'unknown',
    product TEXT,
    version TEXT,
    cpe TEXT,
    encrypted BOOLEAN,
    web_origin TEXT,
    policy_disposition TEXT,
    policy_reason TEXT,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    CONSTRAINT device_services_identity_unique UNIQUE (device_target_id, transport, port),
    CONSTRAINT device_services_transport_check CHECK (transport IN ('tcp','udp')),
    CONSTRAINT device_services_state_check CHECK (state IN ('open','open|filtered','not_observed')),
    CONSTRAINT device_services_policy_disposition_check CHECK (
        policy_disposition IS NULL OR policy_disposition IN ('allow','deny','review','require','not_evaluated')
    )
);

CREATE TABLE device_agent_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    device_target_id UUID NOT NULL REFERENCES device_targets(id) ON DELETE CASCADE,
    objective TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'awaiting_planner',
    planner_mode TEXT NOT NULL DEFAULT 'agent',
    safety_profile TEXT NOT NULL DEFAULT 'safe_remote',
    max_turns INTEGER NOT NULL DEFAULT 12 CHECK (max_turns BETWEEN 1 AND 30),
    approval_receipt_id UUID,
    state JSONB NOT NULL DEFAULT '{}'::jsonb,
    planning_token UUID,
    stop_reason TEXT,
    result JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_by TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT device_agent_runs_status_check CHECK (
        status IN ('awaiting_planner','planning','completed','cancelled','failed')
    ),
    CONSTRAINT device_agent_runs_safety_check CHECK (
        safety_profile IN ('observe_only','safe_remote','authenticated_active','lab_invasive')
    ),
    CONSTRAINT device_agent_runs_planner_mode_check CHECK (planner_mode IN ('agent'))
);

CREATE INDEX idx_device_agent_runs_device
ON device_agent_runs(device_target_id, created_at DESC);

CREATE INDEX idx_device_agent_runs_status
ON device_agent_runs(status, updated_at DESC);

CREATE UNIQUE INDEX idx_device_agent_runs_one_active_per_device
ON device_agent_runs(device_target_id)
WHERE status IN ('awaiting_planner','planning');

CREATE TABLE device_agent_actions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id UUID NOT NULL REFERENCES device_agent_runs(id) ON DELETE CASCADE,
    device_target_id UUID NOT NULL REFERENCES device_targets(id) ON DELETE CASCADE,
    tool_name TEXT NOT NULL,
    tool_tier INTEGER NOT NULL CHECK (tool_tier BETWEEN 0 AND 3),
    fragility_cost INTEGER NOT NULL DEFAULT 0 CHECK (fragility_cost BETWEEN 0 AND 100),
    rationale TEXT,
    evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    outcome TEXT NOT NULL CHECK (outcome IN ('completed','blocked','failed')),
    result_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_device_agent_actions_run
ON device_agent_actions(run_id, created_at);
CREATE INDEX idx_device_agent_actions_device_day
ON device_agent_actions(device_target_id, created_at DESC);

-- Canonical Hunt V2 runtime. The external AI owns planning; this table stores only authority,
-- budgets, durable observations, capability receipts, candidates, and the final debrief.
CREATE TABLE hunt_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_kind TEXT NOT NULL CHECK (target_kind IN ('web','api','device','network')),
    target_id UUID REFERENCES targets(id) ON DELETE CASCADE,
    device_target_id UUID REFERENCES device_targets(id) ON DELETE CASCADE,
    objective TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active' CHECK (
        status IN ('created','active','awaiting_planner','completed','cancelled','failed','budget_exhausted')
    ),
    budget_revision INTEGER NOT NULL DEFAULT 0,
    budget_profile TEXT NOT NULL DEFAULT 'balanced' CHECK (budget_profile IN ('fast','balanced','thorough')),
    policy_json JSONB NOT NULL DEFAULT '{"allow_oob_interactions":false}'::jsonb,
    budget_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    budget_used_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    context_pack JSONB NOT NULL DEFAULT '{}'::jsonb,
    notes JSONB NOT NULL DEFAULT '[]'::jsonb,
    final_debrief JSONB NOT NULL DEFAULT '{}'::jsonb,
    approval_receipt_id UUID,
    stop_reason TEXT,
    created_by TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    CONSTRAINT hunt_runs_target_check CHECK (
        (target_kind IN ('web','api','network') AND target_id IS NOT NULL AND device_target_id IS NULL) OR
        (target_kind='device' AND device_target_id IS NOT NULL AND target_id IS NULL)
    )
);
CREATE INDEX idx_hunt_runs_web ON hunt_runs(target_id, created_at DESC) WHERE target_id IS NOT NULL;
CREATE INDEX idx_hunt_runs_device ON hunt_runs(device_target_id, created_at DESC) WHERE device_target_id IS NOT NULL;
CREATE INDEX idx_hunt_runs_status ON hunt_runs(status, updated_at DESC);

CREATE TABLE hunt_actions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    hunt_run_id UUID NOT NULL REFERENCES hunt_runs(id) ON DELETE CASCADE,
    capability_name TEXT NOT NULL,
    status TEXT NOT NULL CONSTRAINT hunt_actions_status_check CHECK (status IN (
        'reserved','running','completed','blocked','cancelled','failed','partial','awaiting_permission'
    )),
    input_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    result_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    private_http_result TEXT CHECK (private_http_result IS NULL OR private_http_result LIKE 'enc:fernet:%'),
    -- Which planner session of the Hunt made the call (api/hunt/planner_slots.py); NULL is the lead.
    planner_slot TEXT CHECK (planner_slot IS NULL OR planner_slot ~ '^[a-z][a-z0-9_-]{0,31}$'),
    receipt_id UUID,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    timeline_at TIMESTAMPTZ DEFAULT clock_timestamp(),
    completed_at TIMESTAMPTZ
);
CREATE INDEX idx_hunt_actions_run ON hunt_actions(hunt_run_id, started_at);

-- Operator budget history does not reset the traffic ledger.
CREATE TABLE hunt_budget_amendments (
    id UUID PRIMARY KEY,
    hunt_run_id UUID NOT NULL REFERENCES hunt_runs(id) ON DELETE CASCADE,
    revision INTEGER NOT NULL CHECK (revision > 0),
    request_key_sha256 TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    limits_before JSONB NOT NULL,
    limits_after JSONB NOT NULL,
    used_snapshot JSONB NOT NULL,
    reason TEXT NOT NULL,
    status_before TEXT NOT NULL,
    status_after TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (hunt_run_id, revision),
    UNIQUE (hunt_run_id, request_key_sha256)
);

-- Methodology lifecycle is separate from the planner context so the complete catalog and
-- historical event stream never consume the model's working context.
CREATE TABLE hunt_skill_archive (
    hunt_run_id UUID NOT NULL REFERENCES hunt_runs(id) ON DELETE CASCADE,
    skill_id TEXT NOT NULL,
    skill_version TEXT NOT NULL,
    body_sha256 TEXT NOT NULL,
    body TEXT NOT NULL,
    archived_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (hunt_run_id, skill_id, skill_version, body_sha256),
    CHECK (body_sha256 = encode(sha256(convert_to(body, 'UTF8')), 'hex'))
);

CREATE TABLE hunt_skill_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    hunt_run_id UUID NOT NULL REFERENCES hunt_runs(id) ON DELETE CASCADE,
    skill_id TEXT NOT NULL,
    event_type TEXT NOT NULL CHECK (
        event_type IN ('read','bound','selection_removed','unbound','used','completed','deferred')
    ),
    skill_version TEXT NOT NULL,
    body_sha256 TEXT NOT NULL,
    reason TEXT,
    evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    action_id UUID REFERENCES hunt_actions(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_hunt_skill_events_run
ON hunt_skill_events(hunt_run_id, created_at, id);

-- Every credential a Hunt action used: the attached profile, its version, where it came from
-- (selected at start, selected at start but shared from another target, the target's own, or
-- shared from another target by grant) and the slot.
-- Ids only; never a secret. The startup migration (api/targets/asset_migration.py, with the SQL
-- in api/hunt/credential_uses.py) installs this exact definition on converted databases.
CREATE TABLE hunt_credential_uses (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    hunt_run_id UUID NOT NULL REFERENCES hunt_runs(id) ON DELETE CASCADE,
    action_id UUID NOT NULL REFERENCES hunt_actions(id) ON DELETE CASCADE,
    profile_id UUID NOT NULL,
    profile_version INTEGER NOT NULL CHECK (profile_version > 0),
    source TEXT NOT NULL CONSTRAINT hunt_credential_uses_source_check CHECK (
        source IN ('selected','target_own')
        OR source ~ '^(selected_)?shared_from:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        OR source ~ '^(live_grant|preauthorized):[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    ),
    slot TEXT NOT NULL CHECK (slot ~ '^[a-z0-9:_.-]{1,80}$'),
    used_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT hunt_credential_uses_action_slot_unique UNIQUE (action_id, profile_id, slot)
);
CREATE INDEX idx_hunt_credential_uses_run
    ON hunt_credential_uses(hunt_run_id, used_at, id);

-- Every attempt of the bounded default-credential check (api/hunt/default_credentials.py): the
-- action, a digest of the login (method and URL), its host, the built-in pair reference and the
-- verdict. References only; the pairs are public. The startup migration installs this definition.
CREATE TABLE hunt_default_credential_attempts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    hunt_run_id UUID NOT NULL REFERENCES hunt_runs(id) ON DELETE CASCADE,
    action_id UUID NOT NULL REFERENCES hunt_actions(id) ON DELETE CASCADE,
    login_key TEXT NOT NULL CHECK (login_key ~ '^[0-9a-f]{64}$'),
    login_host TEXT NOT NULL CHECK (length(login_host) BETWEEN 1 AND 260),
    pair_id TEXT NOT NULL CHECK (pair_id ~ '^dc-[0-9]{2}$'),
    verdict TEXT NOT NULL DEFAULT 'pending' CHECK (verdict IN ('pending', 'accepted', 'rejected', 'rate_limited', 'locked', 'unclear', 'not_sent')),
    attempted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    settled_at TIMESTAMPTZ,
    request_shape JSONB NOT NULL DEFAULT '{}'::jsonb,
    CONSTRAINT hunt_default_credential_attempts_action_unique UNIQUE (action_id, pair_id)
);
CREATE INDEX idx_hunt_default_credential_attempts_login
    ON hunt_default_credential_attempts(login_key, attempted_at DESC);
CREATE INDEX idx_hunt_default_credential_attempts_run
    ON hunt_default_credential_attempts(hunt_run_id, login_key);

-- Hunt permission requests (docs/hunt-permission-requests.md): requests raised only by server
-- refusals, the grants that answer them, start pre-authorizations, and the append-only audit.
-- The startup migration (api/hunt/permission_store.py) installs these exact definitions.
CREATE TABLE IF NOT EXISTS hunt_preauthorizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    hunt_run_id UUID NOT NULL REFERENCES hunt_runs(id) ON DELETE CASCADE,
    bounds_json JSONB NOT NULL,
    bounds_digest TEXT NOT NULL CHECK (bounds_digest ~ '^[0-9a-f]{64}$'),
    created_by TEXT NOT NULL CHECK (length(created_by) BETWEEN 1 AND 200),
    proof TEXT NOT NULL CHECK (proof IN ('stepup','launch_stepup','local','request_approval')),
    source_request_id UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_hunt_preauthorizations_run
    ON hunt_preauthorizations(hunt_run_id, created_at);
CREATE TABLE IF NOT EXISTS hunt_permission_requests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    hunt_run_id UUID NOT NULL REFERENCES hunt_runs(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('target.authorize','credential.use','capability.enable','budget.raise','ssh.exec','ssh.host_trust','preauthorization','secret.try','login.use')),
    reason_code TEXT NOT NULL CHECK (reason_code ~ '^[a-z][a-z_]{2,63}$'),
    subject_json JSONB NOT NULL,
    subject_digest TEXT NOT NULL CHECK (subject_digest ~ '^[0-9a-f]{64}$'),
    display_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    action_id UUID,
    capability_name TEXT,
    input_digest TEXT,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','granted','denied','expired','withdrawn')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    decided_at TIMESTAMPTZ,
    decided_by TEXT,
    decision_via TEXT CHECK (decision_via IS NULL OR decision_via IN ('preauthorization','terminal_stepup','approver_session','ui_session','local_confirm')),
    decision_scope TEXT CHECK (decision_scope IS NULL OR decision_scope IN ('hunt','target')),
    decision_choice_json JSONB,
    decision_key_sha256 TEXT,
    grant_id UUID,
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    CHECK (expires_at > created_at),
    CHECK ((status = 'pending') = (decided_at IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_hunt_permission_requests_pending_subject
    ON hunt_permission_requests(hunt_run_id, subject_digest) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS idx_hunt_permission_requests_run
    ON hunt_permission_requests(hunt_run_id, created_at, id);
CREATE OR REPLACE FUNCTION hunt_permission_requests_touch() RETURNS trigger AS $touch$
BEGIN
    -- Every change to a request moves updated_at (what the cross-Hunt feed's since= reads),
    -- including display-only changes, unless the statement set updated_at itself.
    IF NEW.updated_at IS NOT DISTINCT FROM OLD.updated_at THEN
        NEW.updated_at := NOW();
    END IF;
    RETURN NEW;
END
$touch$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS hunt_permission_requests_touch ON hunt_permission_requests;
CREATE TRIGGER hunt_permission_requests_touch
    BEFORE UPDATE ON hunt_permission_requests
    FOR EACH ROW EXECUTE FUNCTION hunt_permission_requests_touch();
CREATE TABLE IF NOT EXISTS hunt_permission_grants (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    hunt_run_id UUID NOT NULL REFERENCES hunt_runs(id) ON DELETE CASCADE,
    request_id UUID NOT NULL REFERENCES hunt_permission_requests(id) ON DELETE CASCADE,
    preauthorization_id UUID REFERENCES hunt_preauthorizations(id) ON DELETE SET NULL,
    kind TEXT NOT NULL CHECK (kind IN ('target.authorize','credential.use','capability.enable','budget.raise','ssh.exec','ssh.host_trust','preauthorization','secret.try','login.use')),
    subject_json JSONB NOT NULL,
    subject_digest TEXT NOT NULL CHECK (subject_digest ~ '^[0-9a-f]{64}$'),
    scope TEXT NOT NULL CHECK (scope IN ('hunt','target')),
    effect_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    persisted_ref TEXT,
    created_by TEXT NOT NULL CHECK (length(created_by) BETWEEN 1 AND 200),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ,
    revoked_by TEXT,
    CONSTRAINT hunt_permission_grants_request_unique UNIQUE (request_id)
);
CREATE INDEX IF NOT EXISTS idx_hunt_permission_grants_live
    ON hunt_permission_grants(hunt_run_id, kind) WHERE revoked_at IS NULL;
CREATE TABLE IF NOT EXISTS hunt_permission_baselines (
    -- A Hunt's authority before its first grant; effective authority is this plus live grants.
    hunt_run_id UUID PRIMARY KEY REFERENCES hunt_runs(id) ON DELETE CASCADE,
    policy_json JSONB NOT NULL,
    source TEXT NOT NULL CHECK (source IN ('first_grant','reconstructed')),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE OR REPLACE FUNCTION hunt_permission_baselines_immutable() RETURNS trigger AS $baselines$
DECLARE
    hunt_exists BOOLEAN;
BEGIN
    -- Only the Hunt's own deletion removes its baseline: the foreign-key cascade runs after the
    -- hunt_runs row is gone, and any other delete (from a statement or another trigger) finds
    -- the Hunt still there and is refused. hunt_runs is read from this table's own schema, never
    -- through the caller's search_path.
    IF TG_OP = 'DELETE' THEN
        EXECUTE format('SELECT EXISTS (SELECT 1 FROM %I.hunt_runs WHERE id = $1)', TG_TABLE_SCHEMA)
            INTO hunt_exists USING OLD.hunt_run_id;
        IF NOT hunt_exists THEN
            RETURN OLD;
        END IF;
    END IF;
    RAISE EXCEPTION 'hunt_permission_baselines is immutable';
END
$baselines$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS hunt_permission_baselines_immutable ON hunt_permission_baselines;
CREATE TRIGGER hunt_permission_baselines_immutable
    BEFORE UPDATE OR DELETE ON hunt_permission_baselines
    FOR EACH ROW EXECUTE FUNCTION hunt_permission_baselines_immutable();
CREATE TABLE IF NOT EXISTS hunt_permission_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    hunt_run_id UUID NOT NULL REFERENCES hunt_runs(id) ON DELETE CASCADE,
    request_id UUID,
    grant_id UUID,
    action_id UUID,
    event TEXT NOT NULL CHECK (event IN ('requested','decided','auto_granted','used','expired','withdrawn','revoked','preauthorized')),
    actor TEXT NOT NULL CHECK (length(actor) BETWEEN 1 AND 200),
    source TEXT NOT NULL CHECK (length(source) BETWEEN 1 AND 80),
    detail_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- clock_timestamp(): several events of one transaction keep their order.
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS idx_hunt_permission_events_run
    ON hunt_permission_events(hunt_run_id, created_at, id);
CREATE OR REPLACE FUNCTION hunt_permission_events_append_only() RETURNS trigger AS $events$
BEGIN
    -- Deleting the Hunt cascades here from a referential trigger (depth > 1); nothing else may
    -- change or remove an audit row.
    IF TG_OP = 'DELETE' AND pg_trigger_depth() > 1 THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'hunt_permission_events is append-only';
END
$events$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS hunt_permission_events_append_only ON hunt_permission_events;
CREATE TRIGGER hunt_permission_events_append_only
    BEFORE UPDATE OR DELETE ON hunt_permission_events
    FOR EACH ROW EXECUTE FUNCTION hunt_permission_events_append_only();

-- Append-only, evidence-backed coverage ledger.  A family-level result never closes a
-- materially different method, route, mechanism, principal context, or application state.
-- These rows organize investigation only; they do not promote candidates or findings.
-- event_seq orders events: it is assigned at insert while the writer holds the Hunt row
-- lock, so it follows commit order. The startup migration (api/hunt/coverage_ledger.py)
-- installs this exact definition on converted databases.
CREATE TABLE hunt_coverage_angle_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    hunt_run_id UUID NOT NULL REFERENCES hunt_runs(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    family TEXT NOT NULL,
    locus_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    mechanism TEXT NOT NULL DEFAULT '',
    principal_context JSONB NOT NULL DEFAULT '{}'::jsonb,
    hypothesis TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    evidence_action_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    contradictory_evidence_action_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    candidate_id UUID,
    blocker TEXT,
    proof_gap TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    event_seq BIGSERIAL,
    CONSTRAINT hunt_coverage_angle_status_check CHECK (
        status IN ('planned','testing','negative','partial','blocked','candidate')
    )
);
CREATE INDEX idx_hunt_coverage_angle_events_run_seq
ON hunt_coverage_angle_events(hunt_run_id, event_seq DESC);

-- A sub-planner slot's budget slice (api/hunt/planner_slices.py): a ceiling, never authority.
CREATE TABLE hunt_planner_slices (
    hunt_run_id UUID NOT NULL REFERENCES hunt_runs(id) ON DELETE CASCADE,
    slot TEXT NOT NULL CHECK (slot ~ '^[a-z][a-z0-9_-]{0,31}$' AND slot NOT IN ('lead', 'engine')),
    limits_json JSONB NOT NULL CHECK (jsonb_typeof(limits_json) = 'object'),
    revision INTEGER NOT NULL CHECK (revision > 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    principals TEXT[],
    closed_at TIMESTAMPTZ,
    PRIMARY KEY (hunt_run_id, slot)
);
CREATE INDEX idx_hunt_coverage_angle_events_fingerprint_seq
ON hunt_coverage_angle_events(hunt_run_id, fingerprint, event_seq DESC);

-- ============================================================
-- FINDINGS - Vulnerabilities discovered
-- ============================================================
CREATE TABLE findings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID REFERENCES scans(id) ON DELETE CASCADE,
    first_seen_scan_id UUID REFERENCES scans(id) ON DELETE SET NULL,
    last_seen_scan_id UUID REFERENCES scans(id) ON DELETE SET NULL,
    target_id UUID REFERENCES targets(id) ON DELETE CASCADE,
    ai_target_id UUID REFERENCES ai_targets(id) ON DELETE CASCADE,
    device_target_id UUID REFERENCES device_targets(id) ON DELETE CASCADE,
    hunt_run_id UUID REFERENCES hunt_runs(id) ON DELETE SET NULL,

    -- Finding identification (for deduplication)
    fingerprint TEXT NOT NULL,

    -- Core details
    title TEXT NOT NULL,
    description TEXT,
    severity TEXT NOT NULL,  -- critical, high, medium, low, info
    cvss_score NUMERIC(3,1),

    -- Classification
    tool TEXT,
    cwe TEXT,
    cwe_name TEXT,
    owasp TEXT,

    -- Evidence
    url TEXT,
    evidence JSONB,
    request TEXT,
    response TEXT,

    -- Tracking status
    status TEXT DEFAULT 'active',  -- active, resolved, false_positive, accepted_risk
    first_seen_at TIMESTAMPTZ DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ DEFAULT NOW(),
    resolved_at TIMESTAMPTZ,
    resurfaced_count INTEGER DEFAULT 0,
    last_resurfaced_at TIMESTAMPTZ,

    -- AI analysis (optional)
    ai_verdict TEXT,  -- true_positive, false_positive, needs_review
    ai_confidence NUMERIC(3,2),
    ai_rationale TEXT,
    ai_recommendations JSONB,

    -- Notes
    notes TEXT,

    -- Verification summary (latest retest state)
    last_verification_status TEXT,  -- queued, running, still_vulnerable, likely_fixed, inconclusive, error
    last_verification_verdict TEXT,  -- exploited, blocked_by_security, out_of_scope_internal, false_positive, likely_fixed, inconclusive, error
    last_verification_confidence NUMERIC(3,2),
    last_verified_at TIMESTAMPTZ,
    verification_count INTEGER DEFAULT 0,

    -- Source tracking
    source TEXT DEFAULT 'scan',  -- scan, manual, ai_session, ai_gate
    session_id TEXT,  -- For AI session findings

    -- Timestamps
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),

    -- Classification and analyst triage (the startup baseline adds these to older databases).
    ai_classification_source TEXT,
    analyst_verdict TEXT,
    analyst_verdict_at TIMESTAMPTZ,
    analyst_verdict_notes TEXT,

    -- Indexed list order (critical 5 .. info/other 1), set by trg_finding_severity_rank; a load
    -- that bypasses the trigger gets 1 and the API's background repair corrects it.
    severity_rank SMALLINT NOT NULL DEFAULT 1
);

-- Every Hunt that deterministically verified a finding (D21). findings.hunt_run_id names the
-- first verifying Hunt (role owner); a later Hunt's verification is appended here as
-- 'additional' instead of taking the finding over. The startup migration
-- (api/targets/asset_migration.py, with the SQL in api/hunt/finding_verifications.py) installs
-- this exact definition on converted databases.
CREATE TABLE finding_hunt_verifications (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    hunt_run_id UUID NOT NULL REFERENCES hunt_runs(id) ON DELETE CASCADE,
    action_id UUID NOT NULL REFERENCES hunt_actions(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('owner','additional')),
    verified_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT finding_hunt_verifications_action_unique UNIQUE (finding_id, action_id)
);
CREATE INDEX idx_finding_hunt_verifications_run
    ON finding_hunt_verifications(hunt_run_id, verified_at, id);
CREATE INDEX idx_finding_hunt_verifications_finding
    ON finding_hunt_verifications(finding_id, verified_at, id);

CREATE OR REPLACE FUNCTION refresh_device_active_findings_count()
RETURNS TRIGGER AS $$
BEGIN
    UPDATE device_targets d
    SET active_findings_count=(
        SELECT COUNT(*) FROM findings f
        WHERE f.device_target_id=d.id AND f.status='active'
    ), updated_at=NOW()
    WHERE d.id IN (OLD.device_target_id, NEW.device_target_id);
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER trg_refresh_device_active_findings_count
AFTER INSERT OR UPDATE OF status, device_target_id OR DELETE ON findings
FOR EACH ROW EXECUTE FUNCTION refresh_device_active_findings_count();

-- ============================================================
-- EVIDENCE OBJECTS - First-class durable evidence (hash, redaction
-- profile, retention class, storage URI, scan/finding links)
-- ============================================================
CREATE TABLE evidence_objects (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID,
    finding_id UUID REFERENCES findings(id) ON DELETE CASCADE,
    object_type TEXT NOT NULL DEFAULT 'finding_evidence',
    content_sha256 TEXT,
    size_bytes INTEGER,
    storage_uri TEXT,
    redaction_profile TEXT,
    retention_class TEXT NOT NULL DEFAULT 'standard',
    content JSONB,
    retention_delete_preview_id UUID,
    retention_delete_pending_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX idx_evidence_objects_finding ON evidence_objects(finding_id);
CREATE INDEX idx_evidence_objects_scan ON evidence_objects(scan_id);
CREATE UNIQUE INDEX idx_evidence_objects_finding_type_scan_unique
    ON evidence_objects(finding_id, object_type, scan_id)
    WHERE finding_id IS NOT NULL AND scan_id IS NOT NULL;
CREATE UNIQUE INDEX idx_evidence_objects_finding_type_unscoped_unique
    ON evidence_objects(finding_id, object_type)
    WHERE finding_id IS NOT NULL AND scan_id IS NULL;
CREATE INDEX idx_evidence_objects_retention_pending ON evidence_objects(retention_delete_pending_at)
    WHERE retention_delete_pending_at IS NOT NULL;

-- General scan artifacts shared by every worker node. The object store holds
-- bytes; this table is the durable, queryable index and integrity contract.
CREATE TABLE scan_artifacts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    parent_scan_id UUID REFERENCES scans(id) ON DELETE CASCADE,
    shard_index INTEGER,
    executing_node_id UUID,
    artifact_type TEXT NOT NULL,
    artifact_key TEXT NOT NULL,
    content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
    storage_uri TEXT NOT NULL,
    storage_backend TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    size_bytes BIGINT NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'available'
        CHECK (status IN ('available','deleting','upload_failed','missing','deleted')),
    retention_class TEXT NOT NULL DEFAULT 'standard',
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    expires_at TIMESTAMPTZ,
    deleted_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT scan_artifacts_identity_unique UNIQUE (scan_id, artifact_type, artifact_key)
);
CREATE INDEX idx_scan_artifacts_scan ON scan_artifacts(scan_id, created_at DESC);
CREATE INDEX idx_scan_artifacts_retention ON scan_artifacts(expires_at)
    WHERE status = 'available' AND expires_at IS NOT NULL;

-- One-use, target-scoped retention previews bind destructive cleanup to the
-- exact server-computed evidence snapshot the operator reviewed.
CREATE TABLE evidence_retention_previews (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    schema_version INTEGER NOT NULL,
    criteria_json JSONB NOT NULL,
    candidate_snapshot_json JSONB NOT NULL,
    preview_hash TEXT NOT NULL,
    policy_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'ready',
    approval_receipt_id UUID,
    scope_receipt_id TEXT,
    operation_id UUID,
    result_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    execution_started_at TIMESTAMPTZ,
    consumed_at TIMESTAMPTZ,
    CONSTRAINT evidence_retention_previews_status_check
        CHECK (status IN ('ready','executing','consumed','stale'))
);
CREATE INDEX idx_evidence_retention_previews_target
    ON evidence_retention_previews(target_id, created_at DESC);
CREATE INDEX idx_evidence_retention_previews_ready
    ON evidence_retention_previews(expires_at) WHERE status = 'ready';
CREATE UNIQUE INDEX idx_evidence_retention_previews_approval_once
    ON evidence_retention_previews(approval_receipt_id) WHERE approval_receipt_id IS NOT NULL;

-- An executing preview is the durable recovery record for pending evidence rows.
-- RESTRICT prevents target cascades (including canonical target de-duplication)
-- from deleting that record until the pending rows are finalized or cleared.
ALTER TABLE evidence_objects
    ADD CONSTRAINT evidence_objects_retention_delete_preview_fk
    FOREIGN KEY (retention_delete_preview_id)
    REFERENCES evidence_retention_previews(id)
    ON DELETE RESTRICT;

-- ============================================================
-- EXPORT EVENTS - Durable content-free export/audit records
-- ============================================================
CREATE TABLE export_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    export_kind TEXT NOT NULL,
    command TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'completed',
    risk_tier TEXT NOT NULL DEFAULT 'read_only',
    target_id UUID REFERENCES targets(id) ON DELETE SET NULL,
    scan_id UUID,
    finding_id UUID REFERENCES findings(id) ON DELETE SET NULL,
    bundle_hash TEXT,
    manifest_hash TEXT,
    object_count INTEGER NOT NULL DEFAULT 0,
    filters JSONB NOT NULL DEFAULT '{}'::jsonb,
    evidence_object_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    finding_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    scan_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    replay_plan JSONB NOT NULL DEFAULT '{}'::jsonb,
    operator_message TEXT,
    created_by TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT export_events_status_check
        CHECK (status IN ('completed','partial','degraded','failed')),
    CONSTRAINT export_events_risk_check
        CHECK (risk_tier IN ('read_only','passive','active','intrusive','credential','dangerous'))
);
CREATE INDEX idx_export_events_created_at ON export_events(created_at DESC);
CREATE INDEX idx_export_events_target ON export_events(target_id, created_at DESC) WHERE target_id IS NOT NULL;
CREATE INDEX idx_export_events_scan ON export_events(scan_id, created_at DESC) WHERE scan_id IS NOT NULL;
CREATE INDEX idx_export_events_finding ON export_events(finding_id, created_at DESC) WHERE finding_id IS NOT NULL;

-- ============================================================
-- APPLICATION GRAPH - First-class per-target graph of routes,
-- objects, producer/consumer links, auth boundaries, sensitive
-- fields (persisted from the BOLA resource_map + discovery)
-- ============================================================
CREATE TABLE application_graph_nodes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id UUID REFERENCES targets(id) ON DELETE CASCADE,
    device_target_id UUID REFERENCES device_targets(id) ON DELETE CASCADE,
    node_type TEXT NOT NULL,        -- route | object | principal
    node_key TEXT NOT NULL,         -- canonical, type-prefixed id
    label TEXT,
    attributes JSONB,
    scan_id UUID,
    first_seen_at TIMESTAMPTZ DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ DEFAULT NOW(),
    CONSTRAINT app_graph_node_unique UNIQUE (target_id, node_type, node_key)
);
CREATE TABLE application_graph_edges (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id UUID REFERENCES targets(id) ON DELETE CASCADE,
    src_key TEXT NOT NULL,
    dst_key TEXT NOT NULL,
    edge_type TEXT NOT NULL,        -- produces | consumed_by | auth_boundary
    attributes JSONB,
    scan_id UUID,
    first_seen_at TIMESTAMPTZ DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ DEFAULT NOW(),
    CONSTRAINT app_graph_edge_unique UNIQUE (target_id, src_key, dst_key, edge_type)
);
CREATE INDEX idx_app_graph_nodes_target ON application_graph_nodes(target_id);
CREATE UNIQUE INDEX app_graph_device_node_unique ON application_graph_nodes(device_target_id,node_type,node_key);
CREATE INDEX idx_app_graph_edges_target ON application_graph_edges(target_id);

-- ============================================================
-- FINDING VERIFICATIONS - Retest attempts and proof history
-- ============================================================
CREATE TABLE finding_verifications (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    scan_id UUID REFERENCES scans(id) ON DELETE SET NULL,
    target_id UUID REFERENCES targets(id) ON DELETE SET NULL,

    -- Job metadata
    job_id TEXT,
    requested_by TEXT DEFAULT 'api',
    status TEXT NOT NULL DEFAULT 'queued',  -- queued, running, completed, failed
    result_status TEXT,  -- still_vulnerable, likely_fixed, inconclusive, error
    verdict TEXT,  -- exploited, blocked_by_security, out_of_scope_internal, false_positive, likely_fixed, inconclusive, error
    verdict_reason TEXT,

    -- Retest inputs
    finding_type TEXT NOT NULL,  -- xss, sqli, ssrf, path_traversal, open_redirect, cors
    target_url TEXT NOT NULL,
    original_url TEXT,
    param TEXT,
    payload TEXT,
    method TEXT,
    request_body TEXT,
    replay_commands JSONB,

    -- Auth context (forwarded from original scan for authenticated retests)
    auth_context JSONB,

    -- Retest outputs
    proof JSONB,
    artifacts JSONB,
    confidence NUMERIC(3,2),
    attempt_count INTEGER DEFAULT 0,
    attempts_exhausted BOOLEAN DEFAULT FALSE,
    retry_class TEXT,
    retryable BOOLEAN DEFAULT FALSE,
    message TEXT,
    error_message TEXT,

    -- AI verification (opt-in)
    verification_mode TEXT DEFAULT 'deterministic',  -- deterministic, ai_driven
    ai_plan JSONB,         -- LLM's exploitation plan (audit trail)
    ai_reasoning TEXT,     -- LLM's reasoning about exploitability

    created_at TIMESTAMPTZ DEFAULT NOW(),
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ DEFAULT NOW(),

    -- The target and receipts the retest was admitted with, re-checked while it runs
    -- (api/scan/retest_authority.py; also added on every start by the unified startup). NULL for
    -- a retest an earlier engine queued.
    admitted_authority JSONB
);

-- ============================================================
-- DISCOVERY RUNS - Subdomain enumeration history
-- ============================================================
CREATE TABLE discovery_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    -- Target
    root_domain TEXT NOT NULL,

    -- Status
    status TEXT NOT NULL DEFAULT 'pending',  -- pending, running, completed, failed

    -- Results
    subdomains_found INTEGER DEFAULT 0,
    new_subdomains INTEGER DEFAULT 0,
    result JSONB,

    -- Sources breakdown
    sources_used JSONB,  -- {"gungnir": 150, "subfinder": 80, "crtsh": 120}

    -- Timing
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    error_message TEXT,

    -- Who asked for it (POST /discovery requested_by)
    requested_by TEXT,

    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- ============================================================
-- SCHEDULES - Recurring target actions (optional feature)
-- ============================================================
CREATE TABLE schedules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    -- Target
    target_id UUID REFERENCES targets(id) ON DELETE CASCADE,
    name TEXT,

    -- Schedule configuration
    frequency TEXT NOT NULL,  -- daily, weekly
    day_of_week INTEGER,  -- 0-6 (Monday-Sunday) for weekly
    time_of_day TEXT DEFAULT '02:00',  -- HH:MM in UTC
    timezone TEXT DEFAULT 'UTC',
    jitter_minutes INTEGER DEFAULT 30,

    -- Action configuration
    schedule_kind TEXT DEFAULT 'normal_scan',  -- normal_scan, asm_improve, evidence_retention_sweep
    scan_type TEXT DEFAULT 'standard',
    scan_options JSONB DEFAULT '{}',

    -- Status
    is_active BOOLEAN DEFAULT true,
    last_run_at TIMESTAMPTZ,
    next_run_at TIMESTAMPTZ,

    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- ============================================================
-- INDEXES
-- ============================================================

-- Targets
CREATE INDEX idx_targets_root_domain ON targets(root_domain);
CREATE INDEX idx_targets_active ON targets(is_active) WHERE is_active = true;
CREATE INDEX idx_targets_is_root ON targets(is_root) WHERE is_root = true;

-- Scans
CREATE INDEX idx_scans_target_id ON scans(target_id);
CREATE INDEX idx_scans_ai_target_id ON scans(ai_target_id) WHERE ai_target_id IS NOT NULL;
CREATE INDEX idx_scans_device_target_created ON scans(device_target_id, created_at DESC) WHERE device_target_id IS NOT NULL;
CREATE UNIQUE INDEX idx_scans_one_active_device_traffic
ON scans(device_target_id)
WHERE device_target_id IS NOT NULL
  AND run_kind IN ('device_posture','device_probe')
  AND status IN ('pending','queued','running','cancelling');
CREATE INDEX idx_scans_run_kind ON scans(run_kind);
CREATE INDEX idx_scans_status ON scans(status);
CREATE INDEX idx_scans_created ON scans(created_at DESC);
CREATE INDEX idx_scans_executing_node ON scans(executing_node_id, created_at DESC)
    WHERE executing_node_id IS NOT NULL;
CREATE INDEX idx_scans_job_id ON scans(job_id);
CREATE INDEX idx_scans_parent ON scans(parent_scan_id) WHERE parent_scan_id IS NOT NULL;

-- ============================================================
-- SCAN CAMPAIGNS - Durable budget/allocator records for Full Coverage + ASM
-- ============================================================
CREATE TABLE scan_campaigns (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id UUID REFERENCES targets(id) ON DELETE CASCADE,
    root_domain TEXT,
    requested_by TEXT NOT NULL DEFAULT 'api',
    mode TEXT NOT NULL,                      -- full_coverage|continuous_asm|focused_family|finding_retest|surface_recon
    priority INTEGER NOT NULL DEFAULT 100,
    budget_profile TEXT,
    wide_budget JSONB NOT NULL DEFAULT '{}'::jsonb,
    deep_budget JSONB NOT NULL DEFAULT '{}'::jsonb,
    check_families JSONB NOT NULL DEFAULT '[]'::jsonb,
    auth_states JSONB NOT NULL DEFAULT '[]'::jsonb,
    allowed_windows JSONB NOT NULL DEFAULT '{}'::jsonb,
    daily_cap INTEGER,
    rate_caps JSONB NOT NULL DEFAULT '{}'::jsonb,
    parent_scan_id UUID REFERENCES scans(id) ON DELETE SET NULL,
    policy_id UUID,
    status TEXT NOT NULL DEFAULT 'active',
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);
CREATE INDEX idx_scan_campaigns_target_status ON scan_campaigns(target_id, status, created_at DESC);
CREATE INDEX idx_scan_campaigns_parent ON scan_campaigns(parent_scan_id) WHERE parent_scan_id IS NOT NULL;

ALTER TABLE scans
ADD COLUMN campaign_id UUID REFERENCES scan_campaigns(id) ON DELETE SET NULL;

-- finding_verifications is created before scan_campaigns, so its campaign_id
-- (a retest/verification can belong to a campaign) is added here by ALTER.
ALTER TABLE finding_verifications
ADD COLUMN campaign_id UUID REFERENCES scan_campaigns(id) ON DELETE SET NULL;

-- ============================================================
-- TARGET ENDPOINTS - Continuous ASM attack-surface inventory (docs §16)
-- Recon upserts discovered endpoints; exploitation drains untested/stale ones.
-- ============================================================
CREATE TABLE target_endpoints (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    method TEXT NOT NULL DEFAULT 'GET',
    path TEXT NOT NULL,
    param_shape TEXT NOT NULL DEFAULT '',
    fingerprint TEXT NOT NULL,                 -- auth + method + normalized path + param location/names
    source TEXT,                               -- crawl | har | js | ffuf | openapi | manual
    auth_state TEXT NOT NULL DEFAULT 'anonymous',
    param_location TEXT NOT NULL DEFAULT 'query', -- query|form|json|none
    replay_spec TEXT,                          -- scanner custom-endpoint string preserving body/query shape
    content_type TEXT,
    content_hash TEXT,
    priority_score INTEGER NOT NULL DEFAULT 10,
    test_status TEXT NOT NULL DEFAULT 'untested',  -- untested|in_progress|tested|stale|gone
    last_attempt_status TEXT,                  -- leased|completed|partial|auth_missing|failed
    last_verdict TEXT,
    last_finding_id UUID,
    credential_ref TEXT,
    campaign_id UUID REFERENCES scan_campaigns(id) ON DELETE SET NULL,
    lease_owner TEXT,
    lease_expires_at TIMESTAMPTZ,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    last_http_status INTEGER,                  -- HTTP status from last reachability probe
    unreachable_streak INTEGER NOT NULL DEFAULT 0, -- consecutive 404/soft-404 observations; retire to 'gone' at threshold
    last_reachability_at TIMESTAMPTZ,          -- when reachability was last probed
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_tested_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX idx_target_endpoints_fp ON target_endpoints(target_id, fingerprint);
CREATE INDEX idx_target_endpoints_status ON target_endpoints(target_id, test_status, priority_score DESC);
CREATE INDEX idx_target_endpoints_auth_status ON target_endpoints(target_id, auth_state, test_status, priority_score DESC);
CREATE INDEX idx_target_endpoints_lease ON target_endpoints(lease_expires_at) WHERE test_status = 'in_progress';
CREATE INDEX idx_target_endpoints_campaign ON target_endpoints(campaign_id) WHERE campaign_id IS NOT NULL;

CREATE TABLE asm_endpoint_attempts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    endpoint_id UUID NOT NULL REFERENCES target_endpoints(id) ON DELETE CASCADE,
    scan_id UUID REFERENCES scans(id) ON DELETE SET NULL,
    parent_scan_id UUID REFERENCES scans(id) ON DELETE SET NULL,
    campaign_id UUID REFERENCES scan_campaigns(id) ON DELETE SET NULL,
    worker_id TEXT,
    auth_state TEXT NOT NULL DEFAULT 'anonymous',
    check_family TEXT NOT NULL DEFAULT 'all',
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    status TEXT NOT NULL,                      -- completed|partial|timeout|auth_missing|rate_limited|error
    attempted_params_count INTEGER NOT NULL DEFAULT 0,
    completed_params_count INTEGER NOT NULL DEFAULT 0,
    finding_ids UUID[] NOT NULL DEFAULT '{}'::uuid[],
    error_summary TEXT,
    scanner_telemetry_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_asm_endpoint_attempts_endpoint ON asm_endpoint_attempts(endpoint_id, started_at DESC);
CREATE INDEX idx_asm_endpoint_attempts_scan ON asm_endpoint_attempts(scan_id) WHERE scan_id IS NOT NULL;
CREATE INDEX idx_asm_endpoint_attempts_campaign ON asm_endpoint_attempts(campaign_id, status);
CREATE INDEX idx_asm_endpoint_attempts_campaign_family ON asm_endpoint_attempts(campaign_id, check_family, status);

-- AI targets
CREATE INDEX idx_ai_targets_active ON ai_targets(is_active) WHERE is_active = true;
CREATE INDEX idx_ai_targets_created ON ai_targets(created_at DESC);

-- Findings
CREATE INDEX idx_findings_scan_id ON findings(scan_id);
CREATE INDEX idx_findings_first_seen_scan_id ON findings(first_seen_scan_id);
CREATE INDEX idx_findings_last_seen_scan_id ON findings(last_seen_scan_id);

CREATE OR REPLACE FUNCTION bind_finding_observation_scans()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW.scan_id IS NOT NULL THEN
        NEW.first_seen_scan_id = COALESCE(NEW.first_seen_scan_id, NEW.scan_id);
        NEW.last_seen_scan_id = NEW.scan_id;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_bind_finding_observation_scans
BEFORE INSERT OR UPDATE OF scan_id ON findings
FOR EACH ROW EXECUTE FUNCTION bind_finding_observation_scans();

-- When a finding last came back after it was resolved: stamped whenever resurfaced_count rises.
-- The startup migration (api/targets/asset_migration.py, with the SQL in
-- api/scan/finding_resurfacing.py) installs this exact definition on existing databases.
CREATE OR REPLACE FUNCTION stamp_finding_resurfaced_at() RETURNS TRIGGER AS $$
BEGIN
    IF COALESCE(NEW.resurfaced_count, 0) > COALESCE(OLD.resurfaced_count, 0) THEN
        NEW.last_resurfaced_at = NOW();
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_stamp_finding_resurfaced_at
BEFORE UPDATE OF resurfaced_count ON findings
FOR EACH ROW EXECUTE FUNCTION stamp_finding_resurfaced_at();

-- Which findings each Scan observed: one row per Scan and finding, written by a trigger whenever
-- a finding is saved with a scan_id. findings.scan_id moves to the latest Scan that saw the
-- finding, so a Scan's own list is read from here and keeps everything that Scan observed. The
-- startup migration (api/targets/asset_migration.py, with the SQL in
-- api/scan/finding_observations.py) installs this exact definition on existing databases.
CREATE TABLE IF NOT EXISTS finding_scan_observations (
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    finding_id UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (scan_id, finding_id)
);
CREATE INDEX IF NOT EXISTS idx_finding_scan_observations_finding
    ON finding_scan_observations(finding_id);
CREATE OR REPLACE FUNCTION record_finding_scan_observation() RETURNS TRIGGER AS $$
BEGIN
    IF NEW.scan_id IS NOT NULL THEN
        INSERT INTO finding_scan_observations (scan_id, finding_id)
        VALUES (NEW.scan_id, NEW.id)
        ON CONFLICT (scan_id, finding_id) DO NOTHING;
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER trg_record_finding_scan_observation
AFTER INSERT OR UPDATE OF scan_id ON findings
FOR EACH ROW EXECUTE FUNCTION record_finding_scan_observation();

CREATE INDEX idx_findings_target_id ON findings(target_id);
CREATE INDEX idx_findings_ai_target_id ON findings(ai_target_id) WHERE ai_target_id IS NOT NULL;
CREATE UNIQUE INDEX idx_findings_device_fingerprint ON findings(device_target_id, fingerprint) WHERE device_target_id IS NOT NULL;
CREATE INDEX idx_device_targets_active_updated ON device_targets(is_active, updated_at DESC);
CREATE INDEX idx_device_services_target_seen ON device_services(device_target_id, last_seen_at DESC);
CREATE INDEX idx_findings_severity ON findings(severity);
CREATE INDEX idx_findings_status ON findings(status);
CREATE INDEX idx_findings_fingerprint ON findings(fingerprint);
CREATE INDEX idx_findings_first_seen ON findings(first_seen_at DESC);
CREATE INDEX idx_findings_last_seen ON findings(last_seen_at DESC NULLS LAST);
CREATE INDEX idx_findings_source ON findings(source);
CREATE INDEX idx_findings_session_id ON findings(session_id) WHERE session_id IS NOT NULL;
CREATE INDEX idx_findings_hunt_run_id ON findings(hunt_run_id) WHERE hunt_run_id IS NOT NULL;
CREATE INDEX idx_findings_last_verified_at ON findings(last_verified_at DESC) WHERE last_verified_at IS NOT NULL;
CREATE INDEX idx_findings_last_verification_verdict ON findings(last_verification_verdict);
-- Dedup hot path: save_findings looks up by (target_id, fingerprint) on every
-- finding write. UNIQUE doubles as the race guard for concurrent save_findings
-- calls that previously could both SELECT-miss and both INSERT.
CREATE UNIQUE INDEX idx_findings_target_fingerprint
    ON findings(target_id, fingerprint)
    WHERE target_id IS NOT NULL;

-- Bounded findings lists (2.11): api/finding_routes/list_schema.py installs the same rank function,
-- trigger and statistics on upgraded databases.
CREATE OR REPLACE FUNCTION finding_severity_rank(severity TEXT) RETURNS SMALLINT
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT (CASE severity
        WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2
        ELSE 1 END)::smallint
$$;
CREATE OR REPLACE FUNCTION set_finding_severity_rank() RETURNS TRIGGER AS $$
BEGIN
    NEW.severity_rank := finding_severity_rank(NEW.severity);
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER trg_finding_severity_rank
BEFORE INSERT OR UPDATE OF severity, severity_rank ON findings
FOR EACH ROW EXECUTE FUNCTION set_finding_severity_rank();
CREATE STATISTICS findings_proof_gate_stats ON (COALESCE(jsonb_typeof(evidence) = 'object' AND evidence ?| ARRAY['browser_proof', 'executed', 'extracted_data', 'extraction_evidence', 'payload_executed', 'proof_contract', 'proof_contract_v2', 'proof_of_exploitation', 'proof_producer', 'proof_type']::text[], false)) FROM findings;
-- The list indexes (keyset, per-asset counts, proof candidates, trigram search) are built
-- CONCURRENTLY by the API's background builder (api/runtime/loop_scale_indexes.py), on fresh and
-- upgraded databases alike; pg_trgm is installed there when this role may.

-- Finding verifications
CREATE INDEX idx_finding_verifications_finding_id ON finding_verifications(finding_id, created_at DESC);
CREATE INDEX idx_finding_verifications_status ON finding_verifications(status);
CREATE INDEX idx_finding_verifications_result_status ON finding_verifications(result_status);
CREATE INDEX idx_finding_verifications_verdict ON finding_verifications(verdict);
CREATE INDEX idx_finding_verifications_job_id ON finding_verifications(job_id) WHERE job_id IS NOT NULL;
CREATE INDEX idx_finding_verifications_retry_class ON finding_verifications(retry_class) WHERE retry_class IS NOT NULL;

-- Discovery
CREATE INDEX idx_discovery_root_domain ON discovery_runs(root_domain);
CREATE INDEX idx_discovery_created ON discovery_runs(created_at DESC);

-- Schedules
CREATE INDEX idx_schedules_next_run ON schedules(next_run_at) WHERE is_active = true;

-- ============================================================
-- VIEWS
-- ============================================================

-- Latest scan per target
CREATE VIEW latest_scans AS
SELECT DISTINCT ON (target_url) *
FROM scans
WHERE status = 'completed'
  AND (scan_role IS NULL OR scan_role <> 'shard')
  AND COALESCE(run_kind, 'web_dast') NOT IN ('device_posture', 'device_probe', 'device_web_dast')
ORDER BY target_url, completed_at DESC;

-- Active findings summary
CREATE VIEW findings_summary AS
SELECT
    target_id,
    COUNT(*) FILTER (WHERE severity = 'critical' AND status = 'active') as critical_count,
    COUNT(*) FILTER (WHERE severity = 'high' AND status = 'active') as high_count,
    COUNT(*) FILTER (WHERE severity = 'medium' AND status = 'active') as medium_count,
    COUNT(*) FILTER (WHERE severity = 'low' AND status = 'active') as low_count,
    COUNT(*) FILTER (WHERE severity = 'info' AND status = 'active') as info_count,
    COUNT(*) FILTER (WHERE status = 'active') as total_active,
    COUNT(*) FILTER (WHERE status = 'resolved') as total_resolved,
    COUNT(*) FILTER (WHERE status = 'false_positive') as total_false_positive
FROM findings
GROUP BY target_id;

-- Dashboard metrics
CREATE VIEW dashboard_metrics AS
SELECT
    (SELECT COUNT(*) FROM targets WHERE is_active = true AND COALESCE(discovery_source, 'manual') <> 'model-intake') as total_targets,
    (SELECT COUNT(*) FROM scans WHERE status = 'completed' AND (scan_role IS NULL OR scan_role <> 'shard') AND COALESCE(run_kind, 'web_dast') NOT IN ('device_posture', 'device_probe', 'device_web_dast')) as total_scans,
    (SELECT COUNT(*) FROM scans WHERE status = 'running' AND (scan_role IS NULL OR scan_role <> 'shard') AND COALESCE(run_kind, 'web_dast') NOT IN ('device_posture', 'device_probe', 'device_web_dast')) as running_scans,
    (SELECT COUNT(*) FROM findings WHERE status = 'active' AND COALESCE(source, 'scan') <> 'device' AND (target_id IS NULL OR EXISTS (SELECT 1 FROM targets t WHERE t.id = findings.target_id AND t.is_active = true))) as active_findings,
    (SELECT COUNT(*) FROM findings WHERE status = 'active' AND severity = 'critical' AND COALESCE(source, 'scan') <> 'device' AND (target_id IS NULL OR EXISTS (SELECT 1 FROM targets t WHERE t.id = findings.target_id AND t.is_active = true))) as critical_findings,
    (SELECT COUNT(*) FROM findings WHERE status = 'active' AND severity = 'high' AND COALESCE(source, 'scan') <> 'device' AND (target_id IS NULL OR EXISTS (SELECT 1 FROM targets t WHERE t.id = findings.target_id AND t.is_active = true))) as high_findings,
    (SELECT AVG(score) FROM latest_scans) as avg_score;

-- ============================================================
-- FUNCTIONS
-- ============================================================

-- Update target stats after scan completion. A discovery run (scan_role asm_recon or
-- parallel_discovery) refreshes only the active-finding count: the target's latest result and
-- Scan count come from application Scans. The startup migration installs this exact definition
-- on existing databases (api/scan/discovery_runs.py).
CREATE OR REPLACE FUNCTION update_target_stats()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW.status = 'completed'
       AND NEW.target_id IS NOT NULL
       AND COALESCE(NEW.scan_role, 'standalone') <> 'shard' THEN
        IF COALESCE(NEW.scan_role, 'standalone') IN ('asm_recon', 'parallel_discovery') THEN
            -- A discovery run maps the target; it does not grade the application.
            UPDATE targets SET
                active_findings_count = (
                    SELECT COUNT(*) FROM findings
                    WHERE target_id = NEW.target_id AND status = 'active'
                ),
                updated_at = NOW()
            WHERE id = NEW.target_id;
        ELSE
            UPDATE targets SET
                last_scan_id = NEW.id,
                last_scanned_at = NEW.completed_at,
                last_score = NEW.score,
                last_grade = NEW.grade,
                last_assurance_score = NEW.assurance_score,
                total_scans = total_scans + 1,
                active_findings_count = (
                    SELECT COUNT(*) FROM findings
                    WHERE target_id = NEW.target_id AND status = 'active'
                ),
                updated_at = NOW()
            WHERE id = NEW.target_id;
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trigger_update_target_stats
AFTER UPDATE ON scans
FOR EACH ROW
WHEN (NEW.status = 'completed' AND OLD.status != 'completed')
EXECUTE FUNCTION update_target_stats();

-- Update finding timestamps
CREATE OR REPLACE FUNCTION update_finding_timestamps()
RETURNS TRIGGER AS $$
BEGIN
    -- A schema backfill (api/finding_routes/list_schema.py) is not an edit: keep updated_at.
    IF current_setting('shakerscan.findings_backfill', true) = 'on' THEN
        RETURN NEW;
    END IF;
    NEW.updated_at = NOW();
    IF NEW.status = 'resolved' AND OLD.status != 'resolved' THEN
        NEW.resolved_at = NOW();
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trigger_update_finding_timestamps
BEFORE UPDATE ON findings
FOR EACH ROW
EXECUTE FUNCTION update_finding_timestamps();

-- R4: durable policy profiles + finding exceptions (also created idempotently in
-- run_schema_migrations for existing installs).
CREATE TABLE IF NOT EXISTS policy_profiles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,
    product_area TEXT NOT NULL DEFAULT 'ai_gate',
    environment TEXT NOT NULL DEFAULT 'production',
    minimum_block_severity TEXT NOT NULL DEFAULT 'high',
    expires_days INTEGER NOT NULL DEFAULT 30,
    strict_model_intake BOOLEAN NOT NULL DEFAULT false,
    allow_active_exceptions BOOLEAN NOT NULL DEFAULT true,
    owner TEXT,
    version TEXT,
    is_active BOOLEAN NOT NULL DEFAULT true,
    active_from TIMESTAMPTZ,
    active_until TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS finding_exceptions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id TEXT,
    fingerprint TEXT,
    policy_id UUID REFERENCES policy_profiles(id) ON DELETE SET NULL,
    target_id UUID,
    scope TEXT,
    owner TEXT,
    approver TEXT,
    reason TEXT,
    compensating_controls TEXT,
    status TEXT NOT NULL DEFAULT 'active',
    expires_at TIMESTAMPTZ,
    edit_history JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT finding_exceptions_status_check
        CHECK (status IN ('active','approved','accepted_risk','revoked','expired'))
);
CREATE INDEX IF NOT EXISTS idx_finding_exceptions_target_status ON finding_exceptions(target_id, status);
CREATE INDEX IF NOT EXISTS idx_finding_exceptions_finding ON finding_exceptions(finding_id);

-- Model Intake reusable operator trust anchors. Admission requests cannot
-- select these records; only the trusted control plane may resolve them by
-- purpose, environment, and policy.
CREATE TABLE IF NOT EXISTS model_intake_trust_anchors (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,
    description TEXT,
    public_key_pem TEXT,
    public_key_sha256 TEXT,
    policy_profile TEXT,
    purpose TEXT NOT NULL DEFAULT 'publisher_signature',
    environment TEXT NOT NULL DEFAULT 'production',
    valid_from TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    valid_until TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    revocation_reason TEXT,
    issuer_constraint TEXT,
    subject_constraint TEXT,
    builder_id_constraint TEXT,
    source TEXT NOT NULL DEFAULT 'operator',
    version TEXT NOT NULL DEFAULT '1',
    owner TEXT,
    is_active BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT model_intake_trust_anchor_material_check
        CHECK (
            (public_key_pem IS NOT NULL AND btrim(public_key_pem) <> '')
            OR (public_key_sha256 IS NOT NULL AND btrim(public_key_sha256) <> '')
        ),
    CONSTRAINT model_intake_trust_anchor_purpose_check CHECK (purpose IN (
        'publisher_signature','upstream_attestation','runtime_runner','evaluation_runner',
        'data_plane_runner','approval_signer','admission_signer'
    )),
    CONSTRAINT model_intake_trust_anchor_environment_check
        CHECK (environment IN ('development','test','staging','production'))
);
CREATE INDEX IF NOT EXISTS idx_model_intake_trust_anchors_active
    ON model_intake_trust_anchors(is_active, purpose, environment, policy_profile);

CREATE TABLE IF NOT EXISTS model_intake_submissions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID REFERENCES scans(id) ON DELETE SET NULL,
    requested_by TEXT NOT NULL,
    requested_environment TEXT NOT NULL,
    source_kind TEXT NOT NULL,
    source_reference_hash TEXT NOT NULL,
    expected_artifact_sha256 TEXT,
    intended_use JSONB NOT NULL DEFAULT '{}'::jsonb,
    declared_metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    state TEXT NOT NULL DEFAULT 'submitted',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT model_intake_submission_environment_check
        CHECK (requested_environment IN ('development','test','staging','production')),
    CONSTRAINT model_intake_submission_state_check CHECK (state IN (
        'submitted','scanning','evidence_ready','evidence_frozen','awaiting_approval',
        'policy_decided','admitted','promoted','blocked','cancelled'
    ))
);
CREATE INDEX IF NOT EXISTS idx_model_intake_submissions_state
    ON model_intake_submissions(state, created_at DESC);

CREATE TABLE IF NOT EXISTS model_intake_submission_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    submission_id UUID NOT NULL REFERENCES model_intake_submissions(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL,
    reason TEXT NOT NULL,
    previous_state TEXT NOT NULL,
    new_state TEXT NOT NULL,
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_model_intake_submission_events_submission
    ON model_intake_submission_events(submission_id, created_at DESC);

CREATE TABLE IF NOT EXISTS model_intake_subjects (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    submission_id UUID NOT NULL REFERENCES model_intake_submissions(id) ON DELETE CASCADE,
    subject_kind TEXT NOT NULL,
    immutable_uri TEXT,
    sha256 TEXT NOT NULL,
    size_bytes BIGINT,
    manifest_sha256 TEXT,
    source_revision TEXT,
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT model_intake_subject_unique UNIQUE (submission_id, subject_kind, sha256)
);

CREATE TABLE IF NOT EXISTS model_intake_evidence_records (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    submission_id UUID NOT NULL REFERENCES model_intake_submissions(id) ON DELETE CASCADE,
    evidence_type TEXT NOT NULL,
    schema_version TEXT NOT NULL,
    provenance_class TEXT NOT NULL,
    producer_id TEXT NOT NULL,
    producer_version TEXT NOT NULL,
    builder_id TEXT NOT NULL,
    invocation_id TEXT NOT NULL,
    subject_bindings JSONB NOT NULL,
    input_manifest_sha256 TEXT,
    payload_sha256 TEXT NOT NULL,
    payload_json JSONB,
    object_storage_uri TEXT,
    signature_envelope JSONB,
    status TEXT NOT NULL,
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    supersedes_id UUID REFERENCES model_intake_evidence_records(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT model_intake_evidence_invocation_unique UNIQUE (producer_id, invocation_id),
    CONSTRAINT model_intake_evidence_provenance_check CHECK (provenance_class IN (
        'DECLARED','PROVIDER_RESOLVED','GENERATED_STATIC','GENERATED_RUNTIME',
        'GENERATED_EVALUATION','GENERATED_DATA_PLANE','HUMAN_APPROVAL',
        'POLICY_DECISION','DEPLOYMENT_OBSERVED'
    ))
);
CREATE INDEX IF NOT EXISTS idx_model_intake_evidence_submission
    ON model_intake_evidence_records(submission_id, evidence_type, created_at DESC);

CREATE TABLE IF NOT EXISTS model_intake_runner_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    submission_id UUID NOT NULL REFERENCES model_intake_submissions(id) ON DELETE CASCADE,
    operation TEXT NOT NULL CHECK (operation IN ('calibration','runtime','conversion')),
    state TEXT NOT NULL CHECK (state IN ('pending','running','completed','failed')),
    remote_job_id UUID NOT NULL UNIQUE,
    request_sha256 TEXT NOT NULL,
    request_json JSONB NOT NULL,
    result_json JSONB,
    error_json JSONB,
    evidence_record_id UUID REFERENCES model_intake_evidence_records(id) ON DELETE SET NULL,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_model_intake_runner_jobs_submission
    ON model_intake_runner_jobs(submission_id, created_at DESC);

CREATE TABLE IF NOT EXISTS model_intake_agent_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    submission_id UUID NOT NULL REFERENCES model_intake_submissions(id) ON DELETE CASCADE,
    objective TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('awaiting_planner','completed','cancelled')),
    max_iterations INTEGER NOT NULL CHECK (max_iterations BETWEEN 1 AND 30),
    iteration INTEGER NOT NULL DEFAULT 0,
    action_budget INTEGER NOT NULL CHECK (action_budget BETWEEN 1 AND 100),
    actions_used INTEGER NOT NULL DEFAULT 0,
    transcript_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    final_assessment_json JSONB,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_model_intake_agent_sessions_submission
    ON model_intake_agent_sessions(submission_id, created_at DESC);

CREATE TABLE IF NOT EXISTS model_intake_agent_actions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id UUID NOT NULL REFERENCES model_intake_agent_sessions(id) ON DELETE CASCADE,
    iteration INTEGER NOT NULL,
    action_name TEXT NOT NULL,
    arguments_sha256 TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('completed','rejected','error')),
    result_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_model_intake_agent_actions_session
    ON model_intake_agent_actions(session_id, created_at);

CREATE TABLE IF NOT EXISTS model_intake_evidence_manifests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    submission_id UUID NOT NULL REFERENCES model_intake_submissions(id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    manifest_sha256 TEXT NOT NULL UNIQUE,
    evidence_ids JSONB NOT NULL,
    manifest_json JSONB NOT NULL,
    deployment_bundle_json JSONB NOT NULL,
    subject_bundle_sha256 TEXT NOT NULL,
    frozen_at TIMESTAMPTZ NOT NULL,
    frozen_by TEXT NOT NULL,
    supersedes_id UUID REFERENCES model_intake_evidence_manifests(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT model_intake_evidence_manifest_version_unique UNIQUE (submission_id, version)
);

CREATE TABLE IF NOT EXISTS model_intake_approval_receipts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    submission_id UUID NOT NULL REFERENCES model_intake_submissions(id) ON DELETE CASCADE,
    evidence_manifest_id UUID NOT NULL REFERENCES model_intake_evidence_manifests(id) ON DELETE CASCADE,
    receipt_sha256 TEXT NOT NULL UNIQUE,
    receipt_json JSONB NOT NULL,
    approval_type TEXT NOT NULL,
    decision TEXT NOT NULL,
    approved_by_subject TEXT NOT NULL,
    approved_by_role TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    revocation_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS model_intake_policy_decisions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    submission_id UUID NOT NULL REFERENCES model_intake_submissions(id) ON DELETE CASCADE,
    evidence_manifest_id UUID NOT NULL REFERENCES model_intake_evidence_manifests(id) ON DELETE CASCADE,
    decision_sha256 TEXT NOT NULL UNIQUE,
    decision_json JSONB NOT NULL,
    decision TEXT NOT NULL,
    policy_provider TEXT NOT NULL,
    policy_bundle_sha256 TEXT NOT NULL,
    input_sha256 TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS model_intake_deployment_bindings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    submission_id UUID NOT NULL REFERENCES model_intake_submissions(id) ON DELETE CASCADE,
    admission_id UUID,
    deployment_bundle_sha256 TEXT NOT NULL,
    environment TEXT NOT NULL,
    observed_bundle_sha256 TEXT,
    verifier_status TEXT NOT NULL DEFAULT 'not_observed',
    deployment_reference TEXT,
    observed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS model_intake_admissions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL UNIQUE REFERENCES scans(id) ON DELETE CASCADE,
    target_id UUID REFERENCES targets(id) ON DELETE SET NULL,
    submission_id UUID REFERENCES model_intake_submissions(id) ON DELETE SET NULL,
    artifact_sha256 TEXT NOT NULL,
    repository_snapshot_sha256 TEXT,
    statement_sha256 TEXT NOT NULL UNIQUE,
    admission_package JSONB NOT NULL,
    decision TEXT NOT NULL,
    status TEXT NOT NULL,
    schema_version TEXT NOT NULL DEFAULT 'model-intake-admission/v1',
    deployment_bundle_sha256 TEXT,
    evidence_manifest_sha256 TEXT,
    policy_decision_sha256 TEXT,
    target_environment TEXT,
    idempotency_key_sha256 TEXT UNIQUE,
    policy_profile TEXT,
    policy_version TEXT,
    issued_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    reassessment_due_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    revoked_by TEXT,
    revocation_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT model_intake_admission_status_check
        CHECK (status IN ('active','denied','reassessment_required','revoked','expired','superseded'))
);
CREATE INDEX IF NOT EXISTS idx_model_intake_admissions_subject
    ON model_intake_admissions(artifact_sha256, status, expires_at);
CREATE INDEX IF NOT EXISTS idx_model_intake_admissions_reassessment
    ON model_intake_admissions(status, reassessment_due_at);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'model_intake_deployment_bindings_admission_id_fkey'
          AND conrelid = 'model_intake_deployment_bindings'::regclass
    ) THEN
        ALTER TABLE model_intake_deployment_bindings
        ADD CONSTRAINT model_intake_deployment_bindings_admission_id_fkey
        FOREIGN KEY (admission_id) REFERENCES model_intake_admissions(id) ON DELETE SET NULL;
    END IF;
END
$$;

CREATE TABLE IF NOT EXISTS model_intake_admission_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    admission_id UUID NOT NULL REFERENCES model_intake_admissions(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    trigger_type TEXT,
    actor TEXT,
    reason TEXT,
    previous_status TEXT,
    new_status TEXT,
    evidence_digest TEXT,
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_model_intake_admission_events_admission
    ON model_intake_admission_events(admission_id, created_at DESC);

-- R9: durable AI surface inventory + attempt ledger (also created idempotently in
-- run_schema_migrations for existing installs).
CREATE TABLE IF NOT EXISTS ai_surfaces (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    ai_target_id UUID REFERENCES ai_targets(id) ON DELETE CASCADE,
    surface_type TEXT NOT NULL DEFAULT 'api_chat',
    endpoint_url TEXT,
    auth_kind TEXT,
    owner TEXT,
    environment TEXT,
    risk_tier TEXT,
    data_classification TEXT,
    tools_count INTEGER NOT NULL DEFAULT 0,
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_seen TIMESTAMPTZ,
    last_tested TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ai_surfaces_target_unique UNIQUE (ai_target_id)
);

CREATE TABLE IF NOT EXISTS ai_surface_attempts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    surface_id UUID REFERENCES ai_surfaces(id) ON DELETE CASCADE,
    scan_id UUID,
    probe_pack TEXT,
    scan_profile TEXT,
    environment TEXT,
    families TEXT[],
    status TEXT,
    proof_state TEXT,
    findings_count INTEGER NOT NULL DEFAULT 0,
    critical_high_count INTEGER NOT NULL DEFAULT 0,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ai_surface_attempts_unique UNIQUE (surface_id, scan_id)
);
CREATE INDEX IF NOT EXISTS idx_ai_surface_attempts_surface ON ai_surface_attempts(surface_id, completed_at DESC);

-- Owned-fleet identity and enrollment foundation. Raw enrollment tokens and
-- node credentials are returned once and never stored; only domain-separated
-- hashes live in Postgres.
CREATE TABLE IF NOT EXISTS nodes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    hostname TEXT,
    role TEXT NOT NULL CHECK (role IN ('control_plane', 'worker')),
    overlay_ip INET UNIQUE,
    wireguard_public_key TEXT UNIQUE,
    egress_ip INET,
    region TEXT,
    labels JSONB NOT NULL DEFAULT '{}'::jsonb,
    build_fingerprint TEXT,
    worker_image_digest TEXT,
    active_worker_image_digest TEXT,
    agent_version TEXT,
    desired_state_version INTEGER NOT NULL DEFAULT 1 CHECK (desired_state_version > 0),
    desired_state_changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    applied_state_version INTEGER NOT NULL DEFAULT 0 CHECK (applied_state_version >= 0),
    last_error TEXT,
    desired_worker_count INTEGER NOT NULL DEFAULT 0 CHECK (desired_worker_count BETWEEN 0 AND 128),
    active_worker_count INTEGER NOT NULL DEFAULT 0 CHECK (active_worker_count BETWEEN 0 AND 128),
    capacity JSONB NOT NULL DEFAULT '{}'::jsonb,
    status TEXT NOT NULL DEFAULT 'joining'
        CHECK (status IN ('joining', 'healthy', 'stale', 'draining', 'disabled')),
    drain BOOLEAN NOT NULL DEFAULT false,
    rollout_in_progress BOOLEAN NOT NULL DEFAULT false,
    last_heartbeat_at TIMESTAMPTZ,
    connection_bundle_delivered_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE scans
    ADD CONSTRAINT scans_executing_node_fk
    FOREIGN KEY (executing_node_id) REFERENCES nodes(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_nodes_status_heartbeat ON nodes(status, last_heartbeat_at DESC);

CREATE TABLE IF NOT EXISTS fleet_node_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id UUID REFERENCES nodes(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    actor_type TEXT NOT NULL CHECK (actor_type IN ('operator','node','system','broker')),
    severity TEXT NOT NULL DEFAULT 'info' CHECK (severity IN ('info','warning','error')),
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_fleet_node_events_node_created
    ON fleet_node_events(node_id, created_at DESC);

CREATE TABLE IF NOT EXISTS broker_job_leases (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    worker_id TEXT NOT NULL,
    queue_name TEXT NOT NULL,
    stream_key TEXT NOT NULL,
    message_id TEXT NOT NULL,
    consumer_name TEXT NOT NULL,
    lease_token_hash TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    budget_reservation JSONB NOT NULL DEFAULT '{}'::jsonb,
    job_id TEXT,
    scan_id UUID,
    status TEXT NOT NULL DEFAULT 'leased'
        CHECK (status IN ('leased','submitted','ingesting','completed','failed','cancelled','lost')),
    delivery_attempts INTEGER NOT NULL DEFAULT 1,
    lease_expires_at TIMESTAMPTZ NOT NULL,
    last_heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ingest_enqueued_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (stream_key, message_id)
);
CREATE INDEX IF NOT EXISTS idx_broker_job_leases_node_status
    ON broker_job_leases(node_id, status, lease_expires_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_broker_job_leases_active_worker
    ON broker_job_leases(node_id, worker_id) WHERE status = 'leased';

CREATE TABLE IF NOT EXISTS broker_job_results (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    lease_id UUID NOT NULL UNIQUE REFERENCES broker_job_leases(id) ON DELETE CASCADE,
    result_sha256 TEXT NOT NULL,
    result JSONB NOT NULL,
    submitted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ingested_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS node_join_tokens (
    token_hash TEXT PRIMARY KEY,
    token_id UUID NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    role TEXT NOT NULL CHECK (role = 'worker'),
    transport TEXT NOT NULL CHECK (transport IN ('overlay', 'broker')),
    expires_at TIMESTAMPTZ NOT NULL,
    max_uses INTEGER NOT NULL DEFAULT 1 CHECK (max_uses BETWEEN 1 AND 128),
    use_count INTEGER NOT NULL DEFAULT 0 CHECK (use_count BETWEEN 0 AND max_uses),
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_node_join_tokens_expires ON node_join_tokens(expires_at)
    WHERE consumed_at IS NULL;

CREATE TABLE IF NOT EXISTS node_credentials (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    credential_hash TEXT NOT NULL UNIQUE,
    credential_version INTEGER NOT NULL DEFAULT 1 CHECK (credential_version > 0),
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT node_credentials_node_version_unique UNIQUE (node_id, credential_version)
);
CREATE INDEX IF NOT EXISTS idx_node_credentials_active ON node_credentials(node_id, credential_version DESC)
    WHERE revoked_at IS NULL;

-- Opaque, body-bound retry receipts for release-critical public V2 writes.
-- Raw keys and request bodies (including credentials/collections) are never stored.
CREATE TABLE IF NOT EXISTS public_api_idempotency (
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    key_sha256 TEXT NOT NULL CHECK (key_sha256 ~ '^[0-9a-f]{64}$'),
    request_sha256 TEXT NOT NULL CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
    state TEXT NOT NULL DEFAULT 'processing'
        CHECK (state IN ('processing','completed')),
    response_status INTEGER,
    response_headers JSONB NOT NULL DEFAULT '{}'::jsonb,
    response_body BYTEA,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    PRIMARY KEY (method, path, key_sha256)
);
CREATE INDEX IF NOT EXISTS idx_public_api_idempotency_updated
    ON public_api_idempotency(updated_at);


-- One row per HTTP call a Scan or Hunt made. Bodies and headers live in the
-- content-addressed evidence store; the row carries the identity of the work that
-- made the call so a scan or hunt can be replayed and audited after the fact.
CREATE TABLE IF NOT EXISTS http_transactions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    plane TEXT NOT NULL CHECK (plane IN ('scan','hunt','device','interactive')),
    sequence INTEGER NOT NULL DEFAULT 0,
    scan_id UUID REFERENCES scans(id) ON DELETE CASCADE,
    hunt_run_id UUID REFERENCES hunt_runs(id) ON DELETE CASCADE,
    hunt_action_id UUID,
    scan_action_id TEXT,
    target_id UUID REFERENCES targets(id) ON DELETE SET NULL,
    device_target_id UUID REFERENCES device_targets(id) ON DELETE SET NULL,
    capability_name TEXT,
    adapter TEXT,
    principal_slot TEXT,
    method TEXT NOT NULL,
    url TEXT NOT NULL,
    http_version TEXT,
    status_code INTEGER,
    request_headers_object_id UUID REFERENCES evidence_objects(id) ON DELETE SET NULL,
    request_body_object_id UUID REFERENCES evidence_objects(id) ON DELETE SET NULL,
    request_body_sha256 TEXT,
    request_body_bytes INTEGER NOT NULL DEFAULT 0,
    response_headers_object_id UUID REFERENCES evidence_objects(id) ON DELETE SET NULL,
    response_body_object_id UUID REFERENCES evidence_objects(id) ON DELETE SET NULL,
    response_body_sha256 TEXT,
    response_body_bytes INTEGER NOT NULL DEFAULT 0,
    remote_ip TEXT,
    direct_origin BOOLEAN NOT NULL DEFAULT false,
    redirect_of UUID,
    started_at TIMESTAMPTZ,
    elapsed_ms INTEGER,
    error TEXT,
    truncated BOOLEAN NOT NULL DEFAULT false,
    retention_class TEXT NOT NULL DEFAULT 'sensitive',
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- The masked origin and path an archive search matches (never the raw URL).
    search_url TEXT,
    CONSTRAINT http_transactions_owner_check CHECK (
        num_nonnulls(scan_id, hunt_run_id) = 1
    )
);
CREATE INDEX IF NOT EXISTS idx_http_transactions_scan
    ON http_transactions(scan_id, sequence) WHERE scan_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_http_transactions_hunt
    ON http_transactions(hunt_run_id, sequence) WHERE hunt_run_id IS NOT NULL;
-- The four evidence-object FK indexes (idx_http_transactions_{req,resp}_{headers,body}_obj)
-- are built CONCURRENTLY by the API in the background on fresh and upgraded databases alike
-- (retest_contract.RETENTION_SCALE_INDEXES), so both converge without a blocking build.
CREATE INDEX IF NOT EXISTS idx_http_transactions_target
    ON http_transactions(target_id, started_at DESC) WHERE target_id IS NOT NULL;

-- What the archive attempted versus what it holds. Capture and persistence failures are
-- swallowed so they cannot fail a scan, so the row count alone cannot say whether an
-- archive is the whole run.
CREATE TABLE IF NOT EXISTS http_archive_stats (
    owner_kind TEXT NOT NULL CHECK (owner_kind IN ('scan','hunt')),
    owner_id UUID NOT NULL,
    attempted INTEGER NOT NULL DEFAULT 0,
    stored INTEGER NOT NULL DEFAULT 0,
    failed INTEGER NOT NULL DEFAULT 0,
    dropped INTEGER NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (owner_kind, owner_id)
);

-- Reviewable proposals to change target instructions (api/targets/instruction_proposals.py).
-- Advisory until an operator accepts one; the same definition the startup migration installs.
CREATE TABLE IF NOT EXISTS target_instruction_proposals (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    base_revision INTEGER NOT NULL CHECK (base_revision >= 0),
    base_sha256 TEXT CHECK (base_sha256 IS NULL OR base_sha256 ~ '^[0-9a-f]{64}$'),
    title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 120),
    methodology TEXT NOT NULL,
    methodology_sha256 TEXT NOT NULL CHECK (methodology_sha256 ~ '^[0-9a-f]{64}$'),
    reason TEXT NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(evidence_refs) = 'array'),
    proposed_by TEXT NOT NULL CHECK (proposed_by ~ '^(hunt|operator):' AND length(proposed_by) <= 200),
    hunt_run_id UUID REFERENCES hunt_runs(id) ON DELETE SET NULL,
    rebased_from UUID REFERENCES target_instruction_proposals(id) ON DELETE SET NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','accepted','rejected','superseded')),
    decided_by TEXT CHECK (decided_by IS NULL OR length(decided_by) <= 200),
    decided_at TIMESTAMPTZ,
    decision_note TEXT CHECK (decision_note IS NULL OR length(decision_note) <= 2000),
    applied_revision INTEGER,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    kind TEXT NOT NULL DEFAULT 'instructions',
    action_operation TEXT,
    action_id UUID,
    action_body JSONB
);
DO $proposals$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conrelid = 'target_instruction_proposals'::regclass
                     AND conname = 'target_instruction_proposals_shape') THEN
        ALTER TABLE target_instruction_proposals
            ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'instructions',
            ADD COLUMN IF NOT EXISTS action_operation TEXT,
            ADD COLUMN IF NOT EXISTS action_id UUID,
            ADD COLUMN IF NOT EXISTS action_body JSONB,
            DROP CONSTRAINT IF EXISTS target_instruction_proposals_methodology_check,
            ADD CONSTRAINT target_instruction_proposals_shape CHECK (length(methodology) >= 1 AND (
                (kind = 'instructions' AND length(methodology) <= 12000
                 AND action_operation IS NULL AND action_id IS NULL AND action_body IS NULL)
                OR (kind = 'saved_action' AND length(methodology) <= 65536
                    AND action_operation IS NOT NULL AND action_operation IN ('create','update','delete')
                    AND (action_operation = 'create') = (action_id IS NULL)
                    AND (action_operation = 'delete') = (action_body IS NULL)
                    AND (action_body IS NULL OR jsonb_typeof(action_body) = 'object'))));
    END IF;
END
$proposals$;
CREATE INDEX IF NOT EXISTS idx_target_instruction_proposals_target
    ON target_instruction_proposals(target_id, status, created_at);
CREATE INDEX IF NOT EXISTS idx_target_instruction_proposals_hunt
    ON target_instruction_proposals(hunt_run_id) WHERE hunt_run_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_target_instruction_proposals_pending
    ON target_instruction_proposals(created_at) WHERE status = 'pending';

-- Attributed interpretations and narrow negative results (api/hunt/interpretations.py).
-- The same definition the startup migration installs.
CREATE TABLE IF NOT EXISTS target_interpretations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('observation','hypothesis','explanation','next_step','note','negative_result')),
    negative_state TEXT CHECK (negative_state IS NULL OR negative_state IN ('experiment_completed_negative','experiment_inconclusive','hypothesis_refuted','finding_dismissed')),
    title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
    body TEXT NOT NULL DEFAULT '' CHECK (length(body) <= 12000),
    provenance TEXT NOT NULL CHECK (provenance IN ('observed','inferred','quoted_from_target')),
    written_by TEXT NOT NULL CHECK (written_by ~ '^(hunt|operator|system):' AND length(written_by) <= 200),
    hunt_run_id UUID REFERENCES hunt_runs(id) ON DELETE SET NULL,
    agent_label TEXT CHECK (agent_label IS NULL OR length(agent_label) <= 80),
    model_label TEXT CHECK (model_label IS NULL OR length(model_label) <= 120),
    observed_at TIMESTAMPTZ,
    evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(evidence_refs) = 'array'),
    conditions JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(conditions) = 'object'),
    conditions_sha256 TEXT NOT NULL CHECK (conditions_sha256 ~ '^[0-9a-f]{64}$'),
    experiment_key TEXT CHECK (experiment_key IS NULL OR experiment_key ~ '^[0-9a-f]{64}$'),
    subject JSONB CHECK (subject IS NULL OR jsonb_typeof(subject) = 'object'),
    finding_id UUID REFERENCES findings(id) ON DELETE CASCADE,
    dismissal_reason TEXT CHECK (dismissal_reason IS NULL OR dismissal_reason IN ('false_positive','accepted_risk','duplicate')),
    supersedes UUID REFERENCES target_interpretations(id) ON DELETE SET NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','superseded','retracted','reopened')),
    status_changed_by TEXT CHECK (status_changed_by IS NULL OR length(status_changed_by) <= 200),
    status_changed_at TIMESTAMPTZ,
    status_note TEXT CHECK (status_note IS NULL OR length(status_note) <= 2000),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT target_interpretations_negative_shape CHECK ((kind = 'negative_result') = (negative_state IS NOT NULL)),
    CONSTRAINT target_interpretations_dismissal_is_human CHECK (
        (negative_state = 'finding_dismissed') IS NOT TRUE
        OR (written_by LIKE 'operator:%' AND hunt_run_id IS NULL AND finding_id IS NOT NULL
            AND dismissal_reason IS NOT NULL)),
    CONSTRAINT target_interpretations_dismissal_fields CHECK (
        negative_state = 'finding_dismissed' OR (finding_id IS NULL AND dismissal_reason IS NULL)),
    CONSTRAINT target_interpretations_reopen_shape CHECK (
        status <> 'reopened' OR negative_state = 'finding_dismissed')
);
DO $interpretation_indexes$
BEGIN
    -- Checked first: CREATE INDEX IF NOT EXISTS takes a SHARE lock on the table even when the index
    -- exists, and this runs at every start.
    IF to_regclass('idx_target_interpretations_target') IS NULL THEN
        CREATE INDEX idx_target_interpretations_target
            ON target_interpretations(target_id, status, created_at DESC);
    END IF;
    IF to_regclass('idx_target_interpretations_hunt') IS NULL THEN
        CREATE INDEX idx_target_interpretations_hunt
            ON target_interpretations(hunt_run_id) WHERE hunt_run_id IS NOT NULL;
    END IF;
    IF to_regclass('idx_target_interpretations_experiment') IS NULL THEN
        CREATE INDEX idx_target_interpretations_experiment
            ON target_interpretations(target_id, experiment_key) WHERE experiment_key IS NOT NULL;
    END IF;
    IF to_regclass('idx_target_interpretations_one_dismissal') IS NULL THEN
        CREATE UNIQUE INDEX idx_target_interpretations_one_dismissal
            ON target_interpretations(finding_id) WHERE negative_state = 'finding_dismissed' AND status = 'active';
    END IF;
END
$interpretation_indexes$;
-- Whatever path changes a finding's status (a route, a scan or verifier re-detecting it, or an
-- earlier engine after a rollback), an operator's dismissal ends when the status leaves the
-- dismissed statuses: it is marked reopened, never left active beside an active finding.
CREATE OR REPLACE FUNCTION target_interpretations_end_dismissal() RETURNS trigger
LANGUAGE plpgsql AS $end_dismissal$
BEGIN
    IF NEW.status IS DISTINCT FROM OLD.status
            AND NEW.status NOT IN ('false_positive', 'accepted_risk') THEN
        UPDATE target_interpretations
           SET status = 'reopened', status_changed_by = 'system:finding-status', status_changed_at = NOW(),
               status_note = 'The finding status changed outside the dismissal.'
         WHERE finding_id = NEW.id AND negative_state = 'finding_dismissed' AND status = 'active';
    END IF;
    RETURN NULL;
END
$end_dismissal$;
DO $end_dismissal_trigger$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'findings_end_dismissal'
                   AND tgrelid = 'findings'::regclass) THEN
        CREATE TRIGGER findings_end_dismissal AFTER UPDATE OF status ON findings
            FOR EACH ROW EXECUTE FUNCTION target_interpretations_end_dismissal();
    END IF;
END
$end_dismissal_trigger$;
DO $applicability_columns$
BEGIN
    -- Checked first: ALTER TABLE takes an exclusive lock even when every column already exists,
    -- and this runs at every start.
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema()
                   AND table_name = 'target_interpretations' AND column_name = 'applicability_checked_at') THEN
        ALTER TABLE target_interpretations
            ADD COLUMN IF NOT EXISTS dependencies JSONB NOT NULL DEFAULT '{}'::jsonb
                CHECK (jsonb_typeof(dependencies) = 'object'),
            ADD COLUMN IF NOT EXISTS applicability TEXT NOT NULL DEFAULT 'unknown'
                CHECK (applicability IN ('applicable','needs_revalidation','historical','unknown')),
            ADD COLUMN IF NOT EXISTS applicability_reason JSONB
                CHECK (applicability_reason IS NULL OR jsonb_typeof(applicability_reason) = 'object'),
            ADD COLUMN IF NOT EXISTS applicability_changed_at TIMESTAMPTZ,
            ADD COLUMN IF NOT EXISTS applicability_checked_at TIMESTAMPTZ;
    END IF;
END
$applicability_columns$;
DO $applicability_indexes$
BEGIN
    -- Checked first: CREATE INDEX IF NOT EXISTS still takes a SHARE lock on the table (it waits
    -- for every open writer) even when the index exists, and this runs at every start.
    IF to_regclass('idx_target_interpretations_applicability') IS NULL THEN
        CREATE INDEX idx_target_interpretations_applicability
            ON target_interpretations(target_id, applicability_checked_at NULLS FIRST)
            WHERE status = 'active' AND dependencies <> '{}'::jsonb;
    END IF;
    -- Later responses of the same request are looked up by path (hunt/knowledge_dependencies.py);
    -- built once, at the first start of a release that has it.
    IF to_regclass('idx_hunt_actions_http_request_path') IS NULL THEN
        CREATE INDEX idx_hunt_actions_http_request_path
            ON hunt_actions ((input_summary->'input'->>'path'), completed_at DESC)
            WHERE capability_name = 'http.request';
    END IF;
END
$applicability_indexes$;
-- Releases an operator declared for a target (api/hunt/release_markers.py): the point
-- knowledge.changes since=release starts from when one exists. Reversals retain history.
CREATE TABLE IF NOT EXISTS target_release_markers (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    label TEXT CHECK (label IS NULL OR length(label) BETWEEN 1 AND 120),
    released_at TIMESTAMPTZ NOT NULL,
    declared_by TEXT NOT NULL CHECK (declared_by ~ '^operator:' AND length(declared_by) <= 200),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
DO $release_retraction_columns$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema()
                   AND table_name='target_release_markers' AND column_name='retracted_at') THEN
        ALTER TABLE target_release_markers ADD COLUMN retracted_at TIMESTAMPTZ,
            ADD COLUMN retracted_by TEXT;
    END IF;
END
$release_retraction_columns$;
CREATE TABLE IF NOT EXISTS target_operator_decisions (
    id UUID PRIMARY KEY,
    target_id UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    request_sha256 TEXT NOT NULL CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
    receipt_sha256 TEXT NOT NULL CHECK (receipt_sha256 ~ '^[0-9a-f]{64}$'),
    display JSONB NOT NULL CHECK (jsonb_typeof(display)='object'),
    snapshot TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reverted_at TIMESTAMPTZ,
    reverted_by TEXT
);
DO $operator_decision_index$
BEGIN
    IF to_regclass('idx_target_operator_decisions_target') IS NULL THEN
        CREATE INDEX idx_target_operator_decisions_target
            ON target_operator_decisions(target_id,created_at DESC);
    END IF;
END
$operator_decision_index$;
DO $release_marker_index$
BEGIN
    IF to_regclass('idx_target_release_markers_target') IS NULL THEN
        CREATE INDEX idx_target_release_markers_target
            ON target_release_markers(target_id, released_at DESC, created_at DESC);
    END IF;
END
$release_marker_index$;
-- Continue-after-release usage and reuse advice (api/hunt/knowledge_measures.py): which required
-- re-tests a continue report listed when someone read it, and every skip advice
-- knowledge.check_experiment gave. Read back by the continuation measures; no text is stored.
CREATE TABLE IF NOT EXISTS knowledge_continue_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('report_read','skip_advice')),
    reader TEXT NOT NULL CHECK (reader ~ '^(hunt|operator):' AND length(reader) <= 200),
    hunt_run_id UUID REFERENCES hunt_runs(id) ON DELETE SET NULL,
    since_at TIMESTAMPTZ,
    set_digest TEXT CHECK (set_digest IS NULL OR length(set_digest) <= 64),
    required JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(required) = 'array'),
    routes JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(routes) = 'array'),
    entry_id UUID,
    request JSONB CHECK (request IS NULL OR jsonb_typeof(request) = 'object'),
    reads INTEGER NOT NULL DEFAULT 1 CHECK (reads > 0),
    first_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
DO $continue_events_index$
BEGIN
    IF to_regclass('idx_knowledge_continue_events_target') IS NULL THEN
        CREATE INDEX idx_knowledge_continue_events_target
            ON knowledge_continue_events(target_id, kind, first_at DESC);
    END IF;
END
$continue_events_index$;

-- Discovered secrets (2.10): api/hunt/discovered_secrets.py, installed by the startup migration too.
-- The highest signed intelligence bundle_version ever put in force; the loader refuses a lower one.
CREATE TABLE IF NOT EXISTS intel_bundle_high_water (
    singleton BOOLEAN PRIMARY KEY DEFAULT true CHECK (singleton),
    bundle_version BIGINT NOT NULL CHECK (bundle_version > 0),
    key_id TEXT,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS discovered_secrets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    value_ciphertext TEXT NOT NULL CHECK (value_ciphertext LIKE 'enc:fernet:%'),
    value_digest TEXT NOT NULL CHECK (value_digest ~ '^[0-9a-f]{64}$'),
    kind TEXT NOT NULL CHECK (kind IN ('password','api_key','bearer_token','jwt','private_key','connection_url','cookie','other')),
    label TEXT NOT NULL DEFAULT '' CHECK (length(label) <= 120),
    length INTEGER NOT NULL CHECK (length BETWEEN 1 AND 8192),
    source JSONB NOT NULL CHECK (jsonb_typeof(source) = 'object'
        AND source->>'kind' IN ('hunt_action','scan_finding','retest')),
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    seen_count INTEGER NOT NULL DEFAULT 1 CHECK (seen_count > 0),
    state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active','revoked_by_operator','expired','superseded')),
    state_changed_by TEXT CHECK (state_changed_by IS NULL OR length(state_changed_by) <= 200),
    state_changed_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL,
    promoted_profile_id UUID,
    -- 2.11: what the worker read from the value without disclosing it (hunt/secret_transforms.py);
    -- NULL until derived (a row stored before 2.11 is filled in by the sweeper).
    derived JSONB CHECK (derived IS NULL OR jsonb_typeof(derived) = 'object'),
    CONSTRAINT discovered_secrets_target_value_unique UNIQUE (target_id, value_digest)
);
DO $ds_derived$
BEGIN
    -- Checked first: ALTER TABLE takes an exclusive lock even when the column exists.
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = current_schema() AND table_name = 'discovered_secrets'
          AND column_name = 'derived'
    ) THEN
        -- Nullable, no default, no backfill: no table rewrite under the startup lock.
        ALTER TABLE discovered_secrets ADD COLUMN derived JSONB
            CHECK (derived IS NULL OR jsonb_typeof(derived) = 'object');
    END IF;
END
$ds_derived$;
DO $i_discovered_secrets_target$
BEGIN
    IF to_regclass('idx_discovered_secrets_target') IS NULL THEN
        CREATE INDEX idx_discovered_secrets_target
            ON discovered_secrets(target_id, last_seen_at DESC);
    END IF;
END
$i_discovered_secrets_target$;
CREATE TABLE IF NOT EXISTS discovered_secret_uses (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    secret_id UUID NOT NULL REFERENCES discovered_secrets(id) ON DELETE CASCADE,
    hunt_run_id UUID REFERENCES hunt_runs(id) ON DELETE SET NULL,
    action_id UUID REFERENCES hunt_actions(id) ON DELETE SET NULL,
    destination_host TEXT NOT NULL DEFAULT '' CHECK (length(destination_host) <= 255),
    -- An operator who revealed the value (no Hunt, no action), or NULL for a Hunt's use.
    revealed_by TEXT CHECK (revealed_by IS NULL OR length(revealed_by) BETWEEN 1 AND 200),
    used_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
DO $i_discovered_secret_uses_secret$
BEGIN
    IF to_regclass('idx_discovered_secret_uses_secret') IS NULL THEN
        CREATE INDEX idx_discovered_secret_uses_secret
            ON discovered_secret_uses(secret_id, used_at DESC);
    END IF;
END
$i_discovered_secret_uses_secret$;
DO $i_discovered_secret_uses_run$
BEGIN
    IF to_regclass('idx_discovered_secret_uses_run') IS NULL THEN
        CREATE INDEX idx_discovered_secret_uses_run ON discovered_secret_uses(hunt_run_id);
    END IF;
END
$i_discovered_secret_uses_run$;
DO $ds_uses_try$
BEGIN
    -- 2.11 (hunt/secret_try.py): the person's grant an attempt on another target's login used,
    -- and what the login answered. Checked first: ALTER TABLE takes an exclusive lock even when
    -- the column exists. Nullable, no default, no foreign key: no rewrite, no lock on another table.
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = current_schema() AND table_name = 'discovered_secret_uses'
          AND column_name = 'permission_grant_id'
    ) THEN
        ALTER TABLE discovered_secret_uses ADD COLUMN permission_grant_id UUID;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = current_schema() AND table_name = 'discovered_secret_uses'
          AND column_name = 'outcome'
    ) THEN
        ALTER TABLE discovered_secret_uses ADD COLUMN outcome TEXT
            CHECK (outcome IS NULL OR length(outcome) <= 80);
    END IF;
END
$ds_uses_try$;
CREATE TABLE IF NOT EXISTS discovered_secret_grants (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    secret_id UUID NOT NULL REFERENCES discovered_secrets(id) ON DELETE CASCADE,
    target_id UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    granted_by TEXT NOT NULL CHECK (length(granted_by) BETWEEN 1 AND 200),
    granted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT discovered_secret_grants_unique UNIQUE (secret_id, target_id)
);
DO $i_discovered_secret_grants_target$
BEGIN
    IF to_regclass('idx_discovered_secret_grants_target') IS NULL THEN
        CREATE INDEX idx_discovered_secret_grants_target ON discovered_secret_grants(target_id);
    END IF;
END
$i_discovered_secret_grants_target$;
