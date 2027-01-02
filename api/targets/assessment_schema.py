"""Installed under the unified startup lock before tenant triggers and policies."""
ASSESSMENT_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS assessment_notes (
    target_id UUID PRIMARY KEY REFERENCES targets(id) ON DELETE CASCADE,
    revision BIGINT NOT NULL,
    sealed TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS assessment_snapshots (
    id UUID PRIMARY KEY,
    target_id UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    digest TEXT NOT NULL,
    finding_count INTEGER NOT NULL,
    sealed TEXT NOT NULL,
    UNIQUE (target_id, id)
);
-- NULL identifies older encrypted versions whose scope must be checked before listing.
ALTER TABLE assessment_snapshots ADD COLUMN IF NOT EXISTS paired BOOLEAN;
CREATE INDEX IF NOT EXISTS idx_assessment_snapshots_target ON assessment_snapshots(target_id, created_at DESC);
CREATE TABLE IF NOT EXISTS assessment_reviews (
    id UUID PRIMARY KEY,
    target_id UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    snapshot_id UUID NOT NULL,
    finding_id UUID NOT NULL,
    route TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    sealed TEXT NOT NULL,
    FOREIGN KEY (target_id,snapshot_id) REFERENCES assessment_snapshots(target_id,id) ON DELETE CASCADE,
    UNIQUE (snapshot_id,finding_id,route)
);

-- Deleting a finding also removes all its Hunt verification rows. An empty
-- ledger would then be indistinguishable from a Hunt that verified nothing.
-- Keep just the fact of loss on surviving runs, never a deleted finding ID.
-- Even ADD COLUMN IF NOT EXISTS takes an exclusive lock. On restart, leave
-- concurrent Hunt index builds alone when this migration is already installed.
DO $history_column$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_attribute
        WHERE attrelid = 'hunt_runs'::regclass AND attname = 'verification_history_incomplete'
          AND NOT attisdropped
    ) THEN
        ALTER TABLE hunt_runs ADD COLUMN verification_history_incomplete BOOLEAN NOT NULL DEFAULT FALSE;
    END IF;
END
$history_column$;
CREATE OR REPLACE FUNCTION assessment_mark_lost_hunt_proof() RETURNS trigger
LANGUAGE plpgsql AS $mark_loss$
BEGIN
    EXECUTE format('UPDATE %I.hunt_runs SET verification_history_incomplete = TRUE
                    WHERE NOT verification_history_incomplete
                      AND id IN (SELECT hunt_run_id FROM removed_verifications)', TG_TABLE_SCHEMA);
    RETURN NULL;
END
$mark_loss$;
DO $install$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'assessment_hunt_proof_deleted'
                   AND tgrelid = 'finding_hunt_verifications'::regclass) THEN
        CREATE TRIGGER assessment_hunt_proof_deleted AFTER DELETE ON finding_hunt_verifications
            REFERENCING OLD TABLE AS removed_verifications
            FOR EACH STATEMENT EXECUTE FUNCTION assessment_mark_lost_hunt_proof();
    END IF;
END
$install$;
"""
