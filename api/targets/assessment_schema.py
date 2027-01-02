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
"""
