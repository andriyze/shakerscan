"""Shared eligibility predicate for active Hunt projections and continuation/change recommendations.

Follow explicit interpretation citations and subjects, never text similarity or
writer identity. A superseding version is not automatically a derivative.
Keep operator history and the original decision receipts unchanged.
"""

# The outer relation is the unaliased target_interpretations. UNION deduplicates
# ancestors even in a diamond or cyclic legacy graph. Look up parents by UUID;
# most evidence IDs refer to actions, not interpretations. Only review state
# crosses the projection boundary, never a parent's text or identifier.
REVIEWABLE = """(
    CASE WHEN target_interpretations.evidence_refs='[]'::jsonb
         AND target_interpretations.subject->>'type' IS DISTINCT FROM 'interpretation'
         THEN TRUE ELSE NOT EXISTS (
        WITH RECURSIVE lineage(id) AS (
            SELECT target_interpretations.id
            UNION
            SELECT parent.id
            FROM lineage
            JOIN target_interpretations node ON node.id=lineage.id
            CROSS JOIN LATERAL jsonb_array_elements_text(
                CASE WHEN jsonb_typeof(node.evidence_refs)='array' THEN node.evidence_refs
                     ELSE '[]'::jsonb END ||
                CASE WHEN node.subject->>'type'='interpretation'
                     THEN jsonb_build_array(node.subject->>'id') ELSE '[]'::jsonb END
            ) AS citation(ref)
            JOIN target_interpretations parent ON parent.id=CASE
                WHEN citation.ref ~* '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
                THEN citation.ref::uuid END
        )
        SELECT 1 FROM lineage JOIN target_interpretations ancestor USING (id)
        WHERE ancestor.id<>target_interpretations.id AND (
            ancestor.status IN ('retracted','reopened')
            OR (ancestor.target_id<>target_interpretations.target_id AND
                target_asset_access_owner(ancestor.target_id) IS DISTINCT FROM
                target_asset_access_owner(target_interpretations.target_id))
        )
    ) END
)"""
