"""Canonical target de-duplication — the canonical key, the per-group row merge, and a
full-DB merge. Shared by the POST /targets/dedupe endpoint (api.py) and the schema
migration (retest_contract.py) so dirty installs heal with the same tested logic
instead of leaving target creation broken when the UNIQUE index can't be built.

This module imports nothing from api/retest_contract, so it is safe to import from both.
"""
import ipaddress
import re
import urllib.parse
import uuid
from typing import Any


RETENTION_PREVIEW_FK_CONSTRAINT = "evidence_objects_retention_delete_preview_fk"


class TargetMergeBlockedError(RuntimeError):
    """A target merge would invalidate an in-flight retention deletion intent."""

    def __init__(self, target_ids: list[Any], preview_ids: list[Any] | None = None):
        self.target_ids = sorted({str(item) for item in target_ids if item})
        self.preview_ids = sorted({str(item) for item in (preview_ids or []) if item})
        super().__init__(
            "Target merge is blocked while an evidence retention deletion is executing"
        )

    def api_detail(self) -> dict[str, Any]:
        return {
            "error": "target_merge_blocked_by_evidence_retention",
            "message": (
                "Cannot merge these targets while an evidence retention deletion is executing. "
                "Resume or finish the unfinished Evidence cleanup, then retry the merge."
            ),
            "target_ids": self.target_ids,
            "preview_ids": self.preview_ids,
        }


async def ensure_no_executing_retention_previews(conn, target_ids: list[Any]) -> None:
    """Fail closed before a merge can rewrite/delete an executing preview's target."""
    normalized = sorted({uuid.UUID(str(item)) for item in target_ids if item})
    if not normalized:
        return
    rows = await conn.fetch(
        """
        SELECT id, target_id
        FROM evidence_retention_previews
        WHERE target_id = ANY($1::uuid[])
          AND status = 'executing'
        ORDER BY target_id, id
        FOR SHARE
        """,
        normalized,
    )
    if rows:
        raise TargetMergeBlockedError(
            [row["target_id"] for row in rows],
            [row["id"] for row in rows],
        )


_WWW_SUBDOMAIN_RE = re.compile(r"^www\.[^.]+\..+$")


def canonical_domain_host(host: Any) -> str:
    """Normalize a hostname so ``www.example.com`` and ``example.com`` share one identity.

    Strips a single leading ``www.`` only when at least two labels remain (so ``www.com``
    and ``www.localhost`` stay intact, and IP literals are returned in compressed form).
    """
    value = str(host or "").strip().strip("[]").rstrip(".").lower()
    if not value:
        return ""
    try:
        return ipaddress.ip_address(value).compressed.lower()
    except ValueError:
        pass
    if _WWW_SUBDOMAIN_RE.match(value):
        return value[4:]
    return value


def canonical_web_host(url: Any) -> str:
    """Return the host identity shared by every HTTP(S) origin on that host.

    Scheme, credentials, port, path, query, fragment, and a leading ``www.`` label are
    deliberately not part of a web target's identity. Concrete scheme/host/port origins
    remain on stored target URLs and scans/hunts.
    """
    raw = str(url or "").strip()
    if not raw:
        return ""
    candidate = raw if "://" in raw else f"//{raw}"
    try:
        parsed = urllib.parse.urlsplit(candidate)
        host = str(parsed.hostname or "").strip().strip("[]").rstrip(".").lower()
    except ValueError:
        return ""
    return canonical_domain_host(host)


def canonical_web_asset(url: Any) -> str:
    """The asset a web target names: its host, plus its port when that port is not the
    scheme's default.

    ``http://app`` and ``https://app`` are one asset (one application behind 80/443), but
    ``https://app:8443`` is a different service on the same host: a target created for it
    used to dedupe into the ``https://app`` row and every scan and Hunt kept going to the
    closed 443. Path, query, fragment and credentials stay out of the identity.
    """
    host = canonical_web_host(url)
    if not host:
        return ""
    raw = str(url or "").strip()
    candidate = raw if "://" in raw else f"//{raw}"
    try:
        parsed = urllib.parse.urlsplit(candidate)
        port = parsed.port
    except ValueError:
        return host
    scheme = str(parsed.scheme or "").lower()
    default = 443 if scheme == "https" else 80 if scheme == "http" else None
    if port is None or port == default:
        return host
    return f"{host}:{port}"


def canonical_target_key(url: Any, discovery_source: Any = None) -> str:
    """Return the durable target identity key.

    Web targets are host assets keyed by canonical host (collapsing ``www.`` with its apex)
    and non-default port: every HTTP(S) scheme on the default ports shares one ``web:`` key,
    and a service on another port is its own target. Host assets use ``host:<canonical_host>``
    (preserving ``:retired:<id>`` suffixes for archived hosts). Model Intake rows are artifact
    subjects and therefore retain their complete scheme-insensitive path/query identity under
    ``artifact:``.

    This MUST stay equivalent to ``targets_set_canonical_key`` in ``db/init.sql``,
    ``targets/asset_invariants.py``, and ``retest_contract.py`` for normalized stored URLs.
    """
    raw = str(url or "").strip().lower()
    source = str(discovery_source or "").strip().lower()
    if source == "host":
        retired_suffix = ""
        if "#retired=" in raw:
            raw, retired_id = raw.split("#retired=", 1)
            retired_suffix = f":retired:{retired_id}"
        host_part = re.sub(r"^host://", "", raw)
        host_part = re.sub(r"[/?#].*$", "", host_part).strip("[]")
        canon = canonical_domain_host(host_part)
        return f"host:{canon}{retired_suffix}" if canon else f"host:{retired_suffix}"
    if source == "model-intake":
        subject = re.sub(r"^https?://", "", raw).rstrip("/")
        return f"artifact:{subject}"
    asset = canonical_web_asset(raw)
    return f"web:{asset}" if asset else "web:"


# target_id-bearing tables with a UNIQUE(target_id, ...) constraint: reassigning a
# duplicate's rows can collide, so colliding rows are dropped first (survivor- or
# lower-id-sibling-wins; NULL keys never collide).
MERGE_UNIQUE_TABLES: list[tuple[str, list[str]]] = [
    ("application_graph_nodes", ["node_type", "node_key"]),
    ("application_graph_edges", ["src_key", "dst_key", "edge_type"]),
    ("target_principal_provisioning_attempts", ["auth_state"]),
    # Discovered secrets follow the surviving target; the same value on both keeps the survivor's.
    ("discovered_secrets", ["value_digest"]),
    ("discovered_secret_grants", ["secret_id"]),
]
# target_id-bearing tables without a target_id unique constraint — plain reassignment.
MERGE_PLAIN_TABLES: list[str] = [
    "agent_context_packs", "campaign_actions", "campaigns",
    "evidence_instances", "evidence_retention_previews", "export_events",
    "finding_exceptions", "finding_verifications", "model_intake_admissions",
    "refuter_reviews", "research_episodes", "scan_campaigns", "scans", "schedules",
    "target_invariant_contracts",
    # Interpretations (and finding dismissals) and instruction proposals follow their target.
    "target_interpretations", "target_instruction_proposals", "target_release_markers", "target_operator_decisions",
    # Continue-report usage and reuse advice follow their target (the continuation measures).
    "knowledge_continue_events",
]


async def _table_exists(conn, table: str) -> bool:
    """Migration-safe existence check for tables added after the original schema."""
    fetchval = getattr(conn, "fetchval", None)
    if not callable(fetchval):
        # Lightweight unit-test connections model the current schema and only record
        # mutations. Production asyncpg connections always take the catalog path.
        return True
    return bool(await fetchval(
        "SELECT to_regclass(format('%I.%I', current_schema(), $1::text)) IS NOT NULL",
        table,
    ))


async def _column_exists(conn, table: str, column: str) -> bool:
    """Migration-safe column check for tables whose columns evolved across releases."""
    fetchval = getattr(conn, "fetchval", None)
    if not callable(fetchval):
        return False
    return bool(await fetchval(
        """SELECT EXISTS (
               SELECT 1 FROM information_schema.columns
               WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2
           )""",
        table,
        column,
    ))


async def _merge_named_credentials(conn, survivor_id, dupe_ids: list) -> None:
    if not await _table_exists(conn, "target_credential_profiles"):
        return
    # Keep the most recently rotated credential for each case-insensitive name. The
    # secret stays encrypted; only ownership moves to the surviving target.
    await conn.execute(
        """
        DELETE FROM target_credential_profiles d
        USING target_credential_profiles keep
        WHERE d.target_id = ANY($1::uuid[])
          AND keep.target_id = ANY($2::uuid[])
          AND lower(keep.name) = lower(d.name)
          AND (keep.rotated_at, keep.updated_at, keep.id) > (d.rotated_at, d.updated_at, d.id)
        """,
        dupe_ids,
        [survivor_id, *dupe_ids],
    )
    # If the newest row belonged to a duplicate, remove an older survivor row first.
    await conn.execute(
        """
        DELETE FROM target_credential_profiles old
        USING target_credential_profiles newest
        WHERE old.target_id = $1
          AND newest.target_id = ANY($2::uuid[])
          AND lower(old.name) = lower(newest.name)
          AND (newest.rotated_at, newest.updated_at, newest.id) >
              (old.rotated_at, old.updated_at, old.id)
        """,
        survivor_id,
        dupe_ids,
    )
    await conn.execute(
        "UPDATE target_credential_profiles SET target_id=$2 WHERE target_id=ANY($1::uuid[])",
        dupe_ids,
        survivor_id,
    )


_RANKED_FINDINGS = """
    WITH ranked AS (
        SELECT id, FIRST_VALUE(id) OVER (
            PARTITION BY fingerprint ORDER BY (target_id=$2) DESC, updated_at DESC, id DESC
        ) AS keep_id
        FROM findings WHERE target_id=ANY($1::uuid[])
    )"""


async def _move_dismissals(conn, all_ids: list, survivor_id) -> None:
    """An operator's dismissal of a finding merged into another follows the surviving finding (it
    would otherwise be deleted with the merged-away row). The newest active dismissal stays active
    and its decision is applied to the survivor; any other active one becomes superseded history."""
    await conn.execute(_RANKED_FINDINGS + """,
        moved AS (
            SELECT i.id, r.keep_id, ROW_NUMBER() OVER (PARTITION BY r.keep_id
                                                       ORDER BY i.created_at DESC, i.id DESC) AS rn
            FROM target_interpretations i JOIN ranked r ON i.finding_id=r.id
            WHERE r.id<>r.keep_id AND i.negative_state='finding_dismissed' AND i.status='active'
        )
        UPDATE target_interpretations i SET status='superseded', status_changed_by='system:finding-merge',
            status_changed_at=NOW(), status_note='Merged into a finding that already has an active dismissal.'
        FROM moved m
        WHERE i.id=m.id AND (m.rn>1 OR EXISTS (
            SELECT 1 FROM target_interpretations k WHERE k.finding_id=m.keep_id
              AND k.negative_state='finding_dismissed' AND k.status='active'))
        """, all_ids, survivor_id)
    await conn.execute(_RANKED_FINDINGS + """
        UPDATE target_interpretations i SET finding_id=r.keep_id,
            subject=jsonb_build_object('type','finding','id',r.keep_id::text)
        FROM ranked r
        WHERE i.finding_id=r.id AND r.id<>r.keep_id AND i.negative_state='finding_dismissed'
        """, all_ids, survivor_id)
    await conn.execute("""
        UPDATE findings f SET status=CASE WHEN i.dismissal_reason='accepted_risk' THEN 'accepted_risk'
                                          ELSE 'false_positive' END,
            analyst_verdict=i.dismissal_reason, updated_at=NOW()
        FROM target_interpretations i
        WHERE i.finding_id=f.id AND i.negative_state='finding_dismissed' AND i.status='active'
          AND f.target_id=ANY($1::uuid[]) AND f.status NOT IN ('false_positive','accepted_risk')
        """, all_ids)


async def _merge_findings(conn, survivor_id, dupe_ids: list) -> None:
    """Merge fingerprint collisions without cascading away proof history."""
    if not await _table_exists(conn, "findings"):
        return
    all_ids = [survivor_id, *dupe_ids]
    if await _table_exists(conn, "evidence_objects"):
        # A finding owns at most one durable evidence object of each type *per scan*.
        # Two canonical-target variants can nevertheless have produced the same finding
        # in the same scan, so moving both objects directly to the surviving finding
        # violates the scan-scoped evidence identity and blocks startup. Collapse
        # only those exact (surviving finding, object type, scan) collisions before the
        # generic child re-parenting below. Prefer evidence already attached to the
        # finding we keep, then the newest object. The surrounding target-merge
        # transaction and retention-preview guard make this atomic and fail closed.
        await conn.execute(
            """
            WITH ranked_findings AS (
                SELECT id,
                       FIRST_VALUE(id) OVER (
                           PARTITION BY fingerprint
                           ORDER BY (target_id=$2) DESC, updated_at DESC, id DESC
                       ) AS keep_id
                FROM findings WHERE target_id=ANY($1::uuid[])
            ), ranked_objects AS (
                SELECT evidence.id,
                       ROW_NUMBER() OVER (
                           PARTITION BY ranked.keep_id, evidence.object_type,
                                        COALESCE(evidence.scan_id, '00000000-0000-0000-0000-000000000000'::uuid)
                           ORDER BY (evidence.finding_id=ranked.keep_id) DESC,
                                    evidence.created_at DESC,
                                    evidence.id DESC
                       ) AS rn
                FROM evidence_objects evidence
                JOIN ranked_findings ranked ON ranked.id=evidence.finding_id
            )
            DELETE FROM evidence_objects evidence
            USING ranked_objects ranked
            WHERE evidence.id=ranked.id AND ranked.rn>1
            """,
            all_ids,
            survivor_id,
        )
    child_tables = (
        "evidence_instances",
        "evidence_objects",
        "export_events",
        "finding_verifications",
        "refuter_reviews",
    )
    for table in child_tables:
        if not await _table_exists(conn, table):
            continue
        await conn.execute(
            f"""
            WITH ranked AS (
                SELECT id,
                       FIRST_VALUE(id) OVER (
                           PARTITION BY fingerprint
                           ORDER BY (target_id=$2) DESC, updated_at DESC, id DESC
                       ) AS keep_id
                FROM findings WHERE target_id=ANY($1::uuid[])
            )
            UPDATE {table} child SET finding_id=r.keep_id
            FROM ranked r WHERE child.finding_id=r.id AND r.id<>r.keep_id
            """,
            all_ids,
            survivor_id,
        )
    if await _table_exists(conn, "target_interpretations"):
        await _move_dismissals(conn, all_ids, survivor_id)
    await conn.execute(
        """
        WITH ranked AS (
            SELECT id, ROW_NUMBER() OVER (
                PARTITION BY fingerprint
                ORDER BY (target_id=$2) DESC, updated_at DESC, id DESC
            ) AS rn
            FROM findings WHERE target_id=ANY($1::uuid[])
        )
        DELETE FROM findings f USING ranked r WHERE f.id=r.id AND r.rn>1
        """,
        all_ids,
        survivor_id,
    )
    if await _column_exists(conn, "findings", "device_target_id"):
        await conn.execute(
            """
            UPDATE findings
               SET target_id = CASE WHEN target_id = ANY($1::uuid[]) THEN $2 ELSE target_id END,
                   device_target_id = CASE WHEN device_target_id = ANY($1::uuid[]) THEN $2 ELSE device_target_id END
             WHERE target_id = ANY($1::uuid[]) OR device_target_id = ANY($1::uuid[])
            """,
            dupe_ids,
            survivor_id,
        )
    else:
        await conn.execute(
            "UPDATE findings SET target_id=$2 WHERE target_id=ANY($1::uuid[])",
            dupe_ids,
            survivor_id,
        )


async def _merge_target_endpoints(conn, survivor_id, dupe_ids: list) -> None:
    """Merge endpoint fingerprints while retaining attempts and expectations."""
    if not await _table_exists(conn, "target_endpoints"):
        return
    all_ids = [survivor_id, *dupe_ids]
    for table in ("asm_endpoint_attempts", "target_endpoint_expectations"):
        if not await _table_exists(conn, table):
            continue
        await conn.execute(
            f"""
            WITH ranked AS (
                SELECT id,
                       FIRST_VALUE(id) OVER (
                           PARTITION BY fingerprint
                           ORDER BY (target_id=$2) DESC, updated_at DESC, id DESC
                       ) AS keep_id
                FROM target_endpoints WHERE target_id=ANY($1::uuid[])
            )
            UPDATE {table} child SET endpoint_id=r.keep_id
            FROM ranked r WHERE child.endpoint_id=r.id AND r.id<>r.keep_id
            """,
            all_ids,
            survivor_id,
        )
    await conn.execute(
        """
        WITH ranked AS (
            SELECT id, ROW_NUMBER() OVER (
                PARTITION BY fingerprint
                ORDER BY (target_id=$2) DESC, updated_at DESC, id DESC
            ) AS rn
            FROM target_endpoints WHERE target_id=ANY($1::uuid[])
        )
        DELETE FROM target_endpoints e USING ranked r WHERE e.id=r.id AND r.rn>1
        """,
        all_ids,
        survivor_id,
    )
    await conn.execute(
        "UPDATE target_endpoints SET target_id=$2 WHERE target_id=ANY($1::uuid[])",
        dupe_ids,
        survivor_id,
    )


async def _merge_hypotheses(conn, survivor_id, dupe_ids: list) -> None:
    """Merge hypothesis keys and preserve links from reviews and decisions."""
    if not await _table_exists(conn, "hypotheses"):
        return
    all_ids = [survivor_id, *dupe_ids]
    for table in ("refuter_reviews", "research_decisions"):
        if not await _table_exists(conn, table):
            continue
        await conn.execute(
            f"""
            WITH ranked AS (
                SELECT id,
                       FIRST_VALUE(id) OVER (
                           PARTITION BY family, dedupe_key
                           ORDER BY (target_id=$2) DESC, updated_at DESC, id DESC
                       ) AS keep_id
                FROM hypotheses WHERE target_id=ANY($1::uuid[])
            )
            UPDATE {table} child SET hypothesis_id=r.keep_id
            FROM ranked r WHERE child.hypothesis_id=r.id AND r.id<>r.keep_id
            """,
            all_ids,
            survivor_id,
        )
    await conn.execute(
        """
        WITH ranked AS (
            SELECT id, ROW_NUMBER() OVER (
                PARTITION BY family, dedupe_key
                ORDER BY (target_id=$2) DESC, updated_at DESC, id DESC
            ) AS rn
            FROM hypotheses WHERE target_id=ANY($1::uuid[])
        )
        DELETE FROM hypotheses h USING ranked r WHERE h.id=r.id AND r.rn>1
        """,
        all_ids,
        survivor_id,
    )
    await conn.execute(
        "UPDATE hypotheses SET target_id=$2 WHERE target_id=ANY($1::uuid[])",
        dupe_ids,
        survivor_id,
    )


async def _merge_target_principals(conn, survivor_id, dupe_ids: list) -> None:
    if not await _table_exists(conn, "target_principals"):
        return
    all_ids = [survivor_id, *dupe_ids]
    # Repoint expectation references before removing exact duplicate identities.
    # Rank across the complete group, not just survivor-vs-duplicate: two duplicate
    # targets may carry the same identity even when the chosen survivor has none.
    if await _table_exists(conn, "target_endpoint_expectations"):
        # Mapping two equivalent principals can make two expectations identical on
        # their current target. Remove only that exact collision before changing the
        # principal FK, preserving the newest authored expectation.
        await conn.execute(
            """
            WITH principal_map AS (
                SELECT id,
                       FIRST_VALUE(id) OVER (
                           PARTITION BY lower(label), COALESCE(tenant_id, ''), COALESCE(auth_state, '')
                           ORDER BY (target_id=$2) DESC, updated_at DESC, id DESC
                       ) AS keep_id
                FROM target_principals WHERE target_id=ANY($1::uuid[])
            ), ranked AS (
                SELECT e.id, ROW_NUMBER() OVER (
                    PARTITION BY e.target_id, e.method, e.path, e.param_shape, e.param_location,
                                 COALESCE(pm.keep_id, e.principal_id,
                                     '00000000-0000-0000-0000-000000000000'::uuid),
                                 COALESCE(e.principal_role, ''), COALESCE(e.tenant_id, '')
                    ORDER BY e.updated_at DESC, e.id DESC
                ) AS rn
                FROM target_endpoint_expectations e
                LEFT JOIN principal_map pm ON pm.id=e.principal_id
                WHERE e.target_id=ANY($1::uuid[])
            )
            DELETE FROM target_endpoint_expectations e
            USING ranked r WHERE e.id=r.id AND r.rn>1
            """,
            all_ids,
            survivor_id,
        )
        await conn.execute(
            """
            WITH ranked AS (
                SELECT id,
                       FIRST_VALUE(id) OVER (
                           PARTITION BY lower(label), COALESCE(tenant_id, ''), COALESCE(auth_state, '')
                           ORDER BY (target_id=$2) DESC, updated_at DESC, id DESC
                       ) AS keep_id
                FROM target_principals WHERE target_id=ANY($1::uuid[])
            )
            UPDATE target_endpoint_expectations e SET principal_id=r.keep_id
            FROM ranked r WHERE e.principal_id=r.id AND r.id<>r.keep_id
            """,
            all_ids,
            survivor_id,
        )
    await conn.execute(
        """
        WITH ranked AS (
            SELECT id, ROW_NUMBER() OVER (
                PARTITION BY lower(label), COALESCE(tenant_id, ''), COALESCE(auth_state, '')
                ORDER BY (target_id=$2) DESC, updated_at DESC, id DESC
            ) AS rn
            FROM target_principals WHERE target_id=ANY($1::uuid[])
        )
        DELETE FROM target_principals p USING ranked r WHERE p.id=r.id AND r.rn>1
        """,
        all_ids,
        survivor_id,
    )
    # Two previously separate rows may both own the active user1/user2 slot. Keep
    # every identity, but only the newest one active before consolidating ownership.
    await conn.execute(
        """
        WITH ranked AS (
            SELECT id, ROW_NUMBER() OVER (
                PARTITION BY auth_state ORDER BY updated_at DESC, id DESC
            ) AS rn
            FROM target_principals
            WHERE target_id = ANY($1::uuid[])
              AND is_active = true AND auth_state IN ('user1','user2')
        )
        UPDATE target_principals p SET is_active=false, updated_at=NOW()
        FROM ranked r WHERE p.id=r.id AND r.rn>1
        """,
        all_ids,
    )
    await conn.execute(
        "UPDATE target_principals SET target_id=$2 WHERE target_id=ANY($1::uuid[])",
        dupe_ids,
        survivor_id,
    )


async def _merge_endpoint_expectations(conn, survivor_id, dupe_ids: list) -> None:
    if not await _table_exists(conn, "target_endpoint_expectations"):
        return
    await conn.execute(
        """
        DELETE FROM target_endpoint_expectations d
        WHERE d.target_id = ANY($1::uuid[])
          AND EXISTS (
              SELECT 1 FROM target_endpoint_expectations keep
              WHERE keep.target_id = ANY($2::uuid[])
                AND keep.method=d.method AND keep.path=d.path
                AND keep.param_shape=d.param_shape AND keep.param_location=d.param_location
                AND COALESCE(keep.principal_id, '00000000-0000-0000-0000-000000000000'::uuid) =
                    COALESCE(d.principal_id, '00000000-0000-0000-0000-000000000000'::uuid)
                AND COALESCE(keep.principal_role, '') = COALESCE(d.principal_role, '')
                AND COALESCE(keep.tenant_id, '') = COALESCE(d.tenant_id, '')
                AND (keep.target_id=$3 OR keep.id<d.id)
          )
        """,
        dupe_ids,
        [survivor_id, *dupe_ids],
        survivor_id,
    )
    await conn.execute(
        "UPDATE target_endpoint_expectations SET target_id=$2 WHERE target_id=ANY($1::uuid[])",
        dupe_ids,
        survivor_id,
    )


async def _merge_v2_credentials(conn, survivor_id, dupe_ids: list) -> None:
    """Move V2 encrypted credential profiles and target grants without dropping secrets."""
    if await _table_exists(conn, "credential_profiles"):
        # Resolve case-insensitive (target_kind, target_id, lower(name)) collisions by
        # suffixing the duplicate's name before moving it, so no operator credential is lost.
        await conn.execute(
            """
            WITH all_profiles AS (
                SELECT id, target_kind, lower(name) AS lname,
                       ROW_NUMBER() OVER (
                           PARTITION BY target_kind, lower(name)
                           ORDER BY (target_id = $2) DESC, updated_at DESC, id DESC
                       ) AS rn
                FROM credential_profiles
                WHERE target_id = $2 OR target_id = ANY($1::uuid[])
            )
            UPDATE credential_profiles p
               SET name = LEFT(p.name, 95) || ' (' || LEFT(p.id::text, 8) || ')',
                   updated_at = NOW()
            FROM all_profiles a
            WHERE p.id = a.id
              AND p.target_id = ANY($1::uuid[])
              AND a.rn > 1
            """,
            dupe_ids,
            survivor_id,
        )
        await conn.execute(
            "UPDATE credential_profiles SET target_id = $2, updated_at = NOW() WHERE target_id = ANY($1::uuid[])",
            dupe_ids,
            survivor_id,
        )
    if await _table_exists(conn, "credential_profile_bindings"):
        dupe_texts = [str(item) for item in dupe_ids]
        survivor_text = str(survivor_id)
        # If the merged-away target had an active grant while the survivor had a revoked one
        # for the same profile, keep the active grant when collapsing the binding rows.
        await conn.execute(
            """
            UPDATE credential_profile_bindings keep
               SET is_active = true, revoked_at = NULL, updated_at = NOW()
            FROM credential_profile_bindings dupe
            WHERE keep.profile_id = dupe.profile_id
              AND keep.binding_kind = 'target' AND keep.binding_id = $2
              AND dupe.binding_kind = 'target' AND dupe.binding_id = ANY($1::text[])
              AND (NOT keep.is_active OR keep.revoked_at IS NOT NULL)
              AND dupe.is_active AND dupe.revoked_at IS NULL
            """,
            dupe_texts,
            survivor_text,
        )
        await conn.execute(
            """
            WITH ranked AS (
                SELECT id,
                       ROW_NUMBER() OVER (
                           PARTITION BY profile_id
                           ORDER BY (binding_id = $2) DESC,
                                    (is_active AND revoked_at IS NULL) DESC,
                                    updated_at DESC,
                                    id DESC
                       ) AS rn
                FROM credential_profile_bindings
                WHERE binding_kind = 'target'
                  AND (binding_id = $2 OR binding_id = ANY($1::text[]))
            )
            DELETE FROM credential_profile_bindings b
            USING ranked r
            WHERE b.id = r.id AND r.rn > 1
            """,
            dupe_texts,
            survivor_text,
        )
        await conn.execute(
            """
            UPDATE credential_profile_bindings
               SET binding_id = $2, updated_at = NOW()
             WHERE binding_kind = 'target' AND binding_id = ANY($1::text[])
            """,
            dupe_texts,
            survivor_text,
        )


async def _merge_v2_target_assets_and_collections(conn, survivor_id, dupe_ids: list) -> None:
    """Reassign unified host ownership, device profiles/services, collections, hunts, and receipts."""
    # Re-home child origins before updating device_target_id references so asset alias triggers hold.
    if await _column_exists(conn, "targets", "asset_owner_id"):
        await conn.execute(
            "UPDATE targets SET asset_owner_id = $2 WHERE asset_owner_id = ANY($1::uuid[]) AND id <> $2",
            dupe_ids,
            survivor_id,
        )
    for table in ("target_device_profiles", "target_liveness", "target_exposure_facts", "exposure_target_facts"):
        if not await _table_exists(conn, table):
            continue
        await conn.execute(
            f"""
            WITH ranked AS (
                SELECT target_id,
                       ROW_NUMBER() OVER (
                           ORDER BY (target_id = $2) DESC, target_id DESC
                       ) AS rn
                FROM {table}
                WHERE target_id = $2 OR target_id = ANY($1::uuid[])
            )
            DELETE FROM {table} t
            USING ranked r
            WHERE t.target_id = r.target_id AND r.rn > 1
            """,
            dupe_ids,
            survivor_id,
        )
        await conn.execute(
            f"UPDATE {table} SET target_id = $2 WHERE target_id = ANY($1::uuid[])",
            dupe_ids,
            survivor_id,
        )
    if await _table_exists(conn, "device_services"):
        has_target_id = await _column_exists(conn, "device_services", "target_id")
        if has_target_id:
            await conn.execute(
                """
                WITH ranked AS (
                    SELECT id,
                           ROW_NUMBER() OVER (
                               PARTITION BY transport, port
                               ORDER BY (COALESCE(target_id, device_target_id) = $2) DESC,
                                        last_seen_at DESC,
                                        id DESC
                           ) AS rn
                    FROM device_services
                    WHERE target_id = $2 OR target_id = ANY($1::uuid[])
                       OR device_target_id = $2 OR device_target_id = ANY($1::uuid[])
                )
                DELETE FROM device_services s
                USING ranked r
                WHERE s.id = r.id AND r.rn > 1
                """,
                dupe_ids,
                survivor_id,
            )
            await conn.execute(
                """
                UPDATE device_services
                   SET target_id = CASE WHEN target_id = ANY($1::uuid[]) THEN $2 ELSE target_id END,
                       device_target_id = CASE WHEN device_target_id = ANY($1::uuid[]) THEN $2 ELSE device_target_id END
                 WHERE target_id = ANY($1::uuid[]) OR device_target_id = ANY($1::uuid[])
                """,
                dupe_ids,
                survivor_id,
            )
        else:
            await conn.execute(
                """
                WITH ranked AS (
                    SELECT id,
                           ROW_NUMBER() OVER (
                               PARTITION BY transport, port
                               ORDER BY (device_target_id = $2) DESC,
                                        last_seen_at DESC,
                                        id DESC
                           ) AS rn
                    FROM device_services
                    WHERE device_target_id = $2 OR device_target_id = ANY($1::uuid[])
                )
                DELETE FROM device_services s
                USING ranked r
                WHERE s.id = r.id AND r.rn > 1
                """,
                dupe_ids,
                survivor_id,
            )
            await conn.execute(
                "UPDATE device_services SET device_target_id = $2 WHERE device_target_id = ANY($1::uuid[])",
                dupe_ids,
                survivor_id,
            )
    if await _table_exists(conn, "request_collection_bindings"):
        await conn.execute(
            """
            WITH ranked AS (
                SELECT id,
                       ROW_NUMBER() OVER (
                           PARTITION BY collection_id, target_kind
                           ORDER BY (target_id = $2) DESC, is_active DESC, updated_at DESC, id DESC
                       ) AS rn
                FROM request_collection_bindings
                WHERE target_id = $2 OR target_id = ANY($1::uuid[])
            )
            DELETE FROM request_collection_bindings b
            USING ranked r
            WHERE b.id = r.id AND r.rn > 1
            """,
            dupe_ids,
            survivor_id,
        )
        await conn.execute(
            "UPDATE request_collection_bindings SET target_id = $2 WHERE target_id = ANY($1::uuid[])",
            dupe_ids,
            survivor_id,
        )
    if await _table_exists(conn, "request_collections"):
        if await _column_exists(conn, "request_collections", "device_target_id"):
            await conn.execute(
                """
                UPDATE request_collections
                   SET target_id = CASE WHEN target_id = ANY($1::uuid[]) THEN $2 ELSE target_id END,
                       device_target_id = CASE WHEN device_target_id = ANY($1::uuid[]) THEN $2 ELSE device_target_id END
                 WHERE target_id = ANY($1::uuid[]) OR device_target_id = ANY($1::uuid[])
                """,
                dupe_ids,
                survivor_id,
            )
        else:
            await conn.execute(
                "UPDATE request_collections SET target_id = $2 WHERE target_id = ANY($1::uuid[])",
                dupe_ids,
                survivor_id,
            )
    if await _table_exists(conn, "hunt_runs"):
        if await _column_exists(conn, "hunt_runs", "device_target_id"):
            await conn.execute(
                """
                UPDATE hunt_runs
                   SET target_id = CASE WHEN target_id = ANY($1::uuid[]) THEN $2 ELSE target_id END,
                       device_target_id = CASE WHEN device_target_id = ANY($1::uuid[]) THEN $2 ELSE device_target_id END
                 WHERE target_id = ANY($1::uuid[]) OR device_target_id = ANY($1::uuid[])
                """,
                dupe_ids,
                survivor_id,
            )
        else:
            await conn.execute(
                "UPDATE hunt_runs SET target_id = $2 WHERE target_id = ANY($1::uuid[])",
                dupe_ids,
                survivor_id,
            )
    if await _table_exists(conn, "scope_receipts"):
        await conn.execute(
            "UPDATE scope_receipts SET target_id = $2 WHERE target_id = ANY($1::uuid[])",
            dupe_ids,
            survivor_id,
        )


async def merge_target_group(conn, survivor_id, dupe_ids: list) -> None:
    """Reassign every child row of the duplicate targets to the survivor, then delete
    the duplicates and recompute the survivor's counts. Runs in the caller's txn."""
    group_target_ids = [survivor_id, *dupe_ids]
    await ensure_no_executing_retention_previews(conn, group_target_ids)
    await _merge_v2_target_assets_and_collections(conn, survivor_id, dupe_ids)
    await _merge_v2_credentials(conn, survivor_id, dupe_ids)
    await _merge_named_credentials(conn, survivor_id, dupe_ids)
    await _merge_target_principals(conn, survivor_id, dupe_ids)
    await _merge_findings(conn, survivor_id, dupe_ids)
    await _merge_target_endpoints(conn, survivor_id, dupe_ids)
    await _merge_hypotheses(conn, survivor_id, dupe_ids)
    for table, key_cols in MERGE_UNIQUE_TABLES:
        if not await _table_exists(conn, table):
            continue
        key_match = " AND ".join(f"o.{c} = d.{c}" for c in key_cols)
        await conn.execute(f"""
            DELETE FROM {table} d
            WHERE d.target_id = ANY($1::uuid[])
              AND EXISTS (
                SELECT 1 FROM {table} o
                WHERE {key_match}
                  AND (o.target_id = $2 OR (o.target_id = ANY($1::uuid[]) AND o.id < d.id))
              )
        """, dupe_ids, survivor_id)
        await conn.execute(
            f"UPDATE {table} SET target_id = $2 WHERE target_id = ANY($1::uuid[])",
            dupe_ids, survivor_id)
    await _merge_endpoint_expectations(conn, survivor_id, dupe_ids)
    if await _table_exists(conn, "target_interpretations"):
        # The survivor's own knowledge slot applies after a merge: a duplicate's note mirroring its
        # knowledge text stays as history, not as a second active knowledge note.
        await conn.execute(
            """UPDATE target_interpretations SET status='superseded', status_changed_by='system:target-merge',
                   status_changed_at=NOW(), status_note='Merged into another target; its knowledge applies.'
               WHERE target_id = ANY($1::uuid[]) AND written_by='system:knowledge-import' AND status='active'""",
            dupe_ids)
    for table in MERGE_PLAIN_TABLES:
        if not await _table_exists(conn, table):
            continue
        if await _column_exists(conn, table, "device_target_id"):
            await conn.execute(
                f"""UPDATE {table}
                       SET target_id = CASE WHEN target_id = ANY($1::uuid[]) THEN $2 ELSE target_id END,
                           device_target_id = CASE WHEN device_target_id = ANY($1::uuid[]) THEN $2 ELSE device_target_id END
                     WHERE target_id = ANY($1::uuid[]) OR device_target_id = ANY($1::uuid[])""",
                dupe_ids,
                survivor_id,
            )
        else:
            await conn.execute(
                f"UPDATE {table} SET target_id = $2 WHERE target_id = ANY($1::uuid[])",
                dupe_ids, survivor_id)
    if await _table_exists(conn, "investigation_candidates"):
        if await _column_exists(conn, "investigation_candidates", "device_target_id"):
            await conn.execute(
                """UPDATE investigation_candidates
                      SET target_id = CASE WHEN target_id = ANY($1::uuid[]) THEN $2 ELSE target_id END,
                          device_target_id = CASE WHEN device_target_id = ANY($1::uuid[]) THEN $2 ELSE device_target_id END
                    WHERE target_id = ANY($1::uuid[]) OR device_target_id = ANY($1::uuid[])""",
                dupe_ids,
                survivor_id,
            )
        else:
            await conn.execute(
                "UPDATE investigation_candidates SET target_id = $2 WHERE target_id = ANY($1::uuid[])",
                dupe_ids,
                survivor_id,
            )
    if await _table_exists(conn, "http_transactions"):
        await conn.execute(
            "UPDATE http_transactions SET target_id = $2 WHERE target_id = ANY($1::uuid[])",
            dupe_ids,
            survivor_id,
        )
    if await _table_exists(conn, "auth_sessions"):
        await conn.execute(
            "UPDATE auth_sessions SET target_id = $2 WHERE target_id = ANY($1::uuid[])",
            dupe_ids,
            survivor_id,
        )
    await conn.execute(
        "UPDATE targets SET parent_target_id = $2 WHERE parent_target_id = ANY($1::uuid[])",
        dupe_ids, survivor_id)
    try:
        await conn.execute("DELETE FROM targets WHERE id = ANY($1::uuid[])", dupe_ids)
    except Exception as exc:
        # The restrictive FK is the race-proof backstop if a preview transitions
        # to executing after the explicit check above. Translate only that named
        # constraint; unrelated integrity failures must retain their original error.
        if getattr(exc, "constraint_name", None) == RETENTION_PREVIEW_FK_CONSTRAINT:
            raise TargetMergeBlockedError(group_target_ids) from exc
        raise
    await conn.execute("""
        UPDATE targets SET
            active_findings_count = (SELECT count(*) FROM findings WHERE target_id = $1 AND status = 'active'),
            total_scans = (SELECT count(*) FROM scans WHERE target_id = $1)
        WHERE id = $1
    """, survivor_id)


def _is_www_url(url: Any) -> bool:
    raw = str(url or "").strip().lower()
    if raw.startswith("host://"):
        host = raw[len("host://"):].split("#", 1)[0].split("/", 1)[0]
    else:
        candidate = raw if "://" in raw else f"//{raw}"
        try:
            host = str(urllib.parse.urlsplit(candidate).hostname or "").lower().rstrip(".")
        except ValueError:
            host = ""
    return bool(_WWW_SUBDOMAIN_RE.match(host))


async def plan_canonical_merges(conn) -> list[dict]:
    """Group targets by canonical key and, for each group with >1 member, pick a
    survivor (active > authorized > most findings > most scans > https > non-www) and list merges.

    Web groups are ordered before host groups so duplicate child web origins collapse before
    their owning host assets merge. Retired (archived) host rows carry ``:retired:<id>`` and
    never collide with active hosts.
    """
    rows = await conn.fetch(
        """SELECT id, url, discovery_source, is_active, total_scans, active_findings_count
           FROM targets WHERE COALESCE(discovery_source, 'manual') <> 'model-intake'""")
    authorized_ids: set[str] = set()
    if rows and getattr(conn, "fetchval", None) is not None and await _table_exists(conn, "approval_receipts"):
        auth_rows = await conn.fetch(
            """SELECT DISTINCT s.target_id
                 FROM approval_receipts a
                 JOIN scope_receipts s ON s.id = a.scope_receipt_id
                WHERE a.status = 'active'
                  AND a.action_name = 'target.authorization'
                  AND (a.expires_at IS NULL OR a.expires_at > NOW())
                  AND s.target_id IS NOT NULL"""
        )
        authorized_ids = {str(item["target_id"]) for item in auth_rows}

    groups: dict[str, list] = {}
    for r in rows:
        source = str(r.get("discovery_source") or "").strip().lower()
        if source == "host" and not r.get("is_active", True):
            # Retired hosts carry a unique :retired:<id> canonical key; keep them separate.
            continue
        groups.setdefault(canonical_target_key(r["url"], r.get("discovery_source")), []).append(r)

    plan: list[dict] = []
    # Merge web duplicates before host duplicates so child origins settle cleanly first.
    ordered_keys = sorted(groups.keys(), key=lambda key: (1 if key.startswith("host:") else 0, key))
    for key in ordered_keys:
        members = groups[key]
        if len(members) < 2:
            continue
        ranked = sorted(members, key=lambda r: (
            1 if r["is_active"] else 0,
            1 if str(r["id"]) in authorized_ids else 0,
            int(r["active_findings_count"] or 0),
            int(r["total_scans"] or 0),
            1 if str(r["url"] or "").lower().startswith("https://") else 0,
            0 if _is_www_url(r["url"]) else 1,
        ), reverse=True)
        survivor, dupes = ranked[0], ranked[1:]
        plan.append({
            "canonical": key,
            "survivor": {"id": str(survivor["id"]), "url": survivor["url"],
                         "active_findings_count": survivor["active_findings_count"],
                         "total_scans": survivor["total_scans"]},
            "merged": [{"id": str(d["id"]), "url": d["url"],
                        "active_findings_count": d["active_findings_count"],
                        "total_scans": d["total_scans"]} for d in dupes],
        })
    return plan


async def merge_all_canonical_duplicates(conn) -> int:
    """Merge every canonical-duplicate group and return the rows removed.

    The schema migration wraps this operation in one outer transaction; the per-group
    transactions below are savepoints, so one late collision rolls back the entire
    host-identity migration rather than committing a partial repair.
    """
    removed = 0
    plan = await plan_canonical_merges(conn)
    all_target_ids = [
        uuid.UUID(target["id"])
        for item in plan
        for target in (item["survivor"], *item["merged"])
    ]
    await ensure_no_executing_retention_previews(conn, all_target_ids)
    for item in plan:
        survivor_id = uuid.UUID(item["survivor"]["id"])
        dupe_ids = [uuid.UUID(m["id"]) for m in item["merged"]]
        async with conn.transaction():
            await merge_target_group(conn, survivor_id, dupe_ids)
        removed += len(dupe_ids)
    return removed
