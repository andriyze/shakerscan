"""Operator workspaces. State is tenant scoped and independent of planner context."""
from __future__ import annotations

import json
from typing import Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, model_validator

try:
    from request_guards import model_egress_denied
    from secret_store import decrypt_secret, encrypt_new_secret, SecretStoreUnavailable
except ModuleNotFoundError:
    from ..request_guards import model_egress_denied
    from ..secret_store import decrypt_secret, encrypt_new_secret, SecretStoreUnavailable

from .assessment_evidence import PUBLIC_SCAN, capture, digest
from .assessment_reviewer import providers, independent_review, review_input
from .asset_router import pool
from .operator_identity import operator_identity

router = APIRouter(tags=["targets"])


class AssessmentNotes(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: StrictInt = Field(ge=0, le=2**53-1)
    notes: str = Field(max_length=4000)


class AssessmentCapture(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scan_id: UUID | None = None
    hunt_id: UUID | None = None
    comparable: StrictBool = False

    @model_validator(mode="after")
    def paired(self):
        if bool(self.scan_id) != bool(self.hunt_id) or (self.comparable and not self.scan_id):
            raise ValueError("Pair one completed Scan and Hunt or leave both empty")
        return self


class AssessmentReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    snapshot_id: UUID
    digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    finding_id: UUID
    provider: Literal["primary", "secondary"]
    route: str = Field(pattern=r"^[a-f0-9]{64}$")


def _seal(target, key, data):
    text = json.dumps([str(target), str(key), data], separators=(",", ":"))
    if len(text) > 4 * 1024 * 1024:
        raise HTTPException(409, "This assessment exceeds the storage limit. No partial version saved.")
    try:
        return encrypt_new_secret(text)
    except SecretStoreUnavailable as exc:
        raise HTTPException(503, "Assessment encryption unavailable") from exc


def _open(target, key, sealed):
    try:
        plain = decrypt_secret(sealed)
        if plain == sealed:
            raise ValueError
        owner, saved_key, data = json.loads(plain)
        if owner != str(target) or saved_key != str(key):
            raise ValueError
        return data
    except (SecretStoreUnavailable, ValueError, TypeError) as exc:
        raise HTTPException(503, "Assessment data could not be authenticated") from exc


async def _target(conn, target, lock=False):
    sql = "SELECT id FROM targets WHERE id=$1" + (" FOR UPDATE" if lock else "")
    if not await conn.fetchval(sql, target):
        raise HTTPException(404, "Target not found")


def _hide_hunts(request: Request):
    """Managed gateways can restrict this view without modifying a frozen version."""
    return request.headers.get("x-shakerscan-hide-hunts") == "1"


def _require_pair_access(request, paired):
    if paired and _hide_hunts(request):
        raise HTTPException(403, "A paired assessment requires Hunt access.")


async def _history(conn, target_id, hide_hunts):
    if not hide_hunts:
        return await conn.fetch("""
            SELECT id,created_at,digest,finding_count FROM assessment_snapshots
            WHERE target_id=$1 ORDER BY created_at DESC,id DESC LIMIT 100
        """, target_id)

    # Apply the limit to visible versions. Stream legacy rows in small batches so
    # we can check their scope without buffering every encrypted version at once.
    visible = []
    async with conn.transaction():
        async for row in conn.cursor("""
            SELECT id,created_at,digest,finding_count,paired,
                   CASE WHEN paired IS NULL THEN sealed END AS legacy
            FROM assessment_snapshots
            WHERE target_id=$1 AND paired IS NOT TRUE
            ORDER BY created_at DESC,id DESC
        """, target_id, prefetch=4):
            if row["paired"] is None:
                data = _open(target_id, row["id"], row["legacy"])
                if digest(data) != row["digest"] or data.get("comparison", True) is not None:
                    continue
            visible.append({key: row[key] for key in ("id", "created_at", "digest", "finding_count")})
            if len(visible) == 100:
                break
    return visible


@router.get("/targets/{target_id}/assessments")
async def assessment_workspace(target_id: UUID, request: Request):
    operator_identity(request)
    async with pool().acquire() as conn:
        await _target(conn, target_id)
        note = await conn.fetchrow("SELECT revision,sealed FROM assessment_notes WHERE target_id=$1", target_id)
        snapshots = await _history(conn, target_id, _hide_hunts(request))
        scans = await conn.fetch(f"""
            SELECT id,created_at,completed_at,duration_seconds,coverage_status FROM scans
            WHERE target_id=$1 AND {PUBLIC_SCAN}
            ORDER BY created_at DESC,id DESC LIMIT 100
        """, target_id)
        hunts = [] if _hide_hunts(request) else await conn.fetch("""
            SELECT id,created_at,completed_at FROM hunt_runs WHERE target_id=$1 AND status='completed'
            AND completed_at IS NOT NULL ORDER BY created_at DESC,id DESC LIMIT 100
        """, target_id)
    return dict(notes=_open(target_id, note["revision"], note["sealed"]) if note else "",
                revision=note["revision"] if note else 0, snapshots=[dict(s) for s in snapshots],
                scans=[dict(s) for s in scans], hunts=[dict(h) for h in hunts],
                providers=[] if model_egress_denied() else [p.public() for p in providers().values()])


@router.put("/targets/{target_id}/assessments/notes")
async def update_assessment_notes(target_id: UUID, body: AssessmentNotes, request: Request):
    operator_identity(request)
    version = body.revision + 1
    async with pool().acquire() as conn, conn.transaction():
        await _target(conn, target_id, lock=True)
        current = await conn.fetchval("SELECT revision FROM assessment_notes WHERE target_id=$1", target_id)
        if (current or 0) != body.revision:
            raise HTTPException(409, "Notes changed in another window. Reload before saving.")
        await conn.execute("""
            INSERT INTO assessment_notes(target_id,revision,sealed) VALUES($1,$2,$3)
            ON CONFLICT(target_id) DO UPDATE SET revision=EXCLUDED.revision,sealed=EXCLUDED.sealed
        """, target_id, version, _seal(target_id, version, body.notes))
    return dict(notes=body.notes, revision=version)


@router.post("/targets/{target_id}/assessments/snapshots")
async def freeze_assessment(target_id: UUID, body: AssessmentCapture, request: Request):
    actor = operator_identity(request)
    _require_pair_access(request, body.hunt_id)
    key = uuid4()
    async with pool().acquire() as conn, conn.transaction(isolation="repeatable_read"):
        await _target(conn, target_id)
        data = await capture(conn, target_id, body)
        data.update(created_by=actor, id=str(key))
        row = await conn.fetchrow("""
            INSERT INTO assessment_snapshots(id,target_id,digest,finding_count,sealed,paired)
            VALUES($1,$2,$3,$4,$5,$6) RETURNING id,created_at,digest,finding_count
        """, key, target_id, digest(data), len(data["findings"]), _seal(target_id, key, data),
            data["comparison"] is not None)
    return dict(row)


async def _snapshot(conn, target, key):
    row = await conn.fetchrow("""
        SELECT digest,sealed,created_at,finding_count FROM assessment_snapshots WHERE target_id=$1 AND id=$2
    """, target, key)
    if not row:
        raise HTTPException(404, "Assessment version unavailable")
    data = _open(target, key, row["sealed"])
    if digest(data) != row["digest"]:
        raise HTTPException(409, "Assessment digest mismatch")
    if not isinstance(data.get("findings"), list) or len(data["findings"]) != row["finding_count"]:
        raise HTTPException(409, "Assessment finding count mismatch")
    return dict(data, digest=row["digest"], created_at=row["created_at"], finding_count=row["finding_count"])


@router.get("/targets/{target_id}/assessments/snapshots/{snapshot_id}")
async def get_assessment(target_id: UUID, snapshot_id: UUID, request: Request):
    operator_identity(request)
    async with pool().acquire() as conn:
        data = await _snapshot(conn, target_id, snapshot_id)
        _require_pair_access(request, data["comparison"])
        reviews = await conn.fetch("""
            SELECT id,created_at,sealed FROM assessment_reviews WHERE target_id=$1 AND snapshot_id=$2
            ORDER BY created_at,id
        """, target_id, snapshot_id)
    for row in data["findings"]:
        row["review_input"] = review_input(dict(row, paired_run_selected=bool(data["comparison"])))
    data["reviews"] = [dict(_open(target_id, r["id"], r["sealed"]), created_at=r["created_at"])
                       for r in reviews if r["sealed"]]
    return data


@router.delete("/targets/{target_id}/assessments/snapshots/{snapshot_id}")
async def delete_assessment(target_id: UUID, snapshot_id: UUID, request: Request):
    operator_identity(request)
    async with pool().acquire() as conn, conn.transaction():
        if _hide_hunts(request):
            data = await _snapshot(conn, target_id, snapshot_id)
            _require_pair_access(request, data["comparison"])
        if not await conn.fetchval(
            "DELETE FROM assessment_snapshots WHERE target_id=$1 AND id=$2 RETURNING id", target_id, snapshot_id
        ):
            raise HTTPException(404, "Assessment version unavailable")
    return {"deleted": True}


@router.post("/targets/{target_id}/assessments/reviews")
async def review_assessment(target_id: UUID, body: AssessmentReviewRequest, request: Request):
    actor = operator_identity(request)
    if model_egress_denied():
        raise HTTPException(403, "Model egress is disabled for this workspace.")
    key = uuid4()
    provider = providers().get(body.provider)
    if not provider or provider.route != body.route:
        raise HTTPException(409, "Reviewer destination changed. Reload and confirm the new destination.")
    async with pool().acquire() as conn, conn.transaction():
        data = await _snapshot(conn, target_id, body.snapshot_id)
        _require_pair_access(request, data["comparison"])
        if data["digest"] != body.digest:
            raise HTTPException(409, "The assessment version changed")
        row = next((f for f in data["findings"] if f["id"] == str(body.finding_id)), None)
        if row is None:
            raise HTTPException(404, "Finding unavailable in this assessment")
        row["paired_run_selected"] = bool(data["comparison"])
        # Reserve exactly one attempt per route and record, without holding a database
        # connection during inference. An interrupted reservation expires after two minutes.
        reserved = await conn.fetchval("""
            INSERT INTO assessment_reviews(id,target_id,snapshot_id,finding_id,route,sealed)
            VALUES($1,$2,$3,$4,$5,'') ON CONFLICT(snapshot_id,finding_id,route)
            DO UPDATE SET id=EXCLUDED.id,created_at=now()
            WHERE assessment_reviews.sealed='' AND assessment_reviews.created_at < now()-interval '2 minutes'
            RETURNING id
        """, key, target_id, body.snapshot_id, body.finding_id, body.route)
        if not reserved:
            raise HTTPException(409, "Review already saved or in progress. Reload this assessment.")
    try:
        opinion = await independent_review(provider, row)
        result = dict(opinion, reviewer=provider.public(), actor=actor, digest=body.digest,
                      finding_id=str(body.finding_id))
        async with pool().acquire() as conn:
            if not await conn.fetchval("""
                UPDATE assessment_reviews SET sealed=$3 WHERE id=$1 AND target_id=$2 RETURNING id
            """, key, target_id, _seal(target_id, key, result)):
                raise HTTPException(409, "Assessment no longer available")
        return result
    except Exception:
        async with pool().acquire() as conn:
            await conn.execute("DELETE FROM assessment_reviews WHERE id=$1 AND target_id=$2 AND sealed=''",
                               key, target_id)
        raise
