"""Deployment policy profiles and a loopback-only browser session bootstrap."""

from __future__ import annotations

import json
import os
import secrets
from typing import Any, Callable, Optional
import uuid

import asyncpg
from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field

try:
    from operator_auth import (
        _mint_model_intake_local_session, _model_intake_authenticated_subject,
        _model_intake_local_session_allowed,
    )
    from serialization import row_to_dict
except ModuleNotFoundError:  # package import in host-side tests
    from ..operator_auth import (
        _mint_model_intake_local_session, _model_intake_authenticated_subject,
        _model_intake_local_session_allowed,
    )
    from ..serialization import row_to_dict


router = APIRouter()

POLICY_PROFILES: dict[str, dict[str, Any]] = {
    "development": {
        "name": "development-ai-v1",
        "minimum_block_severity": "critical",
        "expires_days": 14,
        "allow_active_exceptions": True,
        "strict_model_intake": False,
    },
    "staging": {
        "name": "staging-ai-v1",
        "minimum_block_severity": "high",
        "expires_days": 21,
        "allow_active_exceptions": True,
        "strict_model_intake": False,
    },
    "production": {
        "name": "production-ai-v1",
        "minimum_block_severity": "high",
        "expires_days": 30,
        "allow_active_exceptions": True,
        "strict_model_intake": True,
    },
}

_pool_provider: Callable[[], Any] | None = None


def configure_policy_profile_router(pool_provider: Callable[[], Any]) -> None:
    """Bind the application database pool without importing the app module."""
    global _pool_provider
    _pool_provider = pool_provider


def _pool():
    pool = _pool_provider() if _pool_provider is not None else None
    if pool is None:
        raise HTTPException(status_code=503, detail="database pool is not ready")
    return pool


class PolicyProfileRequest(BaseModel):
    name: str
    product_area: str = "ai_gate"
    environment: str = "production"
    minimum_block_severity: str = "high"
    expires_days: int = 30
    strict_model_intake: bool = False
    allow_active_exceptions: bool = True
    required_trust_anchor_ids: list[str] = Field(default_factory=list)
    owner: Optional[str] = None
    version: Optional[str] = None
    is_active: bool = True


POLICY_PRODUCT_AREAS = {"ai_gate", "dast"}
POLICY_SEVERITIES = {"critical", "high", "medium", "low", "info"}


def _validate_policy_profile_request(
    req: PolicyProfileRequest, *, existing_area: str | None = None,
) -> None:
    if not req.name.strip():
        raise HTTPException(status_code=422, detail="name is required")
    if req.product_area not in POLICY_PRODUCT_AREAS and req.product_area != existing_area:
        raise HTTPException(status_code=422, detail="product_area must be ai_gate or dast")
    if req.minimum_block_severity not in POLICY_SEVERITIES:
        raise HTTPException(status_code=422, detail="minimum_block_severity is invalid")
    if not req.environment.strip():
        raise HTTPException(status_code=422, detail="environment is required")
    if req.expires_days < 1 or req.expires_days > 3650:
        raise HTTPException(status_code=422, detail="expires_days must be between 1 and 3650")
    if req.strict_model_intake or req.required_trust_anchor_ids:
        raise HTTPException(
            status_code=422,
            detail="Model Intake policy options are no longer part of ShakerScan; use shakerscan-model-intake",
        )


async def _validate_policy_profile_required_anchor_ids(conn, req: PolicyProfileRequest) -> list[str]:
    del conn
    if req.required_trust_anchor_ids:
        raise HTTPException(
            status_code=422,
            detail="required_trust_anchor_ids are no longer supported in ShakerScan",
        )
    return []


@router.get("/policy-profiles")
async def list_policy_profiles():
    async with _pool().acquire() as conn:
        rows = await conn.fetch("SELECT * FROM policy_profiles ORDER BY created_at DESC")
    return {"policy_profiles": [row_to_dict(r) for r in rows]}


@router.get("/policy-profiles/operator-session")
async def policy_profile_operator_session(request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
    # Authenticate the UI server before saying anything about this deployment:
    # an unauthenticated caller learns neither whether a bootstrap secret is
    # configured nor whether local minting is allowed.
    secret = os.environ.get("MODEL_INTAKE_LOCAL_SESSION_SECRET", "").strip()
    presented = request.headers.get("x-shakerscan-local-session-secret", "").strip()
    if len(secret) < 32 or not secrets.compare_digest(presented.encode(), secret.encode()):
        raise HTTPException(status_code=403, detail="Policy operator session bootstrap failed")
    if not _model_intake_local_session_allowed():
        return {"available": False, "reason": "manual_required"}
    token, _ = _mint_model_intake_local_session()
    return {"available": True, "token": token}


@router.post("/policy-profiles")
async def create_policy_profile(req: PolicyProfileRequest, http_request: Request):
    _model_intake_authenticated_subject(http_request)
    _validate_policy_profile_request(req)
    async with _pool().acquire() as conn:
        required_anchor_ids = await _validate_policy_profile_required_anchor_ids(conn, req)
        try:
            row = await conn.fetchrow(
                """
                INSERT INTO policy_profiles
                    (name, product_area, environment, minimum_block_severity, expires_days,
                     strict_model_intake, allow_active_exceptions, required_trust_anchor_ids,
                     owner, version, is_active)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
                RETURNING *
                """,
                req.name, req.product_area, req.environment.strip().lower(),
                req.minimum_block_severity, req.expires_days, req.strict_model_intake,
                req.allow_active_exceptions, json.dumps(required_anchor_ids),
                req.owner, req.version, req.is_active,
            )
        except asyncpg.UniqueViolationError:
            raise HTTPException(status_code=409, detail="Policy profile name already exists")
    return row_to_dict(row)


@router.patch("/policy-profiles/{profile_id}")
async def update_policy_profile(profile_id: str, req: PolicyProfileRequest, http_request: Request):
    _model_intake_authenticated_subject(http_request)
    async with _pool().acquire() as conn, conn.transaction():
        previous = await conn.fetchrow(
            "SELECT * FROM policy_profiles WHERE id=$1 FOR UPDATE",
            uuid.UUID(profile_id),
        )
        if not previous:
            raise HTTPException(status_code=404, detail="Policy profile not found")
        _validate_policy_profile_request(req, existing_area=previous["product_area"])
        # Historical Model Intake columns are read-only and stay in the row unchanged.
        try:
            row = await conn.fetchrow(
                """
                UPDATE policy_profiles SET
                    name=$2, product_area=$3, environment=$4, minimum_block_severity=$5,
                    expires_days=$6, allow_active_exceptions=$7,
                    owner=$8, version=$9, is_active=$10, updated_at=NOW()
                WHERE id=$1 RETURNING *
                """,
                uuid.UUID(profile_id), req.name, req.product_area, req.environment.strip().lower(),
                req.minimum_block_severity, req.expires_days, req.allow_active_exceptions,
                req.owner, req.version, req.is_active,
            )
        except asyncpg.UniqueViolationError:
            raise HTTPException(status_code=409, detail="Policy profile name already exists")
        invalidation = {"admissions_invalidated": 0, "deployment_bindings_staled": 0}
    return {**row_to_dict(row), "downstream_invalidation": invalidation}


@router.delete("/policy-profiles/{profile_id}")
async def delete_policy_profile(profile_id: str, http_request: Request):
    _model_intake_authenticated_subject(http_request)
    async with _pool().acquire() as conn, conn.transaction():
        previous = await conn.fetchrow(
            "DELETE FROM policy_profiles WHERE id=$1 RETURNING *",
            uuid.UUID(profile_id),
        )
        if not previous:
            raise HTTPException(status_code=404, detail="Policy profile not found")
        invalidation = {"admissions_invalidated": 0, "deployment_bindings_staled": 0}
    return {"deleted": True, "id": profile_id, "downstream_invalidation": invalidation}



__all__ = [
    "PolicyProfileRequest",
    "_validate_policy_profile_request",
    "_validate_policy_profile_required_anchor_ids",
    "configure_policy_profile_router",
    "create_policy_profile",
    "delete_policy_profile",
    "list_policy_profiles",
    "router",
    "update_policy_profile",
]
