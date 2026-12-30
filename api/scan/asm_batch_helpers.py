"""Bounded helpers for canonical V2 ASM batch completion, rate deferral, and authz route parsing.

Extracted from ``api/worker.py`` to keep worker orchestration modular and under the
module-size gate.
"""
from __future__ import annotations

from typing import Any, Mapping
import urllib.parse


def canonical_v2_asm_batch_completed(report: dict | None) -> bool:
    """True when a canonical V2 ``pure_receipt_projection/v1`` ASM batch completed all
    receipted actions and planned families with zero unattempted candidates."""
    if not isinstance(report, dict):
        return False
    cae = report.get("canonical_action_execution")
    actions = cae.get("actions") if isinstance(cae, dict) else None
    if not isinstance(actions, list) or not actions:
        return False
    coverage = report.get("coverage")
    if not isinstance(coverage, dict) or str(coverage.get("status") or "").lower() != "complete":
        return False
    for fam in coverage.get("family_coverage") or ():
        if not isinstance(fam, dict):
            continue
        if str(fam.get("coverage_status") or "").lower() != "complete":
            return False
        if int(fam.get("unattempted_candidates") or 0) > 0:
            return False
    incomplete_action_statuses = {"failed", "error", "timeout", "cancelled", "partial"}
    for action in actions:
        if not isinstance(action, dict):
            continue
        if str(action.get("status") or "").lower() in incomplete_action_statuses:
            return False
    return True


def resolve_worker_authz_routes(
    target: Any,
    capability_input: Mapping[str, Any],
    hunt_policy: Mapping[str, Any],
    target_url: str,
) -> tuple[Any, list[str], str, tuple[str, ...]]:
    """Resolve authz.verify routes against target binding, preserving write-mode method prefixes."""
    try:
        from hunt.service_binding import endpoint_target
    except ModuleNotFoundError:
        from api.hunt.service_binding import endpoint_target

    allow_write = bool(
        capability_input.get("mode") == "function"
        and capability_input.get("allow_state_changing") is True
        and hunt_policy.get("allow_state_changing_http") is True
    )
    resolved_routes: list[str] = []
    resolved_urls: list[str] = []
    base = capability_input.get("origin") or target_url
    for raw_item in capability_input["routes"]:
        route = str(raw_item).strip()
        method_prefix = ""
        raw_target = route
        if allow_write and " " in raw_target:
            prefix, remainder = raw_target.split(" ", 1)
            if prefix.upper() in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}:
                method_prefix = prefix.upper()
                raw_target = remainder.strip()
        target, resolved_route = endpoint_target(target, raw_target, hunt_policy, base_url=base)
        resolved_urls.append(resolved_route)
        resolved_routes.append(
            f"{method_prefix} {resolved_route}"
            if method_prefix and method_prefix != "GET"
            else resolved_route
        )
    authz_base = capability_input.get("origin") or resolved_urls[0]
    selected_origins = tuple(
        urllib.parse.urlunsplit((*urllib.parse.urlsplit(route_url)[:2], "", "", ""))
        for route_url in resolved_urls
    )
    return target, resolved_routes, authz_base, selected_origins


async def record_canonical_v2_asm_completion(
    conn: Any,
    asm_inventory: Any,
    *,
    endpoint_ids: list[Any],
    findings: list[Any],
    result: Mapping[str, Any],
    scan_id: str,
    parent_id: str | None,
    campaign_id: str | None,
    worker_id: str,
    auth_state: str,
    check_family: str | None,
    started_at: Any,
    completed_at: Any,
) -> None:
    """Stamp clean V2 canonical ASM batch endpoints as tested and record attempt ledger rows."""
    await asm_inventory.mark_tested(
        conn, endpoint_ids, verdict=("findings" if findings else "clean"),
    )
    cae_actions = (result.get("canonical_action_execution") or {}).get("actions") or []
    schema_version = getattr(asm_inventory, "ENDPOINT_ATTEMPT_SCHEMA_V1", "endpoint_attempt/v1")
    await asm_inventory.record_endpoint_attempts(
        conn,
        endpoint_ids,
        scan_id=scan_id,
        parent_scan_id=parent_id,
        campaign_id=campaign_id,
        worker_id=worker_id,
        auth_state=auth_state,
        check_family=check_family,
        started_at=started_at,
        completed_at=completed_at,
        status="completed",
        attempted_params_count=0,
        completed_params_count=0,
        error_summary=None,
        scanner_telemetry_json={
            "claimed_endpoints": len(endpoint_ids),
            "findings_count": len(findings),
            "per_endpoint_telemetry": True,
            "telemetry_source": "canonical_v2_receipt_projection",
            "canonical_actions": len(cae_actions),
            "coverage_status": "complete",
            "endpoint_attempt": {
                "schema_version": schema_version,
                "status": "completed",
                "telemetry_source": "canonical_v2_receipt_projection",
                "canonical_actions": len(cae_actions),
                "coverage_status": "complete",
            },
        },
    )


async def harvest_asm_batch_worklist(
    db_pool: Any,
    result: Mapping[str, Any],
    *,
    scan_id: str,
    target_url: str,
    scan_opts: Mapping[str, Any],
) -> list[str]:
    """Return discovered worklist entries from legacy or V2 canonical ASM batch results."""
    wl = (result.get("active_checks") or {}).get("active_worklist")
    if wl:
        return list(wl)
    try:
        from scan.inventory_harvest import scan_inventory_worklist
    except ModuleNotFoundError:
        from api.scan.inventory_harvest import scan_inventory_worklist
    worklist, _ = await scan_inventory_worklist(
        db_pool, result, scan_id=scan_id, target_url=target_url, options=scan_opts,
    )
    return list(worklist or [])


async def handle_rate_deferral_leases(
    db_pool: Any,
    asm_inventory: Any,
    *,
    canonical_claim_ids: Any,
    endpoint_ids: list[Any],
    job_id: str,
    legacy_release_fn: Any,
) -> None:
    """Preserve canonical batch leases on domain-rate deferral while releasing legacy claims."""
    try:
        async with db_pool.acquire() as conn:
            if canonical_claim_ids is not None:
                await asm_inventory.renew_leased_test_batch(
                    conn, endpoint_ids, lease_owner=job_id,
                )
            else:
                await legacy_release_fn(conn, endpoint_ids)
    except Exception as exc:
        print(f"[asm {job_id[:8]}] domain-rate lease handling error: {exc}", flush=True)


async def release_canonical_lease_best_effort(
    db_pool: Any,
    asm_inventory: Any,
    *,
    canonical_claim_ids: Any,
    endpoint_ids: list[Any],
    job_id: str,
    reason: str = "cancelled_before_rate_requeue",
) -> None:
    """Release a canonical batch lease if the scan turned terminal before requeue."""
    if canonical_claim_ids is None:
        return
    try:
        async with db_pool.acquire() as conn:
            await asm_inventory.release_leased_test_batch(
                conn, endpoint_ids, lease_owner=job_id, reason=reason,
            )
    except Exception:
        pass


async def persist_discovery_result(
    db_pool: Any,
    target_resolution: Any,
    *,
    discovery_id: str,
    root_domain: str,
    result: Mapping[str, Any],
    dns_plan: Any,
    error: str | None,
    completed_at: Any,
) -> str | None:
    """Persist discovery_runs outcome, guaranteeing a terminal status on DB/store error."""
    import json
    import uuid

    async with db_pool.acquire() as conn:
        if error:
            await conn.execute(
                """
                UPDATE discovery_runs SET
                    status = 'failed',
                    error_message = $1,
                    completed_at = $2
                WHERE id = $3
                """,
                str(error)[:2000],
                completed_at,
                uuid.UUID(discovery_id),
            )
            return error
        try:
            resolution = await target_resolution.store_discovered_targets(
                conn,
                dns_plan,
                root_domain,
                evidence=result.get("name_sources"),
                discovery_id=str(discovery_id),
                observed_at=completed_at.isoformat(),
            )
            by_source = result.get("by_source") if isinstance(result.get("by_source"), dict) else {}
            await conn.execute(
                """
                UPDATE discovery_runs SET
                    status = 'completed',
                    subdomains_found = $1,
                    new_subdomains = $2,
                    result = $3,
                    sources_used = $4,
                    completed_at = $5
                WHERE id = $6
                """,
                result.get("total", 0),
                resolution["added"],
                json.dumps(result.get("subdomains", [])),
                json.dumps({
                    **by_source,
                    "dns_resolution": resolution,
                    "source_errors": result.get("source_errors") or {},
                }),
                completed_at,
                uuid.UUID(discovery_id),
            )
            return None
        except Exception as exc:
            err = f"{type(exc).__name__}: {str(exc)[:400]}"
            await conn.execute(
                """
                UPDATE discovery_runs SET
                    status = 'failed',
                    error_message = $1,
                    completed_at = $2
                WHERE id = $3
                """,
                str(err)[:2000],
                completed_at,
                uuid.UUID(discovery_id),
            )
            return err


