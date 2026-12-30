"""Bounded helpers for canonical V2 ASM per-endpoint evidence, rate deferral, and authz routes.

Extracted from ``api/worker.py`` to keep worker orchestration modular and under the
module-size gate.
"""
from __future__ import annotations

import json
import re
from typing import Any, Mapping, Sequence
import urllib.parse
import uuid

_PLACEHOLDER_RE = re.compile(r"\{[^/}]+\}")


def _canonical_route_path(path: str, normalize_path: Any) -> str:
    """Normalize both numeric segments and typed V2 placeholders ({int}, {uuid}, ...) to {id}."""
    return _PLACEHOLDER_RE.sub("{id}", normalize_path(path))


_ACTIVE_VERIFICATION_FAMILIES: frozenset[str] = frozenset({
    "sqli",
    "sqli_proof",
    "xss",
    "xss_browser_proof",
    "nosqli",
    "server_injection",
    "redirect",
    "ssrf",
    "authz_surface",
    "authz",
    "bola",
    "auth",
    "graphql",
    "sensitive_exposure",
    "nuclei_active",
})

_CHECK_FAMILY_MAP: Mapping[str, frozenset[str]] = {
    "sqli": frozenset({"sqli", "sqli_proof"}),
    "xss": frozenset({"xss", "xss_browser_proof"}),
    "bola": frozenset({"bola", "authz", "authz_surface"}),
    "auth": frozenset({"auth", "authz", "authz_surface"}),
}

_AUTH_INCONCLUSIVE_REASONS: frozenset[str] = frozenset({
    "authentication_required",
    "auth_missing",
    "auth_failed",
    "forbidden",
    "auth_endpoint_probe_limited",
})


def _allowed_families_for_check(check_family: str | None) -> frozenset[str]:
    norm = str(check_family or "all").strip().lower()
    if norm in ("", "all"):
        return _ACTIVE_VERIFICATION_FAMILIES
    return _CHECK_FAMILY_MAP.get(norm, frozenset({norm}))


def canonical_v2_asm_batch_completed(report: dict | None) -> bool:
    """True only when a canonical V2 ``pure_receipt_projection/v1`` ASM batch actually
    attempted at least one candidate and finished with zero unattempted candidates.

    A scan whose families reported ``planned_candidates == 0`` / ``attempted_candidates == 0``
    returns ``False``: zero candidates attempted is not endpoint execution evidence.
    """
    if not isinstance(report, dict):
        return False
    cae = report.get("canonical_action_execution")
    actions = cae.get("actions") if isinstance(cae, dict) else None
    if not isinstance(actions, list) or not actions:
        return False
    coverage = report.get("coverage")
    if not isinstance(coverage, dict) or str(coverage.get("status") or "").lower() != "complete":
        return False
    total_attempted = 0
    for fam in coverage.get("family_coverage") or ():
        if not isinstance(fam, dict):
            continue
        if str(fam.get("coverage_status") or "").lower() != "complete":
            return False
        if int(fam.get("unattempted_candidates") or 0) > 0:
            return False
        total_attempted += int(fam.get("attempted_candidates") or 0)
    if total_attempted <= 0:
        return False
    incomplete_action_statuses = {"failed", "error", "timeout", "cancelled", "partial"}
    for action in actions:
        if not isinstance(action, dict):
            continue
        if str(action.get("status") or "").lower() in incomplete_action_statuses:
            return False
    return True


def _decode_json(raw: Any) -> Any:
    if isinstance(raw, (str, bytes)):
        try:
            return json.loads(raw)
        except Exception:
            return None
    return raw


def _route_key_from_url(method: str, raw_url: str, normalize_path: Any) -> tuple[str, str] | None:
    if not raw_url:
        return None
    parsed = urllib.parse.urlsplit(str(raw_url))
    path = parsed.path or "/"
    return (str(method or "GET").strip().upper() or "GET", _canonical_route_path(path, normalize_path))


def project_canonical_v2_endpoint_outcomes(
    *,
    claimed: Sequence[Mapping[str, Any]],
    work_manifests: Sequence[Mapping[str, Any]],
    observation_rows: Sequence[Mapping[str, Any]],
    check_family: str | None,
    result: Mapping[str, Any] | None,
    normalize_path: Any,
) -> dict[str, dict[str, Any]]:
    """Derive per-endpoint execution evidence from V2 work manifests and observation manifests.

    Every claimed endpoint is evaluated strictly on its own receipted ``candidate_attempt``
    records — never from batch-level ``coverage.status == 'complete'`` alone. An endpoint
    with zero executed candidates is never marked completed.
    """
    allowed_families = _allowed_families_for_check(check_family)

    candidate_to_route: dict[str, tuple[str, str]] = {}
    planned_by_route: dict[tuple[str, str], set[str]] = {}
    route_id_to_route: dict[str, tuple[str, str]] = {}

    for manifest in work_manifests or ():
        kind = str(manifest.get("kind") or "").strip().lower()
        content = _decode_json(manifest.get("content_json"))
        entries = content.get("entries") if isinstance(content, Mapping) else None
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, Mapping):
                continue
            method = str(entry.get("method") or "GET").strip().upper() or "GET"
            cpath = str(entry.get("canonical_path") or entry.get("path") or "").strip()
            if not cpath:
                continue
            key = (method, _canonical_route_path(cpath, normalize_path))
            if kind == "candidate":
                cid = str(entry.get("candidate_id") or "").strip()
                if not cid:
                    continue
                hints = {str(h).strip().lower() for h in (entry.get("family_hints") or ()) if str(h).strip()}
                candidate_to_route[cid] = key
                if not hints or (hints & allowed_families):
                    planned_by_route.setdefault(key, set()).add(cid)
            elif kind == "endpoint":
                rid = str(entry.get("route_id") or "").strip()
                if rid:
                    route_id_to_route[rid] = key

    attempts_by_route: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in observation_rows or ():
        obs_list = _decode_json(row.get("observations_json"))
        if not isinstance(obs_list, list):
            continue
        for item in obs_list:
            if not isinstance(item, Mapping) or item.get("kind") != "candidate_attempt":
                continue
            family = str(item.get("family") or "").strip().lower()
            if family and family not in allowed_families:
                continue
            cid = str(item.get("candidate_id") or "").strip()
            route_key = candidate_to_route.get(cid) or route_id_to_route.get(cid)
            if route_key is None:
                examined = item.get("examined") if isinstance(item.get("examined"), Mapping) else {}
                raw_url = examined.get("request_url") or item.get("url") or item.get("path")
                if raw_url:
                    route_key = _route_key_from_url(
                        str(item.get("method") or "GET"), str(raw_url), normalize_path,
                    )
            if route_key is None:
                continue
            attempts_by_route.setdefault(route_key, []).append(dict(item))

    coverage = (result or {}).get("coverage") if isinstance(result, Mapping) else {}
    coverage_reasons = {str(r).strip().lower() for r in ((coverage or {}).get("reasons") or ())}
    family_no_candidates = "selected_family_no_candidates" in coverage_reasons or any(
        isinstance(f, Mapping) and str(f.get("reason") or "").lower() == "no_candidates"
        for f in ((coverage or {}).get("family_coverage") or ())
    )

    outcomes: dict[str, dict[str, Any]] = {}
    for endpoint in claimed:
        eid = str(endpoint["id"])
        key = (
            str(endpoint.get("method") or "GET").strip().upper() or "GET",
            _canonical_route_path(str(endpoint.get("path") or "/"), normalize_path),
        )
        planned_ids = planned_by_route.get(key, set())
        route_attempts = attempts_by_route.get(key, [])

        attempted_cids: set[str] = set()
        completed_cids: set[str] = set()
        attempt_ids: list[str] = []
        families_seen: set[str] = set()
        auth_blocked = False
        has_incomplete = False
        last_reason: str | None = None

        for att in route_attempts:
            cid = str(att.get("candidate_id") or att.get("attempt_id") or "").strip()
            aid = str(att.get("attempt_id") or "").strip()
            if cid:
                attempted_cids.add(cid)
            if aid:
                attempt_ids.append(aid)
            fam = str(att.get("family") or "").strip().lower()
            if fam:
                families_seen.add(fam)

            status = str(att.get("status") or "").strip().lower()
            verdict = str(att.get("verdict") or "").strip().lower()
            inconclusive = str(att.get("inconclusive_reason") or "").strip().lower()
            budget = att.get("budget_consumed") if isinstance(att.get("budget_consumed"), Mapping) else {}
            http_reqs = int(budget.get("http_requests") or 0)
            has_wire_proof = (
                http_reqs > 0
                or bool(att.get("response_hashes"))
                or isinstance(att.get("examined"), Mapping)
            )
            if inconclusive in _AUTH_INCONCLUSIVE_REASONS or status in {"auth_missing", "auth_failed"}:
                auth_blocked = True
                has_incomplete = True
                last_reason = inconclusive or status
            elif (
                status in {"success", "succeeded", "completed"}
                and not inconclusive
                and verdict != "inconclusive"
                and has_wire_proof
            ):
                if cid:
                    completed_cids.add(cid)
            else:
                has_incomplete = True
                last_reason = inconclusive or verdict or status or "incomplete"

        if not route_attempts:
            reason = "no_applicable_candidates" if family_no_candidates else "missing_endpoint_telemetry"
            outcomes[eid] = {
                "endpoint_id": endpoint["id"],
                "outcome": "no_evidence",
                "ledger_status": "partial",
                "verdict": reason,
                "error_summary": reason,
                "attempted_count": 0,
                "completed_count": 0,
                "per_endpoint_telemetry": False,
                "attempt_ids": [],
                "families": [],
            }
        elif completed_cids and not has_incomplete and (not planned_ids or planned_ids.issubset(completed_cids)):
            outcomes[eid] = {
                "endpoint_id": endpoint["id"],
                "outcome": "completed",
                "ledger_status": "completed",
                "verdict": "clean",
                "error_summary": None,
                "attempted_count": len(attempted_cids),
                "completed_count": len(completed_cids),
                "per_endpoint_telemetry": True,
                "attempt_ids": attempt_ids[:20],
                "families": sorted(families_seen),
            }
        elif auth_blocked:
            outcomes[eid] = {
                "endpoint_id": endpoint["id"],
                "outcome": "auth_blocked",
                "ledger_status": "auth_failed",
                "verdict": "auth_blocked",
                "error_summary": last_reason or "authentication_required",
                "attempted_count": len(attempted_cids),
                "completed_count": len(completed_cids),
                "per_endpoint_telemetry": True,
                "attempt_ids": attempt_ids[:20],
                "families": sorted(families_seen),
            }
        else:
            outcomes[eid] = {
                "endpoint_id": endpoint["id"],
                "outcome": "partial",
                "ledger_status": "partial",
                "verdict": "partial",
                "error_summary": last_reason or "incomplete_candidates",
                "attempted_count": len(attempted_cids),
                "completed_count": len(completed_cids),
                "per_endpoint_telemetry": True,
                "attempt_ids": attempt_ids[:20],
                "families": sorted(families_seen),
            }
    return outcomes


async def record_canonical_v2_asm_evidence(
    conn: Any,
    asm_inventory: Any,
    *,
    claimed: Sequence[Mapping[str, Any]],
    findings: Sequence[Any],
    result: Mapping[str, Any],
    scan_id: str,
    parent_id: str | None,
    campaign_id: str | None,
    worker_id: str,
    auth_state: str,
    check_family: str | None,
    started_at: Any,
    completed_at: Any,
    lease_owner: str | None = None,
) -> tuple[int, int]:
    """Record per-endpoint V2 ASM evidence from durable work/observation manifests.

    Returns ``(completed_count, incomplete_count)``. Only endpoints with genuine
    completed candidate execution evidence are marked ``tested`` and stamped with
    ``ENDPOINT_ATTEMPT_SCHEMA_V1``.
    """
    sid = uuid.UUID(str(scan_id))
    work_manifests = await conn.fetch(
        "SELECT kind, content_json FROM scan_work_manifests WHERE scan_id = $1 AND kind IN ('candidate', 'endpoint')",
        sid,
    )
    observation_rows = await conn.fetch(
        "SELECT action_id, observations_json FROM scan_observation_manifests WHERE scan_id = $1",
        sid,
    )
    outcomes = project_canonical_v2_endpoint_outcomes(
        claimed=claimed,
        work_manifests=work_manifests,
        observation_rows=observation_rows,
        check_family=check_family,
        result=result,
        normalize_path=asm_inventory.normalize_path,
    )
    schema_version = getattr(asm_inventory, "ENDPOINT_ATTEMPT_SCHEMA_V1", "endpoint_attempt/v1")
    completed_ids: list[Any] = []
    incomplete_by_verdict: dict[str, list[Any]] = {}

    for info in outcomes.values():
        eid = info["endpoint_id"]
        if info["outcome"] == "completed":
            completed_ids.append(eid)
        else:
            incomplete_by_verdict.setdefault(str(info["verdict"]), []).append(eid)

        telemetry: dict[str, Any] = {
            "claimed_endpoints": len(claimed),
            "findings_count": len(findings),
            "per_endpoint_telemetry": bool(info["per_endpoint_telemetry"]),
            "telemetry_source": "canonical_v2_receipt_projection",
            "attempt_ids": info["attempt_ids"],
            "families": info["families"],
            "attempted_candidates": info["attempted_count"],
            "completed_candidates": info["completed_count"],
        }
        if info["outcome"] == "completed":
            telemetry["endpoint_attempt"] = {
                "schema_version": schema_version,
                "status": "completed",
                "telemetry_source": "canonical_v2_receipt_projection",
                "attempted_candidates": info["attempted_count"],
                "completed_candidates": info["completed_count"],
                "attempt_ids": info["attempt_ids"],
                "families": info["families"],
            }
        await asm_inventory.record_endpoint_attempts(
            conn,
            [eid],
            scan_id=scan_id,
            parent_scan_id=parent_id,
            campaign_id=campaign_id,
            worker_id=worker_id,
            auth_state=auth_state,
            check_family=check_family,
            started_at=started_at,
            completed_at=completed_at,
            status=info["ledger_status"],
            attempted_params_count=info["attempted_count"],
            completed_params_count=info["completed_count"],
            error_summary=info["error_summary"],
            scanner_telemetry_json=telemetry,
        )

    if completed_ids:
        await asm_inventory.mark_tested(
            conn,
            completed_ids,
            verdict=("findings" if findings else "clean"),
            lease_owner=lease_owner,
        )
    for verdict, ids in incomplete_by_verdict.items():
        await asm_inventory.mark_partial(
            conn,
            ids,
            verdict=("partial_findings" if findings and verdict == "partial" else verdict),
            lease_owner=lease_owner,
        )
    return len(completed_ids), len(claimed) - len(completed_ids)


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


async def harvest_asm_batch_worklist(
    conn: Any,
    result: Mapping[str, Any],
    *,
    scan_id: str,
    target_url: str,
    scan_opts: Mapping[str, Any],
) -> list[str]:
    """Return discovered worklist entries using the caller's existing DB connection (no nested pool acquire)."""
    wl = (result.get("active_checks") or {}).get("active_worklist")
    if wl:
        return list(wl)
    raw_binding = scan_opts.get("_canonical_target_binding")
    if not raw_binding:
        return []
    try:
        from scan.continuation import discovery_shard_endpoint_worklist, load_discovery_shard_receipts
        from scan.jobs import target_binding_from_payload
        from scan.worker_validation import validate_execution_plan
    except ModuleNotFoundError:
        from api.scan.continuation import discovery_shard_endpoint_worklist, load_discovery_shard_receipts
        from api.scan.jobs import target_binding_from_payload
        from api.scan.worker_validation import validate_execution_plan
    try:
        binding = target_binding_from_payload(raw_binding)
        max_endpoints = validate_execution_plan(scan_opts).budget.max_endpoints
    except (TypeError, ValueError):
        return []
    statuses, observations = await load_discovery_shard_receipts(conn, scan_id=scan_id)
    if not statuses:
        return []
    worklist, _meta = discovery_shard_endpoint_worklist(
        scan_id=scan_id,
        target=binding,
        target_url=target_url,
        options=scan_opts,
        action_statuses=statuses,
        observations=observations,
        max_endpoints=max_endpoints,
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


async def fail_unadmittable_canonical_batch(
    db_pool: Any,
    r: Any,
    asm_inventory: Any,
    *,
    scan_id: str,
    job_id: str,
    campaign_id: str | None,
    finish_campaign_on_complete: bool,
    endpoint_ids: list[Any],
    rate: Mapping[str, Any],
    completed_at: Any,
) -> None:
    """Terminate an immutable canonical batch that exceeds the domain hourly cap instead of looping."""
    cap = int(rate.get("cap") or 0)
    msg = (
        f"Canonical ASM batch ({len(endpoint_ids)} endpoints) exceeds domain hourly rate cap ({cap}); "
        "reduce batch_size or raise the domain rate limit."
    )
    async with db_pool.acquire() as conn:
        await asm_inventory.release_leased_test_batch(
            conn, endpoint_ids, lease_owner=job_id, reason="plan_exceeds_domain_cap",
        )
        await conn.execute(
            """
            UPDATE scans
            SET status = 'failed',
                current_phase = 'domain_rate_cap_exceeded',
                progress = 100,
                error_message = $1,
                completed_at = $2
            WHERE id = $3 AND status IN ('pending', 'running')
            """,
            msg[:1000],
            completed_at,
            uuid.UUID(str(scan_id)),
        )
        if finish_campaign_on_complete and campaign_id:
            await asm_inventory.finish_campaign(conn, campaign_id, status="failed")
    r.hset(
        f"job:{job_id}",
        mapping={
            "status": "failed",
            "current_phase": "domain_rate_cap_exceeded",
            "progress": "100",
            "error_message": msg[:1000],
        },
    )
    r.expire(f"job:{job_id}", 86400)


async def maybe_fail_unadmittable_canonical_batch(
    db_pool: Any,
    r: Any,
    asm_inventory: Any,
    domain_rate: Any,
    *,
    canonical_claim_ids: Any,
    endpoint_ids: list[Any],
    rate: Mapping[str, Any],
    rate_entry: str,
    scan_id: str,
    job_id: str,
    campaign_id: str | None,
    finish_campaign_on_complete: bool,
    completed_at: Any,
) -> bool:
    """Return True and fail the scan cleanly if an immutable canonical batch exceeds the domain hourly cap."""
    if canonical_claim_ids is None or not endpoint_ids:
        return False
    cap = int(rate.get("cap") or 0)
    if not (rate.get("unadmittable") or (cap > 0 and len(endpoint_ids) > cap)):
        return False
    domain_rate.measure(rate_entry, 0)
    await fail_unadmittable_canonical_batch(
        db_pool,
        r,
        asm_inventory,
        scan_id=scan_id,
        job_id=job_id,
        campaign_id=campaign_id,
        finish_campaign_on_complete=finish_campaign_on_complete,
        endpoint_ids=endpoint_ids,
        rate=rate,
        completed_at=completed_at,
    )
    return True


async def run_bounded_discovery(
    run_discovery_fn: Any,
    target_resolution: Any,
    root_domain: str,
    *,
    deadline_seconds: float = 120.0,
) -> tuple[dict[str, Any], Any, str | None]:
    """Run subdomain discovery and bounded DNS planning, returning ``(result, dns_plan, error)``."""
    try:
        result = await run_discovery_fn(root_domain)
        error = result.get("error")
        dns_plan = (
            None
            if error
            else await target_resolution.plan_discovered_targets(
                result.get("subdomains", []),
                root_domain=root_domain,
                evidence=result.get("name_sources"),
                deadline_seconds=deadline_seconds,
            )
        )
        return result, dns_plan, error
    except Exception as exc:
        return {}, None, f"{type(exc).__name__}: {str(exc)[:400]}"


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
