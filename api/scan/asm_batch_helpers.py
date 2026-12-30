"""Bounded helpers for canonical V2 ASM per-endpoint evidence, rate deferral, and authz routes.

Extracted from ``api/worker.py`` to keep worker orchestration modular and under the
module-size gate.
"""
from __future__ import annotations

from collections import Counter
import json
from typing import Any, Mapping, Sequence
import urllib.parse
import uuid

_Variant = tuple[str, str, str, tuple[str, ...]]


def _variant_key(method, path, location, names, normalize_path) -> _Variant:
    """Mirror the inventory fingerprint within a single target and auth-state claim."""
    if isinstance(names, str):
        names = names.split(",")
    shape = tuple(sorted({str(name).strip() for name in names or () if name}))
    return (
        str(method or "GET").strip().upper(),
        normalize_path(str(path or "/")).replace("{int}", "{id}"),
        str(location or ("query" if shape else "none")).lower(),
        shape,
    )


def _claim_variant(endpoint: Mapping[str, Any], normalize_path: Any) -> _Variant:
    return _variant_key(
        endpoint.get("method"), endpoint.get("path"), endpoint.get("param_location"),
        endpoint.get("param_shape"), normalize_path,
    )


def _manifest_variant(entry: Mapping[str, Any], normalize_path: Any) -> _Variant | None:
    path = entry.get("canonical_path") or entry.get("path")
    if not path or entry.get("browser_fragment_path"):
        return None
    query = entry.get("query_parameter_names") or ()
    fields = entry.get("body_field_names") or ()
    location = entry.get("parameter_location")
    if fields or location in {"body", "json", "form"}:
        content_type = str(entry.get("content_type") or "").split(";")[0].lower()
        if content_type.endswith("json"):
            location = "json"
        elif content_type == "application/x-www-form-urlencoded":
            location = "form"
        if location not in {"json", "form"}:
            return None
    elif location == "path":
        # ASM represents path segments in the normalized path, never the parameter list.
        location = None
    elif not query and entry.get("parameter_name"):
        query = (entry["parameter_name"],)
    return _variant_key(entry.get("method"), path, location, (*query, *fields), normalize_path)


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
    "bola": frozenset({"bola", "authz"}),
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


def _origin(parsed: urllib.parse.SplitResult) -> tuple:
    return parsed.scheme, parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80)


def _url_variant(method, raw_url, normalize_path, target=None) -> _Variant | None:
    if not raw_url:
        return None
    try:
        parsed = urllib.parse.urlsplit(str(raw_url))
        if target and parsed.netloc and _origin(parsed) != _origin(urllib.parse.urlsplit(str(target))):
            return None
    except ValueError:
        return None
    names = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    return _variant_key(method, parsed.path, None, names, normalize_path)


def _wire_evidence(attempt: Mapping[str, Any]) -> bool:
    if attempt.get("family") == "authz_surface" and "comparison_statuses" in attempt:
        statuses = attempt["comparison_statuses"]
        if not isinstance(statuses, Mapping):
            return False
        for lane in ("anonymous", "authenticated"):
            pair = statuses.get(lane)
            if not isinstance(pair, (list, tuple)) or len(pair) != 2:
                return False
            if not all(type(code) is int and 100 <= code <= 599 for code in pair):
                return False
        return True
    budget = attempt.get("budget_consumed")
    requests = budget.get("http_requests") if isinstance(budget, Mapping) else None
    if type(requests) is int and requests > 0:
        return True
    hashes = attempt.get("response_hashes")
    if isinstance(hashes, (list, tuple)) and any(isinstance(h, str) and h.strip() for h in hashes):
        return True
    examined = attempt.get("examined")
    if not isinstance(examined, Mapping) or not examined.get("request_url"):
        return False
    status = examined.get("response_status")
    return type(status) is int and 100 <= status <= 599


def _bola_variant(item, variants, normalize_path, target) -> _Variant | None:
    """Only the compared consumer is evidence. Producer counts have no endpoint identity."""
    if not (
        item.get("proof_state") == "verified"
        and item.get("proof_type") == "cross_principal_replay"
        and item.get("principal_contexts_distinct") is True
        and item.get("object_absent_from_secondary_listing") is True
        and item.get("responses_equivalent") is True
    ):
        return None
    key = _url_variant(item.get("method"), item.get("consumer_url"), normalize_path, target)
    if not key or "<owner-object>" not in key[1]:
        return key
    # Public proof URLs replace the resource ID. Resolve a typed inventory path only if unique.
    matches = [
        variant for marker in ("{id}", "{uuid}", "{hash}")
        if (variant := (key[0], key[1].replace("<owner-object>", marker), *key[2:])) in variants
    ]
    return matches[0] if len(matches) == 1 else None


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

    Credit requires endpoint-specific work. A candidate ID can be shared by several
    families, so one successful family cannot finish another family's plan.
    """
    allowed = _allowed_families_for_check(check_family)
    target = (result or {}).get("target")
    coverage = (result or {}).get("coverage") or {}
    rows = [row for row in coverage.get("family_coverage") or () if isinstance(row, Mapping)]
    selected = {
        str(row["family"]).lower() for row in rows if row.get("family")
        and row.get("selected") is not False
    } & _ACTIVE_VERIFICATION_FAMILIES
    focused = str(check_family or "all").strip().lower() != "all"
    if selected and not focused:
        allowed = allowed & selected
    # NoSQLi and server injection also consume this manifest. The generator
    # only supplies XSS/SQLi hints, even for those families.
    shared = {"nosqli", "server_injection"} & (allowed if focused else selected)
    no_candidates = "selected_family_no_candidates" in (coverage.get("reasons") or ()) or any(
        row.get("reason") == "no_candidates" and row.get("family") in allowed for row in rows
    )

    # A claimed batch is scoped to one auth state. Never share a receipt if an
    # ambiguous claim or conflicting manifest maps an identity to multiple rows.
    variants = Counter(_claim_variant(endpoint, normalize_path) for endpoint in claimed)
    by_id: dict[str, _Variant | None] = {}
    planned: dict[_Variant, set[tuple[str, str]]] = {}
    for manifest in work_manifests or ():
        kind = manifest.get("kind")
        content = _decode_json(manifest.get("content_json"))
        entries = content.get("entries") if isinstance(content, Mapping) else None
        if kind not in {"candidate", "endpoint"} or not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, Mapping):
                continue
            field = "candidate_id" if kind == "candidate" else "route_id"
            cid = str(entry.get(field) or "").strip()
            if not cid:
                continue
            key = _manifest_variant(entry, normalize_path)
            if key not in variants or variants[key] != 1:
                key = None
            if by_id.setdefault(cid, key) != key:
                by_id[cid] = None
            if kind != "candidate" or key is None:
                continue
            hints = {str(h).lower() for h in entry.get("family_hints") or ()}
            required = (hints | shared) & allowed
            if hints and not required:
                by_id[cid] = None
            planned.setdefault(key, set()).update((cid, family) for family in required)

    attempts: dict[_Variant, list[Mapping[str, Any]]] = {}
    verified: dict[_Variant, str] = {}
    for row in observation_rows or ():
        observations = _decode_json(row.get("observations_json"))
        if not isinstance(observations, list):
            continue
        for item in observations:
            if not isinstance(item, Mapping):
                continue
            kind = item.get("kind")
            if kind == "authz_differential" and "bola" in allowed:
                key = _bola_variant(item, variants, normalize_path, target)
                if key and variants[key] == 1:
                    verified[key] = str(row.get("action_id") or "")
                continue
            family = str(item.get("family") or "").strip().lower()
            if kind not in {"candidate_attempt", "candidate_inapplicable"} or family not in allowed:
                continue
            cid = str(item.get("candidate_id") or "").strip()
            key = by_id.get(cid)
            if cid not in by_id:
                examined = item.get("examined")
                url = examined.get("request_url") if isinstance(examined, Mapping) else None
                key = _url_variant(
                    item.get("method"), url or item.get("url") or item.get("path"), normalize_path, target,
                )
            if not key or variants[key] != 1:
                continue
            # The surface comparison reads a GET route even for a manifest entry
            # describing a mutation. Never credit a POST/body variant for those reads.
            if family == "authz_surface" and (key[0] != "GET" or key[2] not in {"none", "query"}):
                continue
            if kind == "candidate_inapplicable":
                planned.get(key, set()).discard((cid, family))
            else:
                attempts.setdefault(key, []).append(item)

    outcomes: dict[str, dict[str, Any]] = {}
    for endpoint in claimed:
        key = _claim_variant(endpoint, normalize_path)
        attempted: set[tuple[str, str]] = set()
        completed: set[tuple[str, str]] = set()
        attempt_ids: list[str] = []
        auth_blocked = False
        has_findings = key in verified
        last_reason: str | None = None
        if key in verified:
            action = verified[key]
            attempted.add((action, "bola"))
            completed.add((action, "bola"))
            if action:
                attempt_ids.append(action)

        for att in attempts.get(key, ()):
            aid = str(att.get("attempt_id") or "").strip()
            cid = str(att.get("candidate_id") or aid).strip()
            family = str(att.get("family")).strip().lower()
            attempted.add((cid, family))
            if aid:
                attempt_ids.append(aid)
            status = str(att.get("status") or "").strip().lower()
            verdict = str(att.get("verdict") or "").strip().lower()
            inconclusive = str(att.get("inconclusive_reason") or "").strip().lower()
            if inconclusive in _AUTH_INCONCLUSIVE_REASONS or status in {"auth_missing", "auth_failed"}:
                auth_blocked = True
                last_reason = inconclusive or status
            elif inconclusive or verdict == "inconclusive" or status not in {"success", "succeeded", "completed"}:
                last_reason = inconclusive or verdict or status or "incomplete"
            elif cid and _wire_evidence(att):
                completed.add((cid, family))
                if family == "authz_surface" and att.get("proof_state") == "verified":
                    has_findings = True
            else:
                last_reason = "missing_wire_evidence" if cid else "missing_candidate_id"

        missing = (planned.get(key, set()) | attempted) - completed
        ledger_status = "partial"
        if not attempted:
            outcome = "no_evidence"
            last_reason = verdict = "no_applicable_candidates" if no_candidates else "missing_endpoint_telemetry"
        elif auth_blocked:
            outcome = verdict = "auth_blocked"
            ledger_status = "auth_failed"
        elif missing or last_reason:
            outcome = verdict = "partial"
            last_reason = last_reason or "incomplete_candidates"
        else:
            outcome = ledger_status = "completed"
            verdict = "findings" if has_findings else "clean"

        outcomes[str(endpoint["id"])] = {
            "endpoint_id": endpoint["id"],
            "outcome": outcome,
            "ledger_status": ledger_status,
            "verdict": verdict,
            "error_summary": last_reason,
            "attempted_count": len({cid for cid, _ in attempted}),
            "completed_count": len({cid for cid, _ in completed} - {cid for cid, _ in missing}),
            "per_endpoint_telemetry": bool(attempted),
            "attempt_ids": attempt_ids[:20],
            "families": sorted({family for _, family in attempted}),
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
    variants = {str(row["id"]): _claim_variant(row, asm_inventory.normalize_path) for row in claimed}
    counts: dict[_Variant, int] = {}
    unmatched = False
    for finding in findings:
        item = finding if isinstance(finding, Mapping) else {}
        key = _url_variant(
            item.get("method"), item.get("url") or item.get("endpoint"),
            asm_inventory.normalize_path, result.get("target"),
        )
        if key is None or key not in variants.values():
            unmatched = True
        else:
            counts[key] = counts.get(key, 0) + 1

    completed = 0
    # The guarded update holds the row lock until its matching attempt commits.
    # A superseded claim must never become the latest coverage ledger entry.
    async with conn.transaction():
        for eid_key, info in sorted(outcomes.items()):
            eid = info["endpoint_id"]
            count = counts.get(variants[eid_key], 0)
            verdict = info["verdict"]
            if info["outcome"] == "completed":
                if count or verdict == "findings":
                    verdict = "findings"
                elif unmatched:
                    verdict = "completed"
                updated = await asm_inventory.mark_tested(conn, [eid], verdict=verdict, lease_owner=lease_owner)
            else:
                if count and verdict == "partial":
                    verdict = "partial_findings"
                updated = await asm_inventory.mark_partial(conn, [eid], verdict=verdict, lease_owner=lease_owner)
            if not updated:
                continue
            completed += int(info["outcome"] == "completed")

            telemetry: dict[str, Any] = {
                "claimed_endpoints": len(claimed),
                "findings_count": count,
                "batch_findings_count": len(findings),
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
            written = await asm_inventory.record_endpoint_attempts(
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
            if written != 1:
                raise RuntimeError("ASM inventory stamp has no matching endpoint attempt")
    return completed, len(claimed) - completed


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


def mark_inventory_gap(report: dict, *, reason: str, lost_leases: int = 0) -> None:
    """Retain findings and existing gaps while withholding a complete coverage claim."""
    metadata = dict(report.get("scan_metadata") or {})
    coverage = dict(report.get("coverage") or {})
    reasons = list(coverage.get("reasons") or ())
    if reason not in reasons:
        reasons.append(reason)
    if lost_leases:
        metadata["asm_lost_leases"] = lost_leases
    if coverage.get("status") not in {"cancelled", "failed"}:
        coverage["status"] = "partial"
    reliability = dict(coverage.get("grade_reliability") or {})
    gaps = list(dict.fromkeys([
        *(metadata.get("grade_reliability_reasons") or ()), *(reliability.get("reasons") or ()), reason,
    ]))
    report["scan_metadata"] = {
        **metadata, "status": coverage["status"], "partial": True,
        "grade_reliable": False, "grade_reliability_reasons": gaps,
    }
    report["coverage"] = {
        **coverage, "reasons": reasons, "grade_reliability": {**reliability, "reliable": False, "reasons": gaps},
    }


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
    async with db_pool.acquire() as conn, conn.transaction():
        transition = await conn.execute(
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
        await asm_inventory.release_leased_test_batch(
            conn, endpoint_ids, lease_owner=job_id, reason="plan_exceeds_domain_cap",
        )
        if transition != "UPDATE 1":
            return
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
    if not (rate.get("unadmittable") or (rate.get("limited") and cap > 0 and len(endpoint_ids) > cap)):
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
