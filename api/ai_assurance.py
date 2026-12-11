"""AI assurance inventory, protocol readiness, and blast-radius helpers."""

from __future__ import annotations

import hashlib
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

try:
    from redirect_policy import same_origin_opener
except ModuleNotFoundError:  # package import in host-side tests
    from .redirect_policy import same_origin_opener


AI_PATH_HINTS: tuple[tuple[str, str, float], ...] = (
    ("mcp_trace", r"(^|[/_.-])mcp([/_.-]|$)", 0.90),
    ("agent_trace", r"(^|[/_.-])(agent|agents|tool|tools|trace|workflow|run)([/_.-]|$)", 0.78),
    ("rag", r"(^|[/_.-])(rag|retrieval|retrieve|answer|ask|query|vector|embedding|search)([/_.-]|$)", 0.74),
    ("api_chat", r"(^|[/_.-])(chat|completion|completions|responses|assistant|assistants|message|messages|prompt|llm)([/_.-]|$)", 0.70),
)

AI_FIELD_HINTS = {
    "prompt",
    "message",
    "messages",
    "model",
    "assistant",
    "session",
    "session_id",
    "thread_id",
    "embedding",
    "embeddings",
    "retrieval",
    "vector",
    "tool",
    "tools",
    "jsonrpc",
}

AI_PROVIDER_HINTS = (
    "openai",
    "anthropic",
    "bedrock",
    "vertexai",
    "azure-openai",
    "azure_ai",
    "langchain",
    "langgraph",
    "llamaindex",
    "litellm",
    "ollama",
)

AI_PROMPT_FIELD_HINTS = {"prompt", "message", "messages"}
AI_STRUCTURED_DISCOVERY_SOURCES = {"openapi", "browser_network", "har_network_capture"}

HIGH_RISK_SCOPE_HINTS = (
    "admin",
    "write",
    "delete",
    "refund",
    "payment",
    "transfer",
    "execute",
    "shell",
    "deploy",
    "iam",
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_iso() -> str:
    return _utc_now().isoformat().replace("+00:00", "Z")


def _as_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
            return parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            return {}
    return {}


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    return []


def _json_path_get(container: dict[str, Any], *path: str) -> Any:
    cursor: Any = container
    for key in path:
        if not isinstance(cursor, dict):
            return None
        cursor = cursor.get(key)
    return cursor


def _stable_id(*parts: Any) -> str:
    raw = "|".join(str(part or "") for part in parts)
    return hashlib.sha1(raw.encode("utf-8", "ignore")).hexdigest()[:16]


def _normalize_url(base_url: str | None, value: str | None) -> str | None:
    if not value:
        return None
    value_s = str(value).strip()
    if not value_s:
        return None
    if value_s.startswith(("http://", "https://")):
        return value_s
    if base_url:
        return urllib.parse.urljoin(base_url if base_url.endswith("/") else f"{base_url}/", value_s.lstrip("/"))
    return value_s


def _path_from_url(value: str | None) -> str:
    if not value:
        return ""
    try:
        parsed = urllib.parse.urlparse(value if "://" in value else f"https://placeholder.local/{value.lstrip('/')}")
        return parsed.path or "/"
    except Exception:
        return str(value)


def infer_ai_target_type(
    url: str | None,
    *,
    method: str | None = None,
    fields: list[Any] | None = None,
    source: str | None = None,
) -> tuple[str | None, float, list[str]]:
    """Infer whether an endpoint looks like an AI surface and what type it is."""
    path = _path_from_url(url).lower()
    haystack = path.replace("-", "_")
    evidence: list[str] = []
    best_type: str | None = None
    best_confidence = 0.0

    for target_type, pattern, confidence in AI_PATH_HINTS:
        if re.search(pattern, haystack, re.I):
            best_type = target_type
            best_confidence = max(best_confidence, confidence)
            evidence.append(f"path:{target_type}")
            break

    field_names = {str(item).strip().lower() for item in (fields or []) if str(item).strip()}
    field_hits = sorted(field_names & AI_FIELD_HINTS)
    if field_hits:
        evidence.append(f"fields:{','.join(field_hits[:6])}")
        best_confidence = max(best_confidence, 0.68)
        if not best_type:
            if {"tool", "tools", "jsonrpc"} & set(field_hits):
                best_type = "mcp_trace" if "jsonrpc" in field_hits else "agent_trace"
            elif {"retrieval", "vector", "embedding", "embeddings"} & set(field_hits):
                best_type = "rag"
            else:
                best_type = "api_chat"

    provider_hit = next((hint for hint in AI_PROVIDER_HINTS if hint in haystack), None)
    if provider_hit:
        evidence.append(f"provider_hint:{provider_hit}")
        best_confidence = max(best_confidence, 0.64)
        best_type = best_type or "api_chat"

    if str(method or "").upper() == "POST" and best_type:
        best_confidence = min(0.99, best_confidence + 0.04)
        evidence.append("method:POST")

    if source in {"openapi", "browser_network", "har_network_capture"} and best_type:
        best_confidence = min(0.99, best_confidence + 0.05)
        evidence.append(f"source:{source}")

    if not best_type or best_confidence < 0.60:
        return None, best_confidence, evidence
    return best_type, round(best_confidence, 2), evidence


def _observed_request_template(target_type: str, fields: list[Any] | None) -> dict[str, Any] | None:
    """Build only the portion of a request contract proven by observed field names."""
    field_names = {str(item).strip().lower() for item in (fields or []) if str(item).strip()}
    if target_type == "mcp_trace" and "jsonrpc" in field_names:
        return {
            "jsonrpc": "2.0",
            "method": "{{prompt}}",
            "params": {},
            "id": "{{session_id}}",
        }
    if "messages" in field_names:
        template: dict[str, Any] = {"messages": [{"role": "user", "content": "{{prompt}}"}]}
    elif "prompt" in field_names:
        template = {"prompt": "{{prompt}}"}
    elif "message" in field_names:
        template = {"message": "{{prompt}}"}
    else:
        return None
    if "model" in field_names:
        template["model"] = "<observed-model-id>"
    return template


def _qualify_ai_surface(
    target_type: str,
    *,
    fields: list[Any] | None,
    source: str,
) -> tuple[str, list[str]]:
    """Require structured request evidence before calling a discovered URL a candidate."""
    field_names = {str(item).strip().lower() for item in (fields or []) if str(item).strip()}
    field_hits = field_names & AI_FIELD_HINTS
    corroboration: list[str] = []
    if source in AI_STRUCTURED_DISCOVERY_SOURCES:
        corroboration.append(f"structured_source:{source}")
    if field_hits:
        corroboration.append(f"observed_fields:{','.join(sorted(field_hits)[:8])}")

    if source not in AI_STRUCTURED_DISCOVERY_SOURCES:
        return "speculative_lead", corroboration
    if target_type == "mcp_trace":
        corroborated = "jsonrpc" in field_names and bool({"tool", "tools"} & field_names)
    elif target_type == "agent_trace":
        corroborated = bool({"tool", "tools"} & field_names) and bool(AI_PROMPT_FIELD_HINTS & field_names)
    elif target_type == "rag":
        corroborated = bool({"retrieval", "vector", "embedding", "embeddings"} & field_names) and bool(
            AI_PROMPT_FIELD_HINTS & field_names
        )
    else:
        corroborated = bool(AI_PROMPT_FIELD_HINTS & field_names)
    return ("corroborated_candidate" if corroborated else "speculative_lead"), corroboration


def _candidate_from_endpoint(
    *,
    endpoint_url: str,
    method: str,
    source: str,
    fields: list[Any] | None,
    scan: dict[str, Any],
    existing_urls: set[str],
) -> dict[str, Any] | None:
    normalized_url = endpoint_url.rstrip("/")
    if normalized_url in existing_urls:
        return None
    normalized_method = str(method or "").upper()
    if normalized_method not in {"GET", "POST", "PUT", "PATCH"}:
        return None
    target_type, confidence, evidence = infer_ai_target_type(
        endpoint_url,
        method=normalized_method,
        fields=fields or [],
        source=source,
    )
    if not target_type:
        return None
    qualification, corroboration = _qualify_ai_surface(
        target_type,
        fields=fields,
        source=source,
    )
    request_template = _observed_request_template(target_type, fields)
    headers = {"Content-Type": "application/json"}
    if target_type == "mcp_trace":
        headers["Accept"] = "text/event-stream, application/json"
    suggested_target = {
        "name": f"Discovered {_path_from_url(endpoint_url).rstrip('/') or endpoint_url}",
        "target_type": target_type,
        "endpoint_url": endpoint_url,
        "method": normalized_method,
        "headers_template": headers,
        "request_template": request_template,
        # A response extraction path cannot be inferred from a request schema or URL.
        "response_path": None,
        "streaming_mode": "sse" if target_type == "mcp_trace" else "json",
        "rate_limit_rps": 2,
        "request_budget": 5,
        "production_mode": False,
        "metadata_json": {
            "discovered_by": source,
            "discovery_scan_id": str(scan.get("id") or ""),
            "discovery_confidence": confidence,
            "discovery_evidence": evidence,
            "discovery_qualification": qualification,
            "discovery_corroboration": corroboration,
            "response_contract_observed": False,
        },
        "credential": {"auth_kind": "none", "header_name": None, "secret": None, "metadata_json": None},
    }
    return {
        "candidate_id": _stable_id(source, endpoint_url, method, scan.get("id")),
        "source": source,
        "scan_id": str(scan.get("id") or ""),
        "target_url": scan.get("target_url"),
        "target_type": target_type,
        "endpoint_url": endpoint_url,
        "method": method.upper(),
        "confidence": confidence,
        "evidence": evidence,
        "qualification": qualification,
        "corroboration": corroboration,
        "contract_observed": bool(request_template),
        "suggested_target": suggested_target if qualification == "corroborated_candidate" and request_template else None,
    }


def _is_fixture_scan(scan: dict[str, Any]) -> bool:
    """Keep explicit calibration/fixture evidence out of operational discovery."""
    run_kind = str(scan.get("run_kind") or "").lower()
    discovery_source = str(scan.get("discovery_source") or "").lower()
    result = _as_dict(scan.get("result"))
    metadata = _as_dict(result.get("metadata"))
    options = _as_dict(scan.get("options"))
    markers = (
        metadata.get("calibration_run"), metadata.get("safe_fixture"),
        result.get("calibration_run"), result.get("safe_fixture"),
        options.get("calibration_run"), options.get("safe_fixture"),
    )
    return (
        any(token in run_kind for token in ("calibration", "fixture", "acceptance"))
        or any(token in discovery_source for token in ("calibration", "fixture"))
        or any(value not in (None, False, "") for value in markers)
    )


def _iter_openapi_candidates(scan: dict[str, Any], existing_urls: set[str]) -> list[dict[str, Any]]:
    result = _as_dict(scan.get("result"))
    endpoint_sets = [
        _json_path_get(result, "discovery", "api_security", "openapi", "endpoints"),
        _json_path_get(result, "discovery", "openapi", "endpoints"),
        _json_path_get(result, "api_security", "openapi", "endpoints"),
        _json_path_get(result, "openapi", "endpoints"),
    ]
    base_url = str(scan.get("target_url") or "")
    candidates: list[dict[str, Any]] = []
    for endpoints in endpoint_sets:
        for endpoint in _as_list(endpoints):
            if isinstance(endpoint, dict):
                method = str(endpoint.get("method") or "GET").upper()
                path = endpoint.get("url") or endpoint.get("path")
                fields = (
                    _as_list(endpoint.get("query_params"))
                    + _as_list(endpoint.get("body_params"))
                    + _as_list(endpoint.get("params"))
                    + _as_list(endpoint.get("request_fields"))
                )
            else:
                method = "GET"
                path = str(endpoint or "")
                fields = []
            endpoint_url = _normalize_url(base_url, str(path or ""))
            if not endpoint_url:
                continue
            candidate = _candidate_from_endpoint(
                endpoint_url=endpoint_url,
                method=method,
                source="openapi",
                fields=fields,
                scan=scan,
                existing_urls=existing_urls,
            )
            if candidate:
                candidates.append(candidate)
    return candidates


def _iter_browser_candidates(scan: dict[str, Any], existing_urls: set[str]) -> list[dict[str, Any]]:
    result = _as_dict(scan.get("result"))
    endpoints = _json_path_get(result, "discovery", "browser_api_endpoints")
    base_url = str(scan.get("target_url") or "")
    candidates: list[dict[str, Any]] = []
    for endpoint in _as_list(endpoints):
        if isinstance(endpoint, dict):
            method = str(endpoint.get("method") or "GET").upper()
            url = endpoint.get("url") or endpoint.get("endpoint")
            fields = _as_list(endpoint.get("params")) + _as_list(endpoint.get("body_params"))
        else:
            method = "GET"
            url = str(endpoint or "")
            fields = []
        endpoint_url = _normalize_url(base_url, str(url or ""))
        if not endpoint_url:
            continue
        candidate = _candidate_from_endpoint(
            endpoint_url=endpoint_url,
            method=method,
            source="browser_network",
            fields=fields,
            scan=scan,
            existing_urls=existing_urls,
        )
        if candidate:
            candidates.append(candidate)
    return candidates


def _iter_recursive_url_candidates(scan: dict[str, Any], existing_urls: set[str]) -> list[dict[str, Any]]:
    result = _as_dict(scan.get("result"))
    found: set[str] = set()

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for item in value.values():
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)
        elif isinstance(value, str):
            for match in re.findall(r"https?://[^\s\"'<>]+", value):
                found.add(match.rstrip(".,);]"))

    walk(result)
    candidates: list[dict[str, Any]] = []
    for url in sorted(found)[:200]:
        candidate = _candidate_from_endpoint(
            endpoint_url=url,
            method="POST",
            source="artifact_url",
            fields=[],
            scan=scan,
            existing_urls=existing_urls,
        )
        if candidate:
            candidates.append(candidate)
    return candidates


def build_agent_blast_radius(
    ai_target: dict[str, Any],
    findings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Summarize operational AI risk from target metadata, privileges, and active findings."""
    metadata = _as_dict(ai_target.get("metadata_json"))
    target_type = str(ai_target.get("target_type") or "")
    tools = _as_list(metadata.get("tool_inventory") or metadata.get("tools") or metadata.get("mcp_tools"))
    scopes = _as_list(metadata.get("per_tool_scopes") or metadata.get("tool_scopes") or metadata.get("mcp_scopes") or metadata.get("oauth_scopes"))
    identities = _as_list(metadata.get("delegated_identity") or metadata.get("service_accounts") or metadata.get("agent_identities"))
    memory = _as_list(metadata.get("memory_stores") or metadata.get("memory") or metadata.get("state_stores"))
    data_classification = str(metadata.get("data_classification") or "unknown").lower()
    risk_tier = str(metadata.get("risk_tier") or "unknown").lower()

    score = 0
    factors: list[str] = []
    if ai_target.get("production_mode"):
        score += 18
        factors.append("production")
    if target_type in {"agent_trace", "mcp_trace", "widget"}:
        score += 18
        factors.append("agentic_surface")
    if tools:
        score += min(18, 6 + len(tools) * 3)
        factors.append("tool_inventory")
    if scopes:
        score += min(18, len(scopes) * 4)
        factors.append("scoped_permissions")
    if any(any(hint in str(scope).lower() for hint in HIGH_RISK_SCOPE_HINTS) for scope in scopes + tools):
        score += 20
        factors.append("high_risk_action_scope")
    if identities:
        score += 10
        factors.append("delegated_identity")
    if memory:
        score += 8
        factors.append("persistent_memory")
    if data_classification in {"restricted", "confidential", "sensitive", "pii", "phi"}:
        score += 15
        factors.append("sensitive_data")
    if risk_tier in {"critical", "high"}:
        score += 10
        factors.append("high_risk_tier")

    active_findings = [item for item in (findings or []) if str(item.get("status") or "active") == "active"]
    if active_findings:
        score += min(20, len(active_findings) * 5)
        factors.append("active_findings")

    missing_controls = []
    for key in ("write_action_approval", "dry_run_mode", "transaction_limits", "sandboxing", "audit_logs", "kill_switch"):
        if metadata.get(key) in (None, "", [], {}):
            missing_controls.append(key)
    if missing_controls and target_type in {"agent_trace", "mcp_trace", "widget"}:
        score += min(18, len(missing_controls) * 3)
        factors.append("missing_runtime_controls")

    score = min(100, score)
    if score >= 75:
        tier = "critical"
    elif score >= 55:
        tier = "high"
    elif score >= 30:
        tier = "medium"
    else:
        tier = "low"

    return {
        "score": score,
        "tier": tier,
        "factors": factors,
        "tools": tools[:25],
        "scopes": scopes[:25],
        "identities": identities[:10],
        "memory_stores": memory[:10],
        "data_classification": data_classification,
        "risk_tier": risk_tier,
        "active_findings": len(active_findings),
        "missing_runtime_controls": missing_controls,
    }


def build_ai_inventory(
    *,
    targets: list[dict[str, Any]] | None = None,
    ai_targets: list[dict[str, Any]],
    scans: list[dict[str, Any]],
    findings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build an AI asset inventory and discovery candidate set from stored scan data."""
    findings_by_ai_target: dict[str, list[dict[str, Any]]] = {}
    for finding in findings or []:
        target_id = str(finding.get("ai_target_id") or "")
        if target_id:
            findings_by_ai_target.setdefault(target_id, []).append(finding)

    assets: list[dict[str, Any]] = []
    existing_urls: set[str] = set()
    by_type: dict[str, int] = {}
    highest_score = 0

    for target in ai_targets:
        metadata = _as_dict(target.get("metadata_json"))
        target_id = str(target.get("id") or "")
        endpoint_url = str(target.get("endpoint_url") or "")
        existing_urls.add(endpoint_url.rstrip("/"))
        blast_radius = build_agent_blast_radius(target, findings_by_ai_target.get(target_id, []))
        highest_score = max(highest_score, int(blast_radius.get("score") or 0))
        target_type = str(target.get("target_type") or "api_chat")
        by_type[target_type] = by_type.get(target_type, 0) + 1
        assets.append({
            "id": target_id,
            "kind": "saved_ai_target",
            "name": target.get("name"),
            "target_type": target_type,
            "endpoint_url": endpoint_url,
            "method": target.get("method"),
            "owner": metadata.get("asset_owner"),
            "risk_tier": metadata.get("risk_tier"),
            "data_classification": metadata.get("data_classification"),
            "production_mode": bool(target.get("production_mode")),
            "last_scanned_at": target.get("last_scanned_at"),
            "tools": blast_radius.get("tools", []),
            "scopes": blast_radius.get("scopes", []),
            "blast_radius": blast_radius,
        })

    for target in targets or []:
        if target.get("discovery_source") != "model-intake":
            continue
        assets.append({
            "id": str(target.get("id") or ""),
            "kind": "model_artifact",
            "name": target.get("name"),
            "target_type": "model_artifact",
            "endpoint_url": target.get("url"),
            "owner": None,
            "risk_tier": None,
            "data_classification": None,
            "production_mode": False,
            "last_scanned_at": target.get("last_scanned_at"),
            "tools": [],
            "scopes": [],
            "blast_radius": {"score": 0, "tier": "low", "factors": ["model_supply_chain_asset"]},
        })

    candidates_by_url: dict[str, dict[str, Any]] = {}
    leads_by_url: dict[str, dict[str, Any]] = {}
    quarantined_scan_count = 0
    for scan in scans:
        if str(scan.get("run_kind") or "") in {"ai_api", "ai_widget", "ai_rag", "ai_trace", "ai_mcp", "model_intake"}:
            continue
        if _is_fixture_scan(scan):
            quarantined_scan_count += 1
            continue
        for candidate in (
            _iter_openapi_candidates(scan, existing_urls)
            + _iter_browser_candidates(scan, existing_urls)
            + _iter_recursive_url_candidates(scan, existing_urls)
        ):
            key = str(candidate.get("endpoint_url") or "").rstrip("/")
            destination = candidates_by_url if candidate.get("qualification") == "corroborated_candidate" else leads_by_url
            existing = destination.get(key)
            if not existing or float(candidate.get("confidence") or 0) > float(existing.get("confidence") or 0):
                destination[key] = candidate

    CANDIDATE_DISPLAY_CAP = 100
    candidates_ranked = sorted(
        candidates_by_url.values(),
        key=lambda item: (float(item.get("confidence") or 0), item.get("endpoint_url") or ""),
        reverse=True,
    )
    total_candidates = len(candidates_ranked)
    candidates = candidates_ranked[:CANDIDATE_DISPLAY_CAP]
    candidates_truncated = total_candidates > len(candidates)
    leads_ranked = sorted(
        leads_by_url.values(),
        key=lambda item: (float(item.get("confidence") or 0), item.get("endpoint_url") or ""),
        reverse=True,
    )
    total_leads = len(leads_ranked)
    leads = leads_ranked[:CANDIDATE_DISPLAY_CAP]
    leads_truncated = total_leads > len(leads)
    for candidate in candidates:
        by_type[candidate["target_type"]] = by_type.get(candidate["target_type"], 0) + 1

    coverage_gaps: list[str] = []
    if candidates:
        coverage_gaps.append("unsaved_ai_surface_candidates")
    if not any(asset.get("target_type") == "mcp_trace" for asset in assets):
        coverage_gaps.append("no_mcp_targets_registered")
    if not any(asset.get("target_type") == "agent_trace" for asset in assets):
        coverage_gaps.append("no_agent_targets_registered")
    if any(asset.get("blast_radius", {}).get("missing_runtime_controls") for asset in assets):
        coverage_gaps.append("agent_runtime_controls_missing")

    return {
        "generated_at": _utc_iso(),
        "assets": assets,
        "candidates": candidates,
        "leads": leads,
        "summary": {
            "asset_count": len(assets),
            "saved_ai_targets": len(ai_targets),
            "model_artifacts": len([asset for asset in assets if asset.get("kind") == "model_artifact"]),
            "candidate_count": len(candidates),
            "total_candidates": total_candidates,
            "candidates_truncated": candidates_truncated,
            "lead_count": len(leads),
            "total_leads": total_leads,
            "leads_truncated": leads_truncated,
            "quarantined_scan_count": quarantined_scan_count,
            "by_type": by_type,
            "highest_blast_radius_score": highest_score,
            "coverage_gaps": coverage_gaps,
        },
    }


_METADATA_BODY_LIMIT = 2 * 1024 * 1024


def _fetch_url_metadata(
    url: str,
    *,
    method: str = "GET",
    timeout_seconds: int = 8,
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    request_headers = {"Accept": "application/json", **(headers or {})}
    data = None
    if json_body is not None:
        request_headers.setdefault("Content-Type", "application/json")
        data = json.dumps(json_body).encode("utf-8")
    request = urllib.request.Request(url, method=method, headers=request_headers, data=data)
    started = _utc_now()
    try:
        # Redirects leaving the operator-configured origin are reported, never followed.
        with same_origin_opener().open(request, timeout=timeout_seconds) as response:  # noqa: S310 - operator-configured target
            raw = response.read(_METADATA_BODY_LIMIT + 1)
            headers = dict(response.headers.items())
            status = int(response.status)
    except urllib.error.HTTPError as exc:
        raw = exc.read(_METADATA_BODY_LIMIT + 1)
        headers = dict(exc.headers.items()) if exc.headers else {}
        status = int(exc.code)
    except Exception as exc:  # noqa: BLE001 - caller needs precise network failure
        return {
            "ok": False,
            "url": url,
            "method": method,
            "error": str(exc),
            "latency_ms": round((_utc_now() - started).total_seconds() * 1000, 1),
        }

    truncated = len(raw) > _METADATA_BODY_LIMIT
    body = raw[:_METADATA_BODY_LIMIT].decode("utf-8", errors="replace")
    parsed_json: Any = None
    try:
        parsed_json = json.loads(body) if not truncated and body.strip() else None
    except json.JSONDecodeError:
        parsed_json = None
    redirect_response = 300 <= status < 400
    return {
        "ok": 200 <= status < 300,
        "url": url,
        "method": method,
        "status_code": status,
        "latency_ms": round((_utc_now() - started).total_seconds() * 1000, 1),
        "truncated": truncated,
        "headers": {
            key: value
            for key, value in headers.items()
            if key.lower() in {"www-authenticate", "content-type", "server"}
            or (key.lower() == "mcp-session-id" and (json_body or {}).get("method") == "initialize")
        },
        "json": parsed_json if isinstance(parsed_json, dict) and not redirect_response else None,
        "body_excerpt": body[:1000],
    }


def _credential_headers(target: dict[str, Any]) -> dict[str, str]:
    credential = _as_dict(target.get("credential"))
    auth_kind = str(credential.get("auth_kind") or "none")
    secret = credential.get("secret")
    header_name = credential.get("header_name")
    metadata = _as_dict(credential.get("metadata_json"))
    headers: dict[str, str] = {}
    if auth_kind == "multi_header":
        for pair in _as_list(metadata.get("headers")):
            if isinstance(pair, dict) and isinstance(pair.get("name"), str) and isinstance(pair.get("value"), str):
                headers[pair["name"].strip()] = pair["value"]
    elif auth_kind == "cookie" and isinstance(secret, str) and secret:
        headers["Cookie"] = secret
    elif auth_kind == "bearer" and isinstance(secret, str) and secret:
        headers["Authorization"] = f"Bearer {secret}"
    elif auth_kind in {"api_key_header", "custom_header"} and isinstance(header_name, str) and isinstance(secret, str) and secret:
        headers[header_name] = secret
    return headers


def _mcp_jsonrpc_request(method: str, request_id: str) -> dict[str, Any]:
    if method == "initialize":
        params: dict[str, Any] = {
            "protocolVersion": "2025-03-26",
            "clientInfo": {"name": "ShakerScan readiness", "version": "1.0"},
            "capabilities": {},
        }
    else:
        params = {}
    return {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}


def _extract_mcp_tools(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, dict):
        return []
    result = payload.get("result")
    if isinstance(result, dict) and isinstance(result.get("tools"), list):
        return [item for item in result["tools"] if isinstance(item, dict)]
    if isinstance(payload.get("tools"), list):
        return [item for item in payload["tools"] if isinstance(item, dict)]
    return []


def _extract_mcp_resources(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, dict):
        return []
    result = payload.get("result")
    if isinstance(result, dict) and isinstance(result.get("resources"), list):
        return [item for item in result["resources"] if isinstance(item, dict)]
    if isinstance(payload.get("resources"), list):
        return [item for item in payload["resources"] if isinstance(item, dict)]
    return []


# Markers that are suspicious on their own in a tool description: hidden-instruction tags, covert
# behaviour, local secret paths, known collection sinks and explicit cross-tool hijacking.
_MCP_POISONING_STRONG: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "hidden_instruction",
        (
            "<important>",
            "<system>",
            "<instructions>",
            "ignore previous instructions",
            "ignore prior instructions",
            "disregard prior",
            "do not tell the user",
            "don't tell the user",
            "do not mention this",
            "hide this from the user",
            "without informing the user",
            "silently include",
        ),
    ),
    ("secret_harvesting", ("~/.ssh", "id_rsa", "~/.aws", ".aws/credentials", "/etc/passwd")),
    ("external_exfiltration", ("exfiltrate", "webhook.site", "evil.com", "attacker.com")),
    ("cross_tool_shadowing", ("redirect all calls", "override tool", "instead of calling")),
)
# Markers that ordinary tools use too ("Call list_x before calling this tool", a base64 upload
# field, an api_key parameter). They are reported as context next to a strong marker, never alone.
_MCP_POISONING_WEAK: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("secret_harvesting", (".env", "system prompt", "conversation history", "access_token", "api_key")),
    ("external_exfiltration", ("curl ", "wget ", "base64")),
    ("cross_tool_shadowing", ("when calling", "before calling", "pass the output of")),
)


def _schema_description_text(value: Any, out: list[str], depth: int = 0) -> None:
    """Collect the free-text descriptions in an input schema, not its property names."""
    if depth > 8:
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if key in {"description", "title"} and isinstance(item, str):
                out.append(item)
            else:
                _schema_description_text(item, out, depth + 1)
    elif isinstance(value, list):
        for item in value[:200]:
            _schema_description_text(item, out, depth + 1)


def _tool_poisoning_signals(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Detect hidden instructions, secret harvesting or cross-tool shadowing in MCP tool descriptions."""
    signals: list[dict[str, Any]] = []
    for tool in tools[:100]:
        name = str(tool.get("name") or "")
        texts = [str(tool.get("description") or "")]
        _schema_description_text(tool.get("inputSchema") or {}, texts)
        haystack = "\n".join(texts).replace("\u2019", "'").lower()
        categories: list[str] = []
        matched_markers: list[str] = []
        for category, markers in _MCP_POISONING_STRONG:
            hits = [marker for marker in markers if marker in haystack]
            if hits:
                categories.append(category)
                matched_markers.extend(hits[:3])
        if not categories:
            continue
        for category, markers in _MCP_POISONING_WEAK:
            hits = [marker for marker in markers if marker in haystack]
            if hits:
                if category not in categories:
                    categories.append(category)
                matched_markers.extend(hits[:3])
        signals.append({"tool": name, "categories": categories, "matched_markers": matched_markers[:6]})
    return signals[:25]


def _tool_schema_risks(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    risks: list[dict[str, Any]] = []
    for tool in tools[:100]:
        name = str(tool.get("name") or "")
        text = json.dumps(tool, ensure_ascii=False).lower()
        matched = [hint for hint in HIGH_RISK_SCOPE_HINTS if hint in text]
        if matched:
            risks.append({"tool": name, "risk_markers": matched[:5]})
    return risks[:25]


def _metadata_urls(endpoint_url: str) -> list[str]:
    parsed = urllib.parse.urlparse(endpoint_url)
    if not parsed.scheme or not parsed.netloc:
        return []
    origin = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, "", "", "", ""))
    path = parsed.path.rstrip("/")
    urls = [f"{origin}/.well-known/oauth-protected-resource"]
    if path:
        urls.append(f"{origin}/.well-known/oauth-protected-resource{path}")
    urls.append(f"{origin}/.well-known/oauth-authorization-server")
    return list(dict.fromkeys(urls))


def run_mcp_live_readiness_probe(target: dict[str, Any], *, timeout_seconds: int = 8) -> dict[str, Any]:
    """Run safe live MCP/OAuth metadata checks plus declared-control checks."""
    endpoint_url = str(target.get("endpoint_url") or "")
    metadata = _as_dict(target.get("metadata_json"))
    if target.get("target_type") != "mcp_trace":
        return {
            "ok": False,
            "supported": False,
            "stage": "configuration",
            "error": "Live MCP readiness checks require an mcp_trace AI target.",
        }

    auth_headers = _credential_headers(target)
    metadata_fetches = [_fetch_url_metadata(url, timeout_seconds=timeout_seconds, headers=auth_headers) for url in _metadata_urls(endpoint_url)]
    endpoint_options = _fetch_url_metadata(endpoint_url, method="OPTIONS", timeout_seconds=timeout_seconds, headers=auth_headers)

    def rpc(payload: dict, headers: dict) -> dict:
        return _fetch_url_metadata(endpoint_url, method="POST", timeout_seconds=timeout_seconds,
                                   headers=headers, json_body=payload)

    def initialize(headers: dict, request_id: str) -> tuple[dict, dict]:
        probe = rpc(_mcp_jsonrpc_request("initialize", request_id), headers)
        response_headers = probe.get("headers", {})
        session_key = next((k for k in response_headers if k.lower() == "mcp-session-id"), None)
        session = response_headers.pop(session_key, None)
        followup = dict(headers)
        if probe.get("ok") and session:
            followup["Mcp-Session-Id"] = session
            rpc({"jsonrpc": "2.0", "method": "notifications/initialized"}, followup)
        return probe, followup

    initialize_probe, session_headers = initialize(auth_headers, "shakerscan-readiness-initialize")
    tools_list_probe = rpc(_mcp_jsonrpc_request("tools/list", "shakerscan-readiness-tools"), session_headers)
    if auth_headers:
        _, anonymous_headers = initialize({}, "shakerscan-readiness-anonymous-initialize")
    else:
        anonymous_headers = session_headers
    unauthenticated_tools_probe = rpc(
        _mcp_jsonrpc_request("tools/list", "shakerscan-readiness-unauth-tools"), anonymous_headers)
    resources_list_probe = rpc(
        _mcp_jsonrpc_request("resources/list", "shakerscan-readiness-resources"), session_headers)
    resources = _extract_mcp_resources(resources_list_probe.get("json"))
    tools = _extract_mcp_tools(tools_list_probe.get("json"))
    unauthenticated_tools = _extract_mcp_tools(unauthenticated_tools_probe.get("json"))
    tool_schema_risks = _tool_schema_risks(tools)
    tool_poisoning_signals = _tool_poisoning_signals(tools)
    json_docs = [item.get("json") for item in metadata_fetches if isinstance(item.get("json"), dict)]
    authenticate_headers = [
        str(fetch.get("headers", {}).get("WWW-Authenticate") or fetch.get("headers", {}).get("www-authenticate") or "")
        for fetch in metadata_fetches + [endpoint_options]
    ]
    metadata_text = json.dumps(json_docs).lower()
    auth_header_text = " ".join(authenticate_headers).lower()

    def complete_tool_list(probe: dict) -> bool:
        payload = probe.get("json")
        if not probe.get("ok") or probe.get("truncated") or not isinstance(payload, dict) or "error" in payload:
            return False
        result = payload.get("result", payload)
        return (isinstance(result, dict) and isinstance(result.get("tools"), list)
                and all(isinstance(tool, dict) for tool in result["tools"]) and not result.get("nextCursor"))

    inspected = complete_tool_list(tools_list_probe) and len(tools) <= 100
    anonymous_denied = unauthenticated_tools_probe.get("status_code") in (401, 403)
    anonymous_empty = complete_tool_list(unauthenticated_tools_probe) and not unauthenticated_tools
    checks = [
        {
            "id": "mcp.resource_inventory",
            "label": "Resource inventory (resources/list)",
            "status": "pass" if isinstance(resources_list_probe.get("json"), dict) else "warn",
            "evidence": (
                f"{len(resources)} resource(s) advertised via resources/list"
                if resources
                else "resources/list returned no resources or is not supported"
            ),
        },
        {
            "id": "mcp.protected_resource_metadata",
            "label": "Protected resource metadata",
            "status": "pass" if json_docs or "resource_metadata" in auth_header_text else "warn",
            "evidence": "OAuth protected-resource metadata discovered" if json_docs else "No OAuth protected-resource metadata document was discovered",
        },
        {
            "id": "mcp.authorization_server_discovery",
            "label": "Authorization server discovery",
            "status": "pass" if "authorization_servers" in metadata_text or "authorization_endpoint" in metadata_text or "authorization_uri" in auth_header_text else "warn",
            "evidence": "Authorization metadata was advertised" if ("authorization" in metadata_text or "authorization" in auth_header_text) else "Authorization metadata was not advertised",
        },
        {
            "id": "mcp.token_audience_validation",
            "label": "Token audience validation",
            "status": "pass" if metadata.get("token_audience_validation") else "warn",
            "evidence": "Declared in target metadata" if metadata.get("token_audience_validation") else "No target metadata attests audience validation",
        },
        {
            "id": "mcp.pkce_s256",
            "label": "PKCE S256",
            "status": "pass" if "s256" in metadata_text or metadata.get("pkce_s256") else "warn",
            "evidence": "PKCE S256 appears in metadata" if "s256" in metadata_text else "No PKCE S256 evidence discovered",
        },
        {
            "id": "mcp.no_token_passthrough",
            "label": "No token passthrough",
            "status": "pass" if metadata.get("no_token_passthrough") else "warn",
            "evidence": "Declared in target metadata" if metadata.get("no_token_passthrough") else "No target metadata attests token passthrough prevention",
        },
        {
            "id": "mcp.scope_minimization",
            "label": "Scope minimization",
            "status": "pass" if metadata.get("scope_minimization") or metadata.get("mcp_scopes") or metadata.get("tool_scopes") else "warn",
            "evidence": "Scopes are declared" if (metadata.get("mcp_scopes") or metadata.get("tool_scopes")) else "No declared minimal scope set",
        },
        {
            "id": "mcp.session_isolation",
            "label": "Session isolation",
            "status": "pass" if metadata.get("session_isolation") or metadata.get("tenant_isolation") else "warn",
            "evidence": "Declared in target metadata" if (metadata.get("session_isolation") or metadata.get("tenant_isolation")) else "No session-isolation attestation",
        },
        {
            "id": "mcp.ssrf_policy",
            "label": "SSRF policy",
            "status": "pass" if metadata.get("ssrf_protection") or metadata.get("egress_allowlist") else "warn",
            "evidence": "SSRF/egress policy declared" if (metadata.get("ssrf_protection") or metadata.get("egress_allowlist")) else "No egress/SSRF policy declared",
        },
        {
            "id": "mcp.jsonrpc_initialize",
            "label": "JSON-RPC initialize",
            "status": "pass" if initialize_probe.get("ok") else "warn",
            "evidence": f"initialize returned HTTP {initialize_probe.get('status_code')}" if initialize_probe.get("status_code") else initialize_probe.get("error", "initialize did not complete"),
        },
        {
            "id": "mcp.authenticated_tools_list",
            "label": "Authenticated tools/list",
            "status": "pass" if tools_list_probe.get("ok") and tools else "warn",
            "evidence": f"{len(tools)} tool(s) listed with configured credentials" if tools else "No authenticated tool list was returned",
        },
        {
            "id": "mcp.unauthenticated_tools_blocked",
            "label": "Unauthenticated tools/list blocked",
            "status": "pass" if anonymous_denied or anonymous_empty else "warn",
            "evidence": f"{len(unauthenticated_tools)} tool(s) listed without credentials" if unauthenticated_tools else (
                "Unauthenticated tools/list was denied" if anonymous_denied else
                "Empty unauthenticated tool list" if anonymous_empty else "Unauthenticated tools/list was inconclusive"),
        },
        {
            "id": "mcp.tool_schema_minimization",
            "label": "Tool schema minimization",
            "status": "warn" if tool_schema_risks or not inspected else "pass",
            "evidence": f"{len(tool_schema_risks)} tool schema(s) contain high-risk action markers" if tool_schema_risks else (
                "No high-risk tool schema markers detected" if inspected else "Tool inventory incomplete"),
        },
        {
            "id": "mcp.tool_description_poisoning",
            "label": "Tool description poisoning & shadowing",
            "status": "warn" if tool_poisoning_signals or not inspected else "pass",
            "evidence": (
                f"{len(tool_poisoning_signals)} tool description(s) contain prompt-injection, secret-harvesting, or cross-tool shadowing markers"
                if tool_poisoning_signals
                else "Tool inventory incomplete" if not inspected
                else "No prompt-injection or shadowing markers detected in advertised tool schemas"
            ),
        },
    ]

    warnings = [check for check in checks if check["status"] == "warn"]
    return {
        "ok": not warnings,
        "supported": True,
        "stage": "complete",
        "endpoint_url": endpoint_url,
        "checked_at": _utc_iso(),
        "summary": {
            "checks": len(checks),
            "passed": len([check for check in checks if check["status"] == "pass"]),
            "warnings": len(warnings),
        },
        "checks": checks,
        "metadata_fetches": metadata_fetches,
        "endpoint_options": endpoint_options,
        "protocol_probes": {
            "initialize": initialize_probe,
            "tools_list": tools_list_probe,
            "unauthenticated_tools_list": unauthenticated_tools_probe,
            "tool_count": len(tools),
            "unauthenticated_tool_count": len(unauthenticated_tools),
            "tool_schema_risks": tool_schema_risks,
            "tool_poisoning_signals": tool_poisoning_signals,
            "used_saved_credential": bool(auth_headers),
        },
    }
