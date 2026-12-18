"""Parallel Scan compatibility helpers and scatter/gather persistence utilities.

A parallel scan splits one logical scan of a single target across the worker
fleet (see docs/dast-asm-architecture.md). The flow is a scatter-gather:

    POST /scans {parallel:true}
        -> parent scan row (scan_role='parent')
        -> scan_plan job
             -> N child scan rows (scan_role='shard') + N scan_shard jobs
        -> each shard executes its persisted canonical action graph
        -> last shard to finish enqueues a scan_merge job
        -> scan_merge aggregates child results into the parent report

Production V2 parent planning is owned by ``scan.parallel_compiler`` and consumes
typed action/manifests/principal/placement authority. The ``plan_*`` functions in
this module are retained only for historical read/upgrade fixtures; the worker
must not call them when creating new V2 children. Queue keys, endpoint harvesting,
coverage projection, and merge reconciliation remain shared compatibility seams.

Strategies:

  - ``scope``: partition an explicit ``custom_endpoints`` list across shards.
    Each shard tests only its slice with a trimmed discovery budget. This is a
    real division of work (genuine speed-up) and is the best fit for API
    targets where the endpoints are known up front.

  - ``family``: split active testing by canonical capability family. One broad
    shard covers the selected policy and additional shards narrow that same
    immutable family authority. This buys depth, not raw speed, because
    discovery repeats per shard.

  - ``coverage``: run a single recon pass, harvest the emitted active worklist,
    then partition that full endpoint list across coverage shards. This is the
    high-budget path for testing the whole target, not just the top endpoints.

  - ``coverage_family``: run the same discover-once recon, then partition the
    endpoint list and run broad, SQLi-focused, and XSS-focused passes per
    endpoint bucket. This spends more total budget on every endpoint when a
    large worker fleet is available.

``auto`` resolves to ``scope`` when >=2 custom endpoints are present. Active
canonical policies without explicit endpoints resolve to ``coverage`` in the
plan worker so discovery runs once before endpoint fan-out. The pure
``plan_shards`` helper degrades coverage to family because it cannot run the
required recon harvest.
"""

from __future__ import annotations

import copy
import json
import os
import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Mapping

from job_queue import ensure_consumer_group, stream_key, enqueue_job

try:
    import check_registry
except ModuleNotFoundError as exc:
    if exc.name != "check_registry":
        raise
    from api import check_registry


def _env_int(name: str, default: int) -> int:
    """Operator override for a shard cap via env var, falling back to default."""
    try:
        value = int(os.environ.get(name, "") or default)
        return value if value > 0 else default
    except (TypeError, ValueError):
        return default

# Job ``type`` values routed by the worker's process_job().
PLAN_JOB_TYPE = "scan_plan"
SHARD_JOB_TYPE = "scan_shard"
MERGE_JOB_TYPE = "scan_merge"
PLAN_VERSION = 1

# Statuses that mean a scan row will not change on its own.
TERMINAL_STATUSES = ("completed", "failed", "cancelled")

# Option keys that control orchestration itself. They must never be propagated
# into a child shard's options or a shard would try to fan out recursively.
PARALLEL_OPTION_KEYS = (
    "parallel",
    "shards",
    "shard_strategy",
    "auto_sharded",
    "auto_sharding_reason",
)

VALID_STRATEGIES = frozenset({"auto", "scope", "family", "coverage", "coverage_family", "auth_split"})

# exploit-depth: drive confirmed findings to proof rather than capping early.
EXPLOIT_DEPTH_BUDGET = {
    "sqli_extract_max": 8,
    "oob_max_findings": 8,
    "max_findings_per_family": None,  # None -> unlimited (worker maps to -1)
}

# coverage strategy: active endpoints tested per shard. Smaller values create
# more shards and more queue fan-out; larger values create fewer heavier shards.
COVERAGE_PER_SHARD_CAP = 150

# Broad coverage shards run both SQLi and XSS before enrichment. Keep their
# automatic batches smaller so primary probes do not starve SQLMap/NoSQL/stored
# XSS. Explicit per-scan caps still win.
# Sized so a shard can actually FINISH its slice within the per-endpoint active
# budget (SQLi+XSS+NoSQL cost ~25-35s each). 50-endpoint slices left ~2/3 of the
# slice untested before the time budget cut SQLi off; smaller slices + more shards
# (COVERAGE_MAX_SHARDS=128) cover the same worklist via parallelism without
# ballooning any single shard's wall-clock.
COVERAGE_ACTIVE_MIX_PER_SHARD_CAP = _env_int("SHAKERSCAN_COVERAGE_ACTIVE_MIX_PER_SHARD_CAP", 40)
COVERAGE_EXPLOIT_DEPTH_PER_SHARD_CAP = _env_int("SHAKERSCAN_COVERAGE_EXPLOIT_DEPTH_PER_SHARD_CAP", 28)

# Default harvested worklist size. The scanner also emits 5000 by default, but
# callers can raise this with custom_budget.active_worklist_max.
COVERAGE_WORKLIST_MAX = 5000

STATIC_ASSET_EXTENSIONS = frozenset({
    ".avif", ".bmp", ".css", ".eot", ".gif", ".ico", ".jpeg", ".jpg",
    ".js", ".map", ".mp4", ".otf", ".png", ".svg", ".ttf", ".webm", ".webp",
    ".woff", ".woff2",
})

# Budget for the coverage discovery stage. This stage exists only to produce a
# bounded endpoint manifest. Browser/global/active checks belong to the parallel
# backbone shard; running them here serializes most of a Smart scan before fan-out.
RECON_DISCOVERY_BUDGET = {
    "active_max_endpoints": 1,
    "active_max_seconds": 0,
    "nuclei_max_targets": 0,
    "max_urls": 500,
    "api_probe_limit": 100,
    "browser_max_pages": 0,
    "browser_max_depth": 1,
    "discovery_depth": 1,
    "param_discovery_url_limit": 0,
    "param_discovery_max_params": 0,
    "phase4_max_seconds": 0,
    "max_duration_minutes": 3,
}

PARALLEL_DISCOVERY_ROLE = "parallel_discovery"
PARALLEL_FANOUT_COMPLETE_KEY = "parallel_fanout_complete"
PARALLEL_EXPECTED_SHARDS_KEY = "parallel_expected_shards"

# Auth fields that establish the primary (user1) authenticated identity.
_PRIMARY_AUTH_KEYS = (
    "auth_header", "auth_cookies", "auth_headers_json",
    "login_username", "login_password", "login_url", "login_extra_fields",
    "auto_auth", "auth_scenario_json",
)
_SECONDARY_AUTH_KEYS = ("user2_header", "user2_cookies")
_MANAGED_AUTH_REFS_KEY = "managed_credential_profiles"


def _managed_auth_refs(options: dict[str, Any], state: str | None = None) -> list[dict[str, Any]]:
    refs = options.get(_MANAGED_AUTH_REFS_KEY)
    if not isinstance(refs, list):
        return []
    clean = [dict(item) for item in refs if isinstance(item, dict)]
    if state is not None:
        clean = [item for item in clean if str(item.get("auth_state")) == state]
    return clean

# Shard caps. All overridable via env so operators can right-size for their
# fleet/DB without a code change (e.g. SHAKERSCAN_COVERAGE_MAX_TOTAL_SHARDS=64).

# Hard ceiling on generic non-coverage shards regardless of request, so a stray
# ``shards: 999`` cannot flood the queue.
MAX_SHARDS = _env_int("SHAKERSCAN_MAX_SHARDS", 24)

# Auth-state expansion multiplies useful work (anonymous/user1/user2), so it
# needs its own cap instead of reusing the generic base-shard ceiling.
AUTH_STATE_MAX_SHARDS = _env_int("SHAKERSCAN_AUTH_STATE_MAX_SHARDS", 96)

# Coverage strategy partitions the FULL endpoint worklist, so big estates need
# more shards than the generic cap. Excess shards queue and run as workers free up.
COVERAGE_MAX_SHARDS = _env_int("SHAKERSCAN_COVERAGE_MAX_SHARDS", 128)

# Total expanded coverage shards after auth-state multiplication. If a target
# would exceed this, we keep all endpoints but use fewer, larger base shards
# before multiplying by auth state. We never silently drop endpoint buckets.
COVERAGE_MAX_TOTAL_SHARDS = _env_int("SHAKERSCAN_COVERAGE_MAX_TOTAL_SHARDS", 256)

# Dynamic Full Coverage uses queued pull workers instead of preassigned static
# endpoint slices. It shares the same broad cap family so queue fan-out stays
# bounded by default.
COVERAGE_DYNAMIC_BATCH_SIZE = _env_int("SHAKERSCAN_COVERAGE_DYNAMIC_BATCH_SIZE", COVERAGE_PER_SHARD_CAP)
# Dynamic pull workers drain the campaign queue, so the count of pull-worker shards
# tracks the live fleet, not the endpoint count. ~3 per worker keeps every worker
# busy without flooding the queue with near-idle rows.
DYNAMIC_PULL_WORKERS_PER_WORKER = _env_int("SHAKERSCAN_COVERAGE_PULL_WORKERS_PER_WORKER", 3)
COVERAGE_MAX_DYNAMIC_BATCHES = _env_int("SHAKERSCAN_COVERAGE_MAX_DYNAMIC_BATCHES", COVERAGE_MAX_TOTAL_SHARDS)

# BOLA/IDOR currently runs in Phase 4. Dynamic coverage shards usually disable
# Phase 4 to keep SQLi/XSS lanes lean, but dedicated BOLA lanes need a bounded
# window or they never execute the detector.
BOLA_DYNAMIC_PHASE4_SECONDS = _env_int("SHAKERSCAN_BOLA_DYNAMIC_PHASE4_SECONDS", 360)

# Per-shard active-endpoint ceiling (mirrors SCAN_BUDGET_CEILINGS["active_max_endpoints"]
# in scanner/constants.py). Used only to warn when capped slices grow past it.
ACTIVE_ENDPOINTS_CEILING = 10000

# ``family`` strategy can express a broad shard plus the runnable focused active
# families currently backed by scanner flags.
FAMILY_FOCUSED_SPECS = check_registry.default_parallel_focus_families()
FAMILY_SHARD_LABELS = ("broad",) + tuple(spec.name for spec in FAMILY_FOCUSED_SPECS)


def _requested_focused_family(parent_options: dict[str, Any]) -> str | None:
    """Return the one family selected by canonical policy, if it is focused."""
    policy = _canonical_scan_policy(parent_options)
    included = [
        check_registry.normalize_check_family(item, allow_all=True)
        for item in policy.get("include_families") or ()
    ]
    included = [item for item in included if item and item != "all"]
    return included[0] if len(set(included)) == 1 else None


def _coverage_family_lanes(parent_options: dict[str, Any]) -> list[tuple[str, str, dict[str, Any]]]:
    """Family lanes for coverage_family planning.

    Default coverage_family is intentionally conservative: broad + low/medium
    risk injection lanes. If the scan has already passed API policy for an
    explicit focused family such as BOLA/Auth, keep the fan-out to that family
    only so unrelated lanes cannot consume budget or overwrite focused report
    context.
    """
    requested = _requested_focused_family(parent_options)
    if requested and requested != "all":
        spec = check_registry.get_check_family(requested)
        if spec and spec.runnable and spec.scanner_options:
            return [(spec.name, spec.name, {})]
    lanes: list[tuple[str, str, dict[str, Any]]] = [("broad", "all", {})]
    lanes.extend((spec.name, spec.name, {}) for spec in FAMILY_FOCUSED_SPECS)

    # D5 (hunter union): the broad/sqli/xss lanes above intentionally exclude the
    # high-risk, credential-gated authz families. But when the operator HAS
    # supplied the required preconditions (primary creds, a second principal,
    # exploit_depth), add those focused lanes so a single coverage_family run
    # also unions BOLA/Auth findings — instead of forcing a separate focused scan.
    # This stays fail-closed: no precondition, no lane (never auto-run on a bare
    # target).
    opts = parent_options or {}
    existing = {lane[1] for lane in lanes}
    has_primary = check_registry.has_primary_auth_context(opts)
    has_second = check_registry.has_second_user_auth_context(opts)
    if "bola" not in existing and bool(opts.get("exploit_depth")) and has_primary and has_second:
        bspec = check_registry.get_check_family("bola")
        if bspec and bspec.runnable and bspec.scanner_options:
            lanes.append(("bola", "bola", {"exploit_depth": True}))
    if "auth" not in existing and has_primary:
        aspec = check_registry.get_check_family("auth")
        if aspec and aspec.runnable and aspec.scanner_options:
            lanes.append(("auth", "auth", {}))
    return lanes


def _canonical_scan_policy(parent_options: Mapping[str, Any]) -> dict[str, Any]:
    """Load immutable parallel authority without interpreting compatibility fields."""
    execution_plan = parent_options.get("scan_execution_plan")
    if isinstance(execution_plan, Mapping):
        policy = execution_plan.get("policy")
        if isinstance(policy, Mapping):
            return dict(policy)
    policy = parent_options.get("scan_policy")
    if isinstance(policy, Mapping):
        return dict(policy)
    raise ValueError("parallel planning requires a canonical Scan policy snapshot")


def _active_testing(parent_options: Mapping[str, Any]) -> bool:
    value = _canonical_scan_policy(parent_options).get("active_testing")
    if not isinstance(value, bool):
        raise ValueError("canonical Scan policy active_testing must be boolean")
    return value


def resolve_auto_strategy(
    parent_options: dict[str, Any],
    strategy: str | None,
) -> str:
    """Resolve the user-facing ``auto`` strategy for the async plan worker.

    The plan worker can run the discover-once recon required by coverage
    sharding, so auto active scans should use coverage rather than family
    sharding. This keeps family available as an explicit depth/specialization
    mode without making it the default for large targets.
    """
    requested = (strategy or "auto").strip().lower()
    if requested not in VALID_STRATEGIES:
        requested = "auto"
    if requested != "auto":
        return requested
    endpoints = _normalize_endpoint_list((parent_options or {}).get("custom_endpoints"))
    if len(endpoints) >= 2:
        return "scope"
    if _active_testing(parent_options):
        return "coverage"
    return "family"


@dataclass
class ShardSpec:
    """One unit of fan-out work: a focused child scan."""

    index: int
    label: str
    options: dict[str, Any]


@dataclass
class ParallelPlan:
    """Result of planning. ``shards`` may be length 1 (caller should then fall
    back to a normal standalone scan rather than orchestrating)."""

    strategy: str
    shards: list[ShardSpec] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def shard_count(self) -> int:
        return len(self.shards)

    @property
    def is_parallel(self) -> bool:
        return len(self.shards) >= 2


def _base_child_options(parent_options: dict[str, Any]) -> dict[str, Any]:
    """Copy parent options minus the orchestration keys."""
    child = copy.deepcopy(parent_options or {})
    for key in PARALLEL_OPTION_KEYS:
        child.pop(key, None)
    _sync_resolved_budget(child)
    return child


def _merge_custom_budget(options: dict[str, Any], overrides: dict[str, Any]) -> None:
    """Merge ``overrides`` into ``options['custom_budget']`` in place."""
    budget = dict(options.get("custom_budget") or {})
    budget.update(overrides)
    options["custom_budget"] = budget
    _sync_resolved_budget(options)


def _merge_custom_budget_defaults(options: dict[str, Any], defaults: dict[str, Any]) -> None:
    """Set per-shard budget defaults without overwriting explicit caller caps."""
    budget = dict(options.get("custom_budget") or {})
    for key, value in defaults.items():
        if budget.get(key) is None:
            budget[key] = value
    options["custom_budget"] = budget
    _sync_resolved_budget(options)


def _sync_resolved_budget(options: dict[str, Any]) -> None:
    """Keep child scan metadata aligned with the worker's effective budget.

    Child shards execute from ``custom_budget`` CLI flags. Parent options often
    already contain a resolved parent budget, so copying the dict into a shard
    without recomputing it makes API/UI consumers think every shard still has
    the full parent crawl/Nuclei budget.
    """
    custom_budget = options.get("custom_budget")
    if custom_budget is None:
        custom_budget = {}
    if not isinstance(custom_budget, dict):
        raise ValueError("parallel child custom budget must be an object")
    resolved = options.get("resolved_budget")
    if not isinstance(resolved, dict):
        canonical = options.get("resolved_scan_budget")
        if not isinstance(canonical, dict):
            raise ValueError("parallel child budget requires a canonical budget snapshot")
        resolved = {
            "request_max": canonical.get("max_http_requests"),
            "max_urls": canonical.get("max_endpoints"),
            "browser_max_pages": canonical.get("max_browser_actions"),
            "phase4_max_seconds": canonical.get("max_tool_wall_seconds"),
            "active_max_endpoints": canonical.get("max_endpoints"),
            "active_max_seconds": canonical.get("max_tool_wall_seconds"),
        }
    resolved = dict(resolved)
    resolved.update(custom_budget)
    resolved["budget_profile"] = options.get("budget_profile")
    resolved["budget_source"] = "canonical_parallel_partition"
    options["resolved_budget"] = resolved


def _coerce_shard_request(requested_shards: Any, worker_count: int) -> int:
    """Resolve the requested shard count to a concrete integer.

    ``"auto"``/None scales to the available worker fleet (so fan-out matches
    capacity), bounded to a sensible default range.
    """
    if isinstance(requested_shards, bool):  # bool is an int subclass; reject it
        requested_shards = None
    if isinstance(requested_shards, int) and requested_shards > 0:
        return min(requested_shards, MAX_SHARDS)
    if isinstance(requested_shards, str) and requested_shards.strip().isdigit():
        return min(max(1, int(requested_shards.strip())), MAX_SHARDS)
    # auto: scale to the available worker fleet so fan-out matches capacity,
    # bounded by MAX_SHARDS. Falls back to 3 when the fleet size is unknown.
    auto = max(2, min(MAX_SHARDS, int(worker_count or 0) or 3))
    return auto


def _partition_round_robin(items: list[Any], n: int) -> list[list[Any]]:
    """Split ``items`` into ``n`` round-robin buckets (balanced sizes)."""
    buckets: list[list[Any]] = [[] for _ in range(n)]
    for i, item in enumerate(items):
        buckets[i % n].append(item)
    return [b for b in buckets if b]


def _normalize_endpoint_list(endpoints: Any) -> list[str]:
    """Return non-empty, de-duplicated endpoint strings preserving order."""
    if not isinstance(endpoints, list):
        return []

    normalized: list[str] = []
    seen: set[str] = set()
    for endpoint in endpoints:
        if not isinstance(endpoint, str):
            continue
        value = endpoint.strip()
        if not value or value in seen:
            continue
        seen.add(value)
        normalized.append(value)
    return normalized


def _endpoint_path(endpoint_spec: str) -> str:
    """Extract the path part from a custom endpoint string."""
    from urllib.parse import urlparse

    raw = endpoint_spec.strip()
    parts = raw.split(None, 2)
    if len(parts) >= 2 and parts[0].upper() in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
        raw = parts[1]
    if "://" not in raw:
        raw = "http://x" + (raw if raw.startswith("/") else "/" + raw)
    try:
        return urlparse(raw).path or "/"
    except Exception:
        return "/"


# Auth-context option keys. Their presence marks a shard as "heavy": authenticated
# scans pay login/token-refresh/second-principal overhead on top of active testing.
def _options_have_auth(options: dict[str, Any]) -> bool:
    """True when the scan carries any authentication context."""
    return (
        any(options.get(key) for key in (*_PRIMARY_AUTH_KEYS, *_SECONDARY_AUTH_KEYS))
        or bool(_managed_auth_refs(options))
    )


# A path segment that identifies a specific resource instance (numeric id, UUID,
# long hex/opaque token, ``{template}`` or ``:param``). Everything before the first
# such segment is the static "resource family" prefix.
_ID_SEGMENT_RE = re.compile(
    r"^(?:\d+"
    r"|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    r"|[0-9a-f]{16,}"
    r"|\{.*\}"
    r"|:.+)$",
    re.IGNORECASE,
)


def _route_family_key(path: str) -> tuple[str, ...]:
    """Return the static path prefix before the first id-like segment.

    A collection route (``/shop/orders``) and its item routes (``/shop/orders/1``)
    share a family key, as do ``/vehicle/vehicles`` and ``/vehicle/{id}/location``
    (compared prefix-wise). Endpoints in the same family MUST stay on one scope
    shard: cross-principal BOLA harvests resource ids from the producer's response
    and replays them as the second principal, so splitting a producer from its
    consumer across shards silently defeats the differential.
    """
    segments = [seg for seg in (path or "").strip("/").split("/") if seg]
    prefix: list[str] = []
    for seg in segments:
        if _ID_SEGMENT_RE.match(seg):
            break
        prefix.append(seg.lower())
    return tuple(prefix)


def _prefix_compatible(a: tuple[str, ...], b: tuple[str, ...]) -> bool:
    """True when one non-empty family key is a prefix of the other (same resource root)."""
    if not a or not b:
        return False
    short, long = (a, b) if len(a) <= len(b) else (b, a)
    return long[: len(short)] == short


def _partition_by_affinity(endpoints: list[str], n: int) -> list[list[str]]:
    """Round-robin endpoints across ``n`` buckets, keeping same-resource-family
    endpoints (a collection and its ``/{id}`` children) together on one bucket.

    Falls back to plain round-robin behaviour for endpoints with no shared family
    (each becomes its own singleton cluster), so independent endpoints still fan out.
    """
    if n <= 1:
        return [list(endpoints)] if endpoints else []
    clusters: list[dict[str, Any]] = []
    for endpoint in endpoints:
        key = _route_family_key(_endpoint_path(endpoint))
        placed = False
        for cluster in clusters:
            if _prefix_compatible(cluster["key"], key):
                cluster["eps"].append(endpoint)
                if len(key) < len(cluster["key"]):
                    cluster["key"] = key  # keep the most general (shortest) root
                placed = True
                break
        if not placed:
            clusters.append({"key": key, "eps": [endpoint]})
    # Largest clusters first so bucket sizes stay balanced.
    clusters.sort(key=lambda c: len(c["eps"]), reverse=True)
    buckets: list[list[str]] = [[] for _ in range(n)]
    for i, cluster in enumerate(clusters):
        buckets[i % n].extend(cluster["eps"])
    return [b for b in buckets if b]


def _is_static_asset_endpoint(endpoint_spec: str) -> bool:
    """Return true for static asset files that should not consume active budget."""
    path = _endpoint_path(endpoint_spec).lower()
    last_segment = path.rsplit("/", 1)[-1]
    return any(last_segment.endswith(ext) for ext in STATIC_ASSET_EXTENSIONS)


def finding_merge_key(finding: dict[str, Any]) -> str | None:
    """Canonical key for parent shard merge dedupe.

    Scanner fingerprints can include evidence details that differ slightly per
    shard for passive/global context findings. Parent merge needs a stable
    product-level key so the same target-wide finding does not appear once per
    shard.
    """
    if not isinstance(finding, dict):
        return None
    # Prefer the templated, id/payload-insensitive identity so a templated BOLA
    # route or per-payload SQLi collapses to ONE finding in the parent report,
    # consistent with the DB fingerprint (docs proposed-next-steps §5). Falls
    # through to the title/url key for non-endpoint (passive/global) findings.
    try:
        from findings import templated_finding_identity
        tid = templated_finding_identity(finding)
    except Exception:
        tid = None
    if tid:
        return "t|" + tid
    tool = str(finding.get("tool") or finding.get("type") or "").strip().lower()
    title = str(finding.get("title") or finding.get("name") or "").strip().lower()
    severity = str(finding.get("severity") or "").strip().lower()
    if not tool and not title:
        return None
    url = str(finding.get("url") or "").strip().lower()
    parameter = str(
        finding.get("parameter")
        or finding.get("param")
        or finding.get("param_name")
        or ""
    ).strip().lower()
    cwe = str(finding.get("cwe") or "").strip().lower()
    return "|".join(["finding", tool, title, severity, url, parameter, cwe])


def _coverage_active_seconds(parent_options: dict[str, Any], endpoint_count: int) -> int:
    """Size per-shard active time so deep coverage shards can finish their slice.

    The active mix runs SQLi + XSS (+ NoSQL/SQLMap) per endpoint, which costs ~25-35s
    each in practice — the previous 8-15s/endpoint budget cut SQLi off after ~1/3 of an
    assigned slice (e.g. 18 of 50), so deep coverage was budget-starved. These match
    the observed per-endpoint cost so a shard actually finishes its assigned endpoints;
    ceilings keep a single shard bounded.
    """
    profile = str(parent_options.get("budget_profile") or "").strip().lower()
    if parent_options.get("exploit_depth") or parent_options.get("no_early_stop") or profile == "exhaustive":
        seconds_per_endpoint = 32
        ceiling = 5400
    elif profile == "thorough":
        seconds_per_endpoint = 28
        ceiling = 4200
    else:
        seconds_per_endpoint = 20
        ceiling = 3000
    return min(ceiling, max(300, seconds_per_endpoint * max(1, endpoint_count)))


def _coverage_runs_active_mix(parent_options: dict[str, Any]) -> bool:
    """Return true when a coverage shard will run both primary active families."""
    included = set(_canonical_scan_policy(parent_options).get("include_families") or ())
    if included and included.issubset({"sqli", "xss"}):
        return False
    return _active_testing(parent_options)


def _default_coverage_per_shard_cap(parent_options: dict[str, Any]) -> int:
    """Default endpoint batch size for coverage shards when caller did not tune it."""
    if _coverage_runs_active_mix(parent_options):
        if parent_options.get("exploit_depth") or str(parent_options.get("budget_profile") or "").lower() == "exhaustive":
            return max(1, COVERAGE_EXPLOIT_DEPTH_PER_SHARD_CAP)
        return max(1, COVERAGE_ACTIVE_MIX_PER_SHARD_CAP)
    return COVERAGE_PER_SHARD_CAP


def _coverage_child_options(parent_options: dict[str, Any], slice_eps: list[str]) -> dict[str, Any]:
    opts = _base_child_options(parent_options)
    opts["custom_endpoints"] = slice_eps
    opts["focused_endpoints_only"] = True
    opts["zero_rediscovery"] = True
    opts["no_early_stop"] = True
    cnt = max(1, len(slice_eps))
    # Endpoints are injected, so skip discovery work and run the full active
    # suite deeply over every endpoint in the assigned slice.
    _merge_custom_budget_defaults(
        opts,
        {
            "max_urls": max(200, min(1000, cnt + 50)),
            "browser_max_pages": 0,
            "browser_max_depth": 1,
            "discovery_depth": 1,
            "api_probe_limit": 0,
            "param_discovery_url_limit": 0,
            "param_discovery_max_params": 0,
            "nuclei_max_targets": 0,
            "phase4_max_seconds": 0,
            "active_max_endpoints": cnt,
            "active_max_seconds": _coverage_active_seconds(parent_options, cnt),
            "active_params_per_endpoint": 8,
            "smart_bola_max_endpoints": cnt,
        },
    )
    # These modules belong to the complete backbone. Parent caps describe the
    # logical assessment, not permission to repeat crawl, browser, Nuclei, or
    # phase-4 work in every endpoint slice.
    child_budget = dict(opts.get("custom_budget") or {})
    try:
        parent_request_max = max(1, int(child_budget.get("request_max") or 1))
    except (TypeError, ValueError):
        parent_request_max = 1
    endpoint_request_cap = max(cnt, 50 * cnt)
    try:
        requested_active_cap = max(0, int(child_budget.get("active_max_endpoints") or cnt))
    except (TypeError, ValueError):
        requested_active_cap = cnt
    _merge_custom_budget(
        opts,
        {
            "browser_max_pages": 0,
            "browser_max_depth": 1,
            "api_probe_limit": 0,
            "param_discovery_url_limit": 0,
            "param_discovery_max_params": 0,
            "nuclei_max_targets": 0,
            "phase4_max_seconds": 0,
            "active_max_endpoints": min(cnt, requested_active_cap),
            # A payload is bounded independently and never inherits the entire
            # parent's request ceiling.
            "request_max": min(parent_request_max, endpoint_request_cap),
        },
    )
    return opts


def _apply_exploit_depth(options: dict[str, Any]) -> None:
    """Raise exploitation caps + disable early stop so confirmed findings get
    driven to proof instead of being capped at a few per family."""
    options["no_early_stop"] = True
    _merge_custom_budget_defaults(options, dict(EXPLOIT_DEPTH_BUDGET))


def available_auth_states(options: dict[str, Any]) -> list[str]:
    """Auth identities the parent options can exercise: always anonymous, plus
    user1 (primary creds) and user2 (secondary creds) when present."""
    states = ["anonymous"]
    if any(options.get(k) for k in _PRIMARY_AUTH_KEYS) or _managed_auth_refs(options, "user1"):
        states.append("user1")
    if any(options.get(k) for k in _SECONDARY_AUTH_KEYS) or _managed_auth_refs(options, "user2"):
        states.append("user2")
    return states


def _apply_auth_state(options: dict[str, Any], state: str) -> dict[str, Any]:
    """Return a copy of options scoped to a single auth identity."""
    o = dict(options)
    managed_refs = _managed_auth_refs(options)
    if state == "anonymous":
        for k in (*_PRIMARY_AUTH_KEYS, *_SECONDARY_AUTH_KEYS):
            o.pop(k, None)
        o.pop(_MANAGED_AUTH_REFS_KEY, None)
    elif state == "user1":
        for k in _SECONDARY_AUTH_KEYS:
            o.pop(k, None)
        user1_refs = [item for item in managed_refs if item.get("auth_state") == "user1"]
        if user1_refs:
            o[_MANAGED_AUTH_REFS_KEY] = user1_refs
        else:
            o.pop(_MANAGED_AUTH_REFS_KEY, None)
    elif state == "user2":
        # Use ONLY the secondary identity. Never fall back to primary creds, or a
        # user2 shard given just user2_cookies would inherit user1's auth_header
        # and corrupt BOLA/IDOR results. Clear all primary creds first.
        for k in _PRIMARY_AUTH_KEYS:
            o.pop(k, None)
        if options.get("user2_header"):
            o["auth_header"] = options["user2_header"]
        if options.get("user2_cookies"):
            o["auth_cookies"] = options["user2_cookies"]
        for k in _SECONDARY_AUTH_KEYS:
            o.pop(k, None)
        remapped_refs = []
        for item in managed_refs:
            if item.get("auth_state") != "user2":
                continue
            remapped = dict(item)
            remapped["auth_state"] = "user1"
            remapped["option_key"] = "auth_header" if item.get("option_key") == "user2_header" else "auth_cookies"
            remapped_refs.append(remapped)
        if remapped_refs:
            o[_MANAGED_AUTH_REFS_KEY] = remapped_refs
        else:
            o.pop(_MANAGED_AUTH_REFS_KEY, None)
    o["auth_state"] = state
    return o


def _expand_auth_states(
    shards: list[ShardSpec],
    parent_options: dict[str, Any],
    notes: list[str],
    *,
    max_expanded_shards: int | None = None,
) -> list[ShardSpec]:
    """If auth-state sharding is requested and >1 identity is available, fan each
    base shard out per identity (anonymous/user1/user2).

    The caller controls the cap. When the expansion would exceed it, this
    function returns the original shards instead of truncating endpoint buckets;
    coverage planning should reduce base shard count before calling this.
    """
    if not parent_options.get("auth_state_shards"):
        return shards
    states = available_auth_states(parent_options)
    if len(states) < 2:
        notes.append("auth_state_shards requested but no credentials supplied; staying anonymous")
        return shards
    cap = max_expanded_shards if max_expanded_shards is not None else AUTH_STATE_MAX_SHARDS
    required = len(shards) * len(states)
    if required > cap:
        notes.append(
            f"auth-state expansion needs {required} shards, cap is {cap}; "
            "leaving base shards unexpanded to avoid dropping endpoint coverage"
        )
        return shards

    expanded: list[ShardSpec] = []
    for shard in shards:
        for state in states:
            opts = _apply_auth_state(shard.options, state)
            expanded.append(ShardSpec(index=len(expanded), label=f"{shard.label}:{state}", options=opts))
    for i, shard in enumerate(expanded):
        shard.index = i
    return expanded


def _finalize_shards(
    shards: list[ShardSpec],
    parent_options: dict[str, Any],
    notes: list[str],
    *,
    max_expanded_shards: int | None = None,
    global_checks_once: bool = False,
) -> list[ShardSpec]:
    """Apply cross-strategy shard transforms (exploit-depth, auth-state)."""
    if parent_options.get("exploit_depth"):
        for shard in shards:
            _apply_exploit_depth(shard.options)
    shards = _expand_auth_states(
        shards,
        parent_options,
        notes,
        max_expanded_shards=max_expanded_shards,
    )
    if global_checks_once:
        seen_auth_states: set[str] = set()
        for shard in shards:
            state = str(shard.options.get("auth_state") or "anonymous")
            if state in seen_auth_states:
                shard.options["skip_global_checks"] = True
            else:
                shard.options["skip_global_checks"] = False
                seen_auth_states.add(state)
    return shards


def _collect_endpoint_worklist(recon_result: Any) -> list[str]:
    """Extract the full (uncapped) testable endpoint worklist ("METHOD /path?query"
    strings) from a discover-once recon scan result. Endpoints that carry query
    params (the ones worth active injection testing) are ordered first. Defensive
    against the many discovery shapes the scanner emits."""
    from urllib.parse import urlparse

    rep = recon_result or {}

    harvested: list[str] = []
    seen: set[str] = set()

    def add_endpoint(endpoint: str) -> None:
        if not isinstance(endpoint, str):
            return
        value = endpoint.strip()
        if not value or value in seen:
            return
        if _is_static_asset_endpoint(value):
            return
        seen.add(value)
        harvested.append(value)

    # Preferred first source: the scanner's emitted active worklist. It carries
    # method/body shape and should keep priority, but it can be narrower than the
    # discovered API surface because active endpoint selection is intentionally
    # budgeted. Merge discovery below so coverage/family campaigns do not drop
    # read-only resource producers such as crAPI's /workshop/api/shop/orders/all.
    worklist = ((rep.get("active_checks") or {}).get("active_worklist"))
    if isinstance(worklist, list) and worklist:
        full = _normalize_endpoint_list([w for w in worklist if isinstance(w, str)])
        for endpoint in full:
            add_endpoint(endpoint)

    # `discovery` is a TOP-LEVEL report section (report['result'] is only the
    # grade block). Fall back to the nested location defensively.
    disc = rep.get("discovery")
    if not isinstance(disc, dict):
        disc = ((rep.get("result") or {}).get("discovery")) or {}
    with_params: list[str] = []
    without_params: list[str] = []
    discovery_seen: set[str] = set()

    def add(method: Any, url: Any) -> None:
        if not url or not isinstance(url, str):
            return
        raw = url.strip()
        if not raw:
            return
        try:
            if "://" in raw:
                pu = urlparse(raw)
            else:
                pu = urlparse("http://x" + (raw if raw.startswith("/") else "/" + raw))
        except Exception:
            return
        path = pu.path or "/"
        # Preserve SPA hash-route fragments (#/search?q=, #!/path). urlparse puts the
        # route in `fragment`, so a path-only key collapses EVERY client route to "/"
        # and the coverage worklist never carries them — the XSS lane then has no
        # hash routes to prove (the cause of DOM XSS missing on coverage scans).
        frag = (pu.fragment or "").strip()
        is_spa_route = frag.startswith("/") or frag.startswith("!/")
        if is_spa_route:
            key = f"{(method or 'GET').upper()} {path}#{frag}"
            injectable = "?" in frag
        else:
            key = f"{(method or 'GET').upper()} {path}?{pu.query}" if pu.query else f"{(method or 'GET').upper()} {path}"
            injectable = bool(pu.query)
        if key in discovery_seen or key in seen:
            return
        if _is_static_asset_endpoint(key):
            return
        discovery_seen.add(key)
        (with_params if injectable else without_params).append(key)

    def add_list(items: Any, default_method: str = "GET") -> None:
        for e in items or []:
            if isinstance(e, str):
                add(default_method, e)
            elif isinstance(e, dict):
                add(e.get("method") or default_method, e.get("url") or e.get("path"))

    add_list(disc.get("browser_api_endpoints"))
    har = disc.get("har_discovery") or {}
    if isinstance(har, dict):
        add_list(har.get("endpoints"))
    jb = disc.get("js_bundle_analysis") or {}
    if isinstance(jb, dict):
        add_list(jb.get("api_endpoints"))
        add_list(jb.get("routes"))
        add_list(jb.get("internal_urls"))
    add_list(disc.get("katana_sample"))
    # Browser-crawled pages carry the SPA hash routes (#/search?q=) that the XSS lane
    # needs to browser-prove DOM XSS. add() preserves their fragments (see above) and
    # drops static assets, so feeding the crawl sample here is the link that gets DOM
    # XSS onto the coverage worklist (was missing -> no XSS on coverage scans).
    bcrawl = disc.get("browser_crawl") or {}
    if isinstance(bcrawl, dict):
        add_list(bcrawl.get("sample_pages"))
        add_list(bcrawl.get("sampled_urls"))
    sm = disc.get("smart_discovery") or {}
    if isinstance(sm, dict):
        for k in ("api_endpoints_sample", "probed_endpoints_sample",
                  "all_urls_sample", "recursive_paths_sample"):
            add_list(sm.get(k))

    for endpoint in with_params + without_params:
        add_endpoint(endpoint)

    return harvested


def harvest_endpoints_with_meta(
    recon_result: Any, *, max_endpoints: int = COVERAGE_WORKLIST_MAX
) -> tuple[list[str], dict[str, Any]]:
    """Like :func:`harvest_endpoints` but also returns truncation metadata so the
    worklist cap is never silent: ``raw_discovered`` (pre-cap), ``returned``,
    ``cap``, and ``truncated``. When ``truncated`` is True, endpoints beyond the cap
    were discovered but will NOT be tested — callers must surface that rather than
    let the capped count masquerade as full coverage."""
    harvested = _collect_endpoint_worklist(recon_result)
    raw = len(harvested)
    capped = harvested[: max_endpoints] if max_endpoints and raw > max_endpoints else harvested
    return capped, {
        "raw_discovered": raw,
        "returned": len(capped),
        "cap": int(max_endpoints) if max_endpoints else None,
        "truncated": bool(max_endpoints) and raw > int(max_endpoints),
    }


def harvest_endpoints(recon_result: Any, *, max_endpoints: int = COVERAGE_WORKLIST_MAX) -> list[str]:
    """Capped testable endpoint worklist (see :func:`harvest_endpoints_with_meta`
    for the truncation-aware variant)."""
    return harvest_endpoints_with_meta(recon_result, max_endpoints=max_endpoints)[0]


def plan_coverage_shards(
    parent_options: dict[str, Any],
    endpoints: Any,
    *,
    per_shard_cap: int | None = None,
    max_shards: int | None = None,
    notes: list[str] | None = None,
) -> "ParallelPlan":
    """Partition a discovered endpoint worklist across N=ceil(len/cap) shards.

    The plan handler harvests ``endpoints`` from a single discover-once recon
    pass; child shards then run the full active suite over only their assigned
    slice in zero-rediscovery mode.
    """
    notes = notes if notes is not None else []
    if max_shards is None:
        try:
            max_shards = int(parent_options.get("coverage_max_shards") or COVERAGE_MAX_SHARDS)
        except (TypeError, ValueError):
            max_shards = COVERAGE_MAX_SHARDS
    max_shards = max(2, min(COVERAGE_MAX_SHARDS, int(max_shards)))

    # Honor an explicit `shards` request as a HARD upper bound on the coverage
    # fan-out. Least-surprise: a user capping shards (e.g. to avoid DoSing a
    # small single-process target) must not be silently overridden by
    # auto-sizing. "auto"/absent -> auto-size as before. Endpoints are preserved
    # by using larger per-shard slices (handled below).
    _req = parent_options.get("shards")
    if isinstance(_req, bool):
        _req = None
    _req_n = None
    if isinstance(_req, int) and _req > 0:
        _req_n = _req
    elif isinstance(_req, str) and _req.strip().isdigit():
        _req_n = int(_req.strip())
    if _req_n:
        capped = max(2, min(max_shards, _req_n))
        if capped < max_shards:
            notes.append(
                f"coverage: capping fan-out to requested {_req_n} shard(s) "
                f"(auto-size would allow up to {max_shards}); per-shard slices grow accordingly"
            )
        max_shards = capped

    auth_state_count = 1
    if parent_options.get("auth_state_shards"):
        auth_state_count = max(1, len(available_auth_states(parent_options)))
    expanded_cap = COVERAGE_MAX_TOTAL_SHARDS
    if auth_state_count > 1:
        max_base_for_auth = max(1, expanded_cap // auth_state_count)
        if max_shards > max_base_for_auth:
            notes.append(
                f"coverage max shards reduced from {max_shards} to {max_base_for_auth} "
                f"to preserve all endpoints across {auth_state_count} auth states"
            )
            max_shards = max_base_for_auth

    # Tunable per-shard endpoint cap: smaller cap -> more (smaller) shards.
    if per_shard_cap is None:
        try:
            per_shard_cap = int(parent_options.get("coverage_per_shard_cap") or _default_coverage_per_shard_cap(parent_options))
        except (TypeError, ValueError):
            per_shard_cap = _default_coverage_per_shard_cap(parent_options)
    per_shard_cap = max(1, per_shard_cap)
    eps = _normalize_endpoint_list(endpoints)

    if len(eps) < 2:
        notes.append(f"coverage: only {len(eps)} endpoints to partition; single shard")
        opts = _coverage_child_options(parent_options, eps) if eps else _base_child_options(parent_options)
        shards = _finalize_shards(
            [ShardSpec(0, "coverage[0]", opts)],
            parent_options,
            notes,
            max_expanded_shards=expanded_cap,
            global_checks_once=True,
        )
        if eps:
            notes.append("coverage: zero-rediscovery shards skip crawl, parameter discovery, and nuclei")
        return ParallelPlan(strategy="coverage", shards=shards, notes=notes)

    import math
    n = max(1, min(max_shards, math.ceil(len(eps) / max(1, per_shard_cap))))
    buckets = _partition_round_robin(eps, n)
    if len(eps) > len(buckets) * per_shard_cap:
        notes.append(
            f"coverage: {len(eps)} endpoints exceed {len(buckets)} shards x {per_shard_cap} cap; "
            "using larger per-shard slices to preserve endpoint coverage"
        )
    biggest = max((len(b) for b in buckets), default=0)
    if biggest > ACTIVE_ENDPOINTS_CEILING:
        notes.append(
            f"coverage: largest shard slice ({biggest}) exceeds the active_max_endpoints "
            f"ceiling ({ACTIVE_ENDPOINTS_CEILING}); raise coverage_max_shards or lower "
            "coverage_per_shard_cap to keep every endpoint actively tested"
        )
    shards: list[ShardSpec] = []
    for i, slice_eps in enumerate(buckets):
        opts = _coverage_child_options(parent_options, slice_eps)
        shards.append(ShardSpec(index=i, label=f"coverage[{i}]", options=opts))
    shards = _finalize_shards(
        shards,
        parent_options,
        notes,
        max_expanded_shards=expanded_cap,
        global_checks_once=True,
    )
    notes.append("coverage: zero-rediscovery shards skip crawl, parameter discovery, and nuclei")
    return ParallelPlan(strategy="coverage", shards=shards, notes=notes)


def plan_coverage_family_shards(
    parent_options: dict[str, Any],
    endpoints: Any,
    *,
    per_shard_cap: int | None = None,
    max_shards: int | None = None,
    notes: list[str] | None = None,
) -> "ParallelPlan":
    """Partition endpoints, then multiply each bucket by broad/focused lanes.

    This stays on static slices for now. The ASM attempt ledger is currently
    endpoint-scoped, not endpoint+family-scoped, so dynamic family workers would
    mark an endpoint terminal after only one family pass.
    """
    notes = notes if notes is not None else []
    if max_shards is None:
        try:
            max_shards = int(parent_options.get("coverage_max_shards") or COVERAGE_MAX_SHARDS)
        except (TypeError, ValueError):
            max_shards = COVERAGE_MAX_SHARDS
    max_total_shards = max(1, min(COVERAGE_MAX_TOTAL_SHARDS, int(max_shards)))

    _req = parent_options.get("shards")
    if isinstance(_req, bool):
        _req = None
    _req_n = None
    if isinstance(_req, int) and _req > 0:
        _req_n = _req
    elif isinstance(_req, str) and _req.strip().isdigit():
        _req_n = int(_req.strip())
    if _req_n:
        capped = max(1, min(max_total_shards, _req_n))
        if capped < max_total_shards:
            notes.append(f"coverage_family: capping total fan-out to requested {_req_n} shard(s)")
        max_total_shards = capped

    if per_shard_cap is None:
        try:
            per_shard_cap = int(parent_options.get("coverage_per_shard_cap") or _default_coverage_per_shard_cap(parent_options))
        except (TypeError, ValueError):
            per_shard_cap = _default_coverage_per_shard_cap(parent_options)
    per_shard_cap = max(1, int(per_shard_cap))
    eps = _normalize_endpoint_list(endpoints)
    if not eps:
        notes.append("coverage_family requested but no endpoints were harvested")
        return ParallelPlan(strategy="coverage_family", shards=[], notes=notes)

    lanes = _coverage_family_lanes(parent_options)
    if max_total_shards < len(lanes):
        selected_lane_count = max(1, max_total_shards)
        dropped = [name for name, _family, _opts in lanes[selected_lane_count:]]
        notes.append(
            f"coverage_family: shard cap leaves {selected_lane_count}/{len(lanes)} lane(s); "
            f"dropped {', '.join(dropped)}"
        )
        lanes = lanes[:selected_lane_count]

    import math

    max_endpoint_buckets = max(1, max_total_shards // max(1, len(lanes)))
    desired_buckets = max(1, math.ceil(len(eps) / per_shard_cap))
    bucket_count = max(1, min(max_endpoint_buckets, desired_buckets))
    buckets = _partition_round_robin(eps, bucket_count)
    if len(eps) > len(buckets) * per_shard_cap:
        notes.append(
            f"coverage_family: {len(eps)} endpoints exceed {len(buckets)} bucket(s) x "
            f"{per_shard_cap} cap; slices grow to preserve endpoint coverage"
        )

    shards: list[ShardSpec] = []
    for bucket_index, slice_eps in enumerate(buckets):
        for lane_name, attempt_family, lane_options in lanes:
            opts = _coverage_child_options(parent_options, slice_eps)
            opts["coverage_attempt_family"] = attempt_family
            opts["coverage_family_aware"] = True
            if lane_options:
                opts.update(lane_options)
                opts["thorough_params"] = True
                if (opts.get("budget_profile") or "balanced") in ("fast", "balanced"):
                    opts["budget_profile"] = "thorough"
            if attempt_family == "bola":
                # BOLA proof is implemented in phase 4. The generic endpoint
                # child disables phase 4, so explicitly restore the bounded
                # proof window for this authorized, credential-gated lane.
                _merge_custom_budget(
                    opts, {"phase4_max_seconds": BOLA_DYNAMIC_PHASE4_SECONDS}
                )
            shards.append(
                ShardSpec(
                    index=len(shards),
                    label=f"coverage[{bucket_index}]:{lane_name}",
                    options=opts,
                )
            )

    shards = _finalize_shards(
        shards,
        parent_options,
        notes,
        max_expanded_shards=COVERAGE_MAX_TOTAL_SHARDS,
        global_checks_once=True,
    )
    notes.append(
        "coverage_family: self-contained endpoint buckets multiplied by broad/focused family lanes"
    )
    notes.append("coverage_family: zero-rediscovery shards skip crawl, parameter discovery, and nuclei")
    return ParallelPlan(strategy="coverage_family", shards=shards, notes=notes)


def coverage_allocation_mode(parent_options: dict[str, Any]) -> str:
    """Resolve Full Coverage allocation mode.

    ``static`` creates self-contained endpoint slices that run identically on
    local and outbound-only broker workers. Legacy ``dynamic`` requests remain
    recognizable so the planner can explain their compatibility conversion.
    """
    raw = str(parent_options.get("coverage_allocation") or "").strip().lower()
    if not raw and parent_options.get("dynamic_coverage_allocation") is not None:
        raw = "dynamic" if parent_options.get("dynamic_coverage_allocation") else "static"
    if not raw:
        raw = str(
            os.environ.get("COVERAGE_ALLOCATION_DEFAULT")
            or os.environ.get("FULL_COVERAGE_ALLOCATION_DEFAULT")
            or "static"
        ).strip().lower()
    if raw in {"dynamic", "pull", "allocator", "campaign"}:
        return "dynamic"
    return "static"


def with_coverage_backbone(plan: ParallelPlan, parent_options: dict[str, Any]) -> ParallelPlan:
    """Add one capability-preserving Smart/global shard to endpoint coverage.

    Endpoint shards deliberately use zero rediscovery and skip browser/global
    checks. The backbone runs the original scan contract concurrently, so Full
    Coverage adds endpoint breadth without silently removing Smart detections.
    """
    backbone_options = _base_child_options(parent_options)
    for key in (
        "custom_endpoints",
        "coverage_dynamic_worker",
        "coverage_dynamic_campaign_only",
        "coverage_attempt_family",
        "asm_check_family",
        "focused_endpoints_only",
        "zero_rediscovery",
        "skip_global_checks",
    ):
        backbone_options.pop(key, None)
    backbone_options["parallel_backbone"] = True
    backbone_options["parallel_stage"] = "global_backbone"

    shards = [ShardSpec(index=0, label="global-backbone", options=backbone_options)]
    for shard in plan.shards:
        options = dict(shard.options)
        options["skip_global_checks"] = True
        options["parallel_stage"] = "endpoint_coverage"
        shards.append(
            ShardSpec(index=len(shards), label=shard.label, options=options)
        )
    notes = list(plan.notes)
    notes.append(
        "coverage: global browser/posture/Smart backbone runs concurrently with "
        f"{len(plan.shards)} endpoint shard(s)"
    )
    return ParallelPlan(strategy=plan.strategy, shards=shards, notes=notes)


def _coverage_dynamic_batch_size(parent_options: dict[str, Any]) -> int:
    raw = (
        parent_options.get("coverage_dynamic_batch_size")
        or parent_options.get("coverage_per_shard_cap")
        or _default_coverage_per_shard_cap(parent_options)
    )
    try:
        value = int(raw)
    except (TypeError, ValueError):
        value = _default_coverage_per_shard_cap(parent_options)
    return max(1, value)


def plan_dynamic_coverage_shards(
    parent_options: dict[str, Any],
    endpoint_count: int,
    *,
    auth_state_count: int = 1,
    auth_states: list[str] | None = None,
    notes: list[str] | None = None,
) -> ParallelPlan:
    """Plan pull-based Full Coverage workers over a campaign-scoped inventory.

    These children do not receive static endpoint slices. Each child job claims
    a small batch from ``target_endpoints`` when it starts, so faster workers can
    keep pulling the next eligible batch instead of waiting behind a large static
    shard.
    """
    notes = notes if notes is not None else []
    batch_size = _coverage_dynamic_batch_size(parent_options)
    states = list(auth_states or [])
    if not states:
        if parent_options.get("auth_state_shards"):
            states = available_auth_states(parent_options)
        else:
            states = [str(parent_options.get("auth_state") or "anonymous")]
    if not states:
        states = ["anonymous"]
    total = max(0, int(endpoint_count or 0)) * max(1, len(states), int(auth_state_count or 1))
    if total < 1:
        notes.append("coverage dynamic allocation requested but no endpoints were harvested")
        return ParallelPlan(strategy="coverage", shards=[], notes=notes)

    import math

    try:
        max_batches = int(parent_options.get("coverage_dynamic_max_batches") or COVERAGE_MAX_DYNAMIC_BATCHES)
    except (TypeError, ValueError):
        max_batches = COVERAGE_MAX_DYNAMIC_BATCHES
    max_batches = max(1, min(COVERAGE_MAX_DYNAMIC_BATCHES, max_batches))
    shard_count = max(1, min(max_batches, math.ceil(total / batch_size)))
    if shard_count * batch_size < total:
        notes.append(
            f"coverage dynamic allocation capped at {shard_count} batches x {batch_size}; "
            "raise coverage_dynamic_max_batches or lower coverage_dynamic_batch_size for full fan-out"
        )
    notes.append(
        f"coverage: dynamic campaign allocation with {shard_count} pull worker(s), "
        f"batch_size={batch_size}, eligible_auth_scoped_endpoints={total}"
    )

    shards: list[ShardSpec] = []
    # Run host-wide global/posture checks (CSP/headers/TLS/DNS/CORS/...) on
    # exactly one shard per auth state; the rest skip them so the merged parent
    # report isn't N copies of the same target-level finding. Mirrors the static
    # coverage planners' global_checks_once convention.
    global_checks_states: set[str] = set()
    for i in range(shard_count):
        state = states[i % len(states)]
        opts = _apply_auth_state(_base_child_options(parent_options), state)
        opts["coverage_allocation"] = "dynamic"
        opts["coverage_dynamic_worker"] = True
        opts["coverage_dynamic_batch_size"] = batch_size
        opts["coverage_dynamic_campaign_only"] = True
        opts["coverage_stale_days"] = 0
        opts["focused_endpoints_only"] = True
        opts["zero_rediscovery"] = True
        opts["skip_global_checks"] = state in global_checks_states
        global_checks_states.add(state)
        opts["no_early_stop"] = True
        _merge_custom_budget_defaults(
            opts,
            {
                "max_urls": 200,
                "browser_max_pages": 0,
                "browser_max_depth": 1,
                "discovery_depth": 1,
                "api_probe_limit": 0,
                "param_discovery_url_limit": 0,
                "param_discovery_max_params": 0,
                "nuclei_max_targets": 0,
                "phase4_max_seconds": 0,
                "active_max_endpoints": batch_size,
                "active_max_seconds": _coverage_active_seconds(parent_options, batch_size),
                "active_params_per_endpoint": 8,
                "smart_bola_max_endpoints": batch_size,
            },
        )
        shards.append(ShardSpec(index=i, label=f"coverage-dynamic[{i}]:{state}", options=opts))
    return ParallelPlan(strategy="coverage", shards=shards, notes=notes)


def plan_dynamic_coverage_family_shards(
    parent_options: dict[str, Any],
    endpoint_count: int,
    *,
    auth_state_count: int = 1,
    auth_states: list[str] | None = None,
    worker_count: int = 0,
    notes: list[str] | None = None,
) -> ParallelPlan:
    """Plan pull-based coverage workers for broad plus focused family lanes."""
    notes = notes if notes is not None else []
    batch_size = _coverage_dynamic_batch_size(parent_options)
    states = list(auth_states or [])
    if not states:
        if parent_options.get("auth_state_shards"):
            states = available_auth_states(parent_options)
        else:
            states = [str(parent_options.get("auth_state") or "anonymous")]
    if not states:
        states = ["anonymous"]
    auth_scoped_total = max(0, int(endpoint_count or 0)) * max(1, len(states), int(auth_state_count or 1))
    if auth_scoped_total < 1:
        notes.append("coverage_family dynamic allocation requested but no endpoints were harvested")
        return ParallelPlan(strategy="coverage_family", shards=[], notes=notes)

    family_lanes = _coverage_family_lanes(parent_options)
    lanes: list[tuple[str, str, str, dict[str, Any]]] = []
    for auth_state in states:
        for lane_name, attempt_family, lane_options in family_lanes:
            lanes.append((auth_state, lane_name, attempt_family, lane_options))
    try:
        max_batches = int(parent_options.get("coverage_dynamic_max_batches") or COVERAGE_MAX_DYNAMIC_BATCHES)
    except (TypeError, ValueError):
        max_batches = COVERAGE_MAX_DYNAMIC_BATCHES
    max_batches = max(1, min(COVERAGE_MAX_DYNAMIC_BATCHES, max_batches))
    if max_batches < len(lanes):
        selected_lane_count = max(1, max_batches)
        dropped = [f"{state}:{name}" for state, name, _family, _opts in lanes[selected_lane_count:]]
        notes.append(
            f"coverage_family dynamic: shard cap leaves {selected_lane_count}/{len(lanes)} lane(s); "
            f"dropped {', '.join(dropped)}"
        )
        lanes = lanes[:selected_lane_count]

    import math

    # Dynamic pull workers DRAIN the lane campaign (each repeatedly claims a batch
    # until the lane is exhausted), so the shard count is a concurrency knob, not a
    # coverage knob — sizing it off the endpoint count spawns 100+ near-idle queue
    # rows on a rich app (observed: ~130 shards for 3 workers). Size to the live
    # fleet instead: ~DYNAMIC_PULL_WORKERS_PER_WORKER pull workers per worker,
    # spread across lanes (>=1 per lane). Coverage is unaffected — fewer workers
    # just claim more batches each.
    if worker_count and worker_count > 0:
        total_pull = min(max_batches, max(len(lanes), worker_count * DYNAMIC_PULL_WORKERS_PER_WORKER))
        batches_per_lane = max(1, total_pull // len(lanes))
        notes.append(
            f"coverage_family dynamic: worker-aware sizing -> {batches_per_lane} pull worker(s)/lane "
            f"({worker_count} live worker(s) x {DYNAMIC_PULL_WORKERS_PER_WORKER})"
        )
    else:
        batches_per_lane = max(1, min(math.ceil(auth_scoped_total / batch_size), max_batches // len(lanes)))
    planned_attempts = batches_per_lane * len(lanes) * batch_size
    expected_attempts = auth_scoped_total * len(lanes)
    if planned_attempts < expected_attempts:
        notes.append(
            f"coverage_family dynamic allocation capped at {batches_per_lane} batch(es) x "
            f"{len(lanes)} lane(s) x {batch_size}; raise coverage_dynamic_max_batches "
            "or lower coverage_dynamic_batch_size for full fan-out"
        )
    notes.append(
        f"coverage_family: dynamic campaign allocation with {batches_per_lane * len(lanes)} "
        f"pull worker(s), batch_size={batch_size}, endpoint_family_attempts={expected_attempts}"
    )

    shards: list[ShardSpec] = []
    # Run host-wide global/posture checks on exactly one shard per auth state;
    # the rest skip them so the merged report isn't N copies of the same
    # target-level finding (mirrors the static planners' global_checks_once).
    global_checks_states: set[str] = set()
    for batch_index in range(batches_per_lane):
        for auth_state, lane_name, attempt_family, lane_options in lanes:
            opts = _apply_auth_state(_base_child_options(parent_options), auth_state)
            if auth_state == "user1" and attempt_family == "bola":
                # BOLA is a cross-principal proof. The shard executes as user1
                # but must retain the second identity so the scanner can replay
                # owner resources as the attacker. Other user1 lanes stay scoped
                # to one principal.
                for key in _SECONDARY_AUTH_KEYS:
                    if parent_options.get(key):
                        opts[key] = parent_options[key]
                bola_refs = _managed_auth_refs(parent_options, "user2")
                if bola_refs:
                    opts[_MANAGED_AUTH_REFS_KEY] = _managed_auth_refs(opts) + bola_refs
            opts["coverage_allocation"] = "dynamic"
            opts["coverage_dynamic_worker"] = True
            opts["coverage_dynamic_batch_size"] = batch_size
            opts["coverage_dynamic_campaign_only"] = True
            opts["coverage_stale_days"] = 0
            opts["coverage_attempt_family"] = attempt_family
            opts["coverage_family_aware"] = True
            opts["focused_endpoints_only"] = True
            opts["zero_rediscovery"] = True
            opts["skip_global_checks"] = auth_state in global_checks_states
            global_checks_states.add(auth_state)
            opts["no_early_stop"] = True
            if lane_options:
                opts.update(lane_options)
                opts["thorough_params"] = True
                if (opts.get("budget_profile") or "balanced") in ("fast", "balanced"):
                    opts["budget_profile"] = "thorough"
            _merge_custom_budget_defaults(
                opts,
                {
                    "max_urls": 200,
                    "browser_max_pages": 0,
                    "browser_max_depth": 1,
                    "discovery_depth": 1,
                    "api_probe_limit": 0,
                    "param_discovery_url_limit": 0,
                    "param_discovery_max_params": 0,
                    "nuclei_max_targets": 0,
                    "phase4_max_seconds": 0,
                    "active_max_endpoints": batch_size,
                    "active_max_seconds": _coverage_active_seconds(parent_options, batch_size),
                    "active_params_per_endpoint": 8,
                    "smart_bola_max_endpoints": batch_size,
                },
            )
            if attempt_family == "bola":
                _merge_custom_budget(opts, {"phase4_max_seconds": BOLA_DYNAMIC_PHASE4_SECONDS})
            shards.append(
                ShardSpec(
                    index=len(shards),
                    label=f"coverage-dynamic[{batch_index}]:{auth_state}:{lane_name}",
                    options=opts,
                )
            )
    return ParallelPlan(strategy="coverage_family", shards=shards, notes=notes)


def _plan_scope(
    parent_options: dict[str, Any],
    endpoints: list[str],
    requested: int,
    notes: list[str],
) -> list[ShardSpec]:
    # ``request_max`` is a parent-level traffic contract. Copying the resolved
    # value into every child multiplies the caller's allowance by shard count
    # and can also deadlock the scatter/gather workflow against the domain-wide
    # hourly cap. Resolve it once, then partition that exact allowance across
    # the disjoint endpoint buckets below.
    normalized_parent_options = copy.deepcopy(parent_options)
    _sync_resolved_budget(normalized_parent_options)
    resolved_parent_budget = normalized_parent_options.get("resolved_budget")
    if not isinstance(resolved_parent_budget, dict):
        raise ValueError("scope partitioning requires a canonical resolved budget")
    resolved_parent_budget = dict(resolved_parent_budget)
    custom_parent_budget = parent_options.get("custom_budget")
    if isinstance(custom_parent_budget, dict):
        resolved_parent_budget.update(custom_parent_budget)
    try:
        parent_request_max = max(1, int(resolved_parent_budget.get("request_max") or 1))
    except (TypeError, ValueError):
        parent_request_max = 1
    n = min(requested, len(endpoints), parent_request_max)
    if n < 2:
        reason = (
            f"parent request_max={parent_request_max} permits only one shard"
            if len(endpoints) >= 2 and parent_request_max < 2
            else f"scope strategy needs >=2 endpoints to fan out; got {len(endpoints)}"
        )
        notes.append(f"{reason} - falling back to a single shard")
    # Keep a resource collection and its ``/{id}`` children on the same shard so a
    # cross-principal BOLA differential can still harvest producer ids and replay
    # them as the second principal (plain round-robin would split them).
    buckets = _partition_by_affinity(list(endpoints), max(1, n))
    if len(buckets) < n:
        notes.append(f"scope shards reduced to {len(buckets)} (fewer endpoints than requested)")
    # Authenticated / exploit-depth scans do real work per shard (login, token
    # refresh, cross-principal replay, DBMS fingerprinting) and starve under the
    # raw-speed budget below.
    heavy = bool(parent_options.get("exploit_depth")) or _options_have_auth(parent_options)
    if heavy:
        notes.append(
            "scope shards carry auth/exploit_depth: raised per-shard wall-clock + active "
            "budget and kept resource-family endpoints together for cross-principal BOLA"
        )
    shards: list[ShardSpec] = []
    assigned_endpoint_count = 0
    total_endpoint_count = max(1, sum(len(bucket) for bucket in buckets))
    # Every child needs at least one request. Since n is already clamped to the
    # parent ceiling, reserve that minimum first and partition only the
    # remainder by endpoint weight. This keeps the exact sum <= request_max even
    # when affinity buckets are very uneven.
    distributable_request_budget = max(0, parent_request_max - len(buckets))
    for i, slice_eps in enumerate(buckets):
        opts = _base_child_options(parent_options)
        opts["custom_endpoints"] = slice_eps
        # Endpoints are explicit, so a deep site crawl per shard is wasted work.
        # Trim discovery and active breadth unless the caller provided stricter
        # custom caps. This is the raw speed path for known API endpoints.
        endpoint_count = max(1, len(slice_eps))
        request_start = (distributable_request_budget * assigned_endpoint_count) // total_endpoint_count
        assigned_endpoint_count += len(slice_eps)
        request_end = (distributable_request_budget * assigned_endpoint_count) // total_endpoint_count
        shard_request_max = 1 + request_end - request_start
        budget_defaults = {
            "max_duration_minutes": max(5, min(10, 4 + (2 * endpoint_count))),
            "max_urls": 150,
            "browser_max_pages": 5,
            "browser_max_depth": 1,
            "param_discovery_url_limit": min(endpoint_count, 3),
            "param_discovery_max_params": 4,
            "nuclei_max_targets": 120,
            "phase4_max_seconds": 20,
            # Canonical full shards require 90 seconds of tool authority for
            # the fixed HTTP/TLS/probe/passive-template backbone before any
            # optional breadth is considered.
            "active_max_seconds": min(120, max(90, 30 * endpoint_count)),
            "active_max_endpoints": endpoint_count,
            "active_params_per_endpoint": 2,
            "smart_bola_max_endpoints": endpoint_count,
        }
        if heavy:
            # Raise only the time knobs; discovery stays lean because the endpoints
            # are explicit. Without this an authed BOLA shard trips the max-duration
            # reaper (observed: 3/4 crAPI BOLA shards killed at the 6-min cap).
            budget_defaults.update(
                {
                    "max_duration_minutes": max(20, min(45, 10 + (5 * endpoint_count))),
                    "phase4_max_seconds": min(600, max(180, 120 * endpoint_count)),
                    "active_max_seconds": min(1200, max(300, 180 * endpoint_count)),
                    "active_params_per_endpoint": 4,
                }
            )
        _merge_custom_budget_defaults(opts, budget_defaults)
        # Deliberately override a caller-supplied parent request_max: it is the
        # total logical-scan ceiling, not a per-child ceiling. Other explicit
        # custom caps remain per-shard and continue to win above.
        _merge_custom_budget(opts, {"request_max": shard_request_max})
        shards.append(ShardSpec(index=i, label=f"scope[{i}]", options=opts))
    notes.append(
        f"scope request budget partitioned across {len(shards)} shard(s) "
        f"without exceeding parent request_max={parent_request_max}"
    )
    return shards


def _plan_family(
    parent_options: dict[str, Any],
    requested: int,
    notes: list[str],
) -> list[ShardSpec]:
    if not _active_testing(parent_options):
        notes.append(
            "family strategy is only meaningful when active testing is enabled; "
            "this Scan is passive, so it will run one broad shard"
        )
        broad = _base_child_options(parent_options)
        return [ShardSpec(index=0, label="broad", options=broad)]

    # broad: full breadth at the parent budget (all active families).
    broad = _base_child_options(parent_options)

    broad["coverage_attempt_family"] = "all"
    ordered = [ShardSpec(index=0, label="broad", options=broad)]
    for i, spec in enumerate(FAMILY_FOCUSED_SPECS, start=1):
        opts = _base_child_options(parent_options)
        opts.update({
            "coverage_attempt_family": spec.name,
            "no_early_stop": True,
        })
        ordered.append(ShardSpec(index=i, label=spec.name, options=opts))

    n = min(requested, len(FAMILY_SHARD_LABELS))
    if requested > len(FAMILY_SHARD_LABELS):
        notes.append(
            f"family strategy caps at {len(FAMILY_SHARD_LABELS)} shards "
            f"(broad/sqli/xss); requested {requested}"
        )
    selected = ordered[:n]
    for i, shard in enumerate(selected):  # reindex contiguously
        shard.index = i
    return selected


def plan_shards(
    parent_options: dict[str, Any],
    *,
    requested_shards: Any = "auto",
    strategy: str = "auto",
    worker_count: int = 0,
) -> ParallelPlan:
    """Build a ParallelPlan from parent scan options.

    Args:
        parent_options: the parent scan's options dict (as submitted).
        requested_shards: int, numeric string, or "auto".
        strategy: "auto" | "scope" | "family" | "coverage".
        worker_count: current worker fleet size (used to auto-scale shards).
    """
    notes: list[str] = []
    strategy = (strategy or "auto").strip().lower()
    if strategy not in VALID_STRATEGIES:
        notes.append(f"unknown strategy '{strategy}', defaulting to auto")
        strategy = "auto"

    endpoints = _normalize_endpoint_list(parent_options.get("custom_endpoints"))

    resolved = strategy
    if strategy == "auto":
        resolved = "scope" if len(endpoints) >= 2 else "family"

    # Additive auth split: run one complete Scan per auth state (anonymous +
    # full-context authed) so authenticating ADDS coverage instead of replacing
    # the anonymous pass. Each shard is a COMPLETE scan (no family/scope
    # fragmentation of the global+browser checks that detection depends on), and
    # the full-context authed shard keeps user1+user2 together so cross-user BOLA
    # still runs. Degrades to a single standalone scan with no primary creds.
    #
    # Self-contained TWO-way split (NOT the shared _expand_auth_states, which does
    # an intentional per-identity cross-product for coverage's per-principal
    # endpoint coverage). A cross-product would strip user2 from the user1 shard
    # and leave no shard able to run BOLA.
    if resolved == "auth_split":
        base_opts = _base_child_options(parent_options)
        if not any(parent_options.get(k) for k in _PRIMARY_AUTH_KEYS):
            notes.append("auth_split requested but no primary credentials; running a single anonymous scan")
            if parent_options.get("exploit_depth"):
                _apply_exploit_depth(base_opts)
            return ParallelPlan(strategy="auth_split",
                                shards=[ShardSpec(0, "auth", base_opts)], notes=notes)
        authed = dict(base_opts)
        authed["auth_state"] = "user1"          # full-context: all creds intact
        anon = _apply_auth_state(base_opts, "anonymous")  # baseline: creds stripped
        shards = [ShardSpec(0, "auth:authed", authed), ShardSpec(1, "auth:anonymous", anon)]
        if parent_options.get("exploit_depth"):
            for s in shards:
                _apply_exploit_depth(s.options)
        notes.append("auth_split: anonymous baseline + full-context authed (BOLA preserved)")
        return ParallelPlan(strategy="auth_split", shards=shards, notes=notes)

    if resolved == "coverage":
        # coverage needs a harvested worklist that only the plan handler can
        # produce (discover-once recon). plan_shards is pure, so degrade safely.
        notes.append("coverage strategy requires the plan stage's recon pass; falling back to family")
        resolved = "family"

    requested = _coerce_shard_request(requested_shards, worker_count)

    if resolved == "scope":
        if len(endpoints) < 2:
            notes.append("no endpoint list to partition; switching to family strategy")
            resolved = "family"
        else:
            shards = _finalize_shards(_plan_scope(parent_options, endpoints, requested, notes),
                                      parent_options, notes)
            return ParallelPlan(strategy="scope", shards=shards, notes=notes)

    shards = _finalize_shards(
        _plan_family(
            parent_options,
            requested,
            notes,
        ),
        parent_options,
        notes,
    )
    return ParallelPlan(strategy="family", shards=shards, notes=notes)


# ---------------------------------------------------------------------------
# Orchestration helpers (Redis keys + merge reconciliation)
# ---------------------------------------------------------------------------

def shards_remaining_key(parent_id: str) -> str:
    return f"scan:{parent_id}:shards:remaining"


def merge_guard_key(parent_id: str) -> str:
    return f"scan:{parent_id}:merge:enqueued"


def discovery_continue_guard_key(parent_id: str) -> str:
    return f"scan:{parent_id}:discovery:continuation:enqueued"


def enqueue_continuation(client, queue, guard, payload, publish):
    """Pair the local continuation with its receipt, even if the publisher dies."""
    if callable(getattr(client, 'xreadgroup', None)):
        return bool(publish(client, queue, payload, receipt_key=guard))
    if not client.set(guard, '1', nx=True, ex=86400):
        return False
    try:
        publish(client, queue, payload)
    except Exception:
        client.delete(guard)
        raise
    return True


def merge_job(parent_id: str) -> dict[str, Any]:
    """Build the scan_merge job payload for a parent scan."""
    return {
        "type": MERGE_JOB_TYPE,
        "parent_scan_id": parent_id,
        # Merge owns durable DB/result aggregation and must never execute on
        # an outbound-only broker worker. The broker endpoint also repairs a
        # base-queue copy into this local-only route during rolling upgrades.
        "placement": {"node_scope": "local"},
        "attempt": 1,
        "plan_version": PLAN_VERSION,
    }


def aggregate_shard_coverage(strategy: str | None, shard_records: list[dict[str, Any]]) -> dict[str, Any]:
    """Build parent smart_coverage fields from shard reports.

    For scope/coverage strategies the assigned ``custom_endpoints`` are the
    authoritative split contract. Per-shard scanner coverage is useful context,
    but its ``discovered`` denominator is local to a child scan and can wildly
    overstate parent coverage when merged with ``max(discovered)``. Use the
    union of assigned endpoints for parent endpoint coverage and expose
    endpoint-auth attempts separately when auth-state shards repeat the same
    endpoint under multiple identities.
    """
    records = shard_records or []
    covs = [r.get("smart_coverage") for r in records if isinstance(r.get("smart_coverage"), dict) and r.get("smart_coverage")]
    if not records:
        return {}

    def _ep(c: dict[str, Any], key: str) -> int:
        try:
            return int(((c.get("endpoints") or {}).get(key)) or 0)
        except (TypeError, ValueError):
            return 0

    normalized_strategy = (strategy or "").strip().lower()
    disjoint_strategy = normalized_strategy in {"scope", "coverage", "coverage_family"}
    all_assigned: set[str] = set()
    completed_assigned: set[str] = set()
    assigned_attempts = 0
    completed_attempts = 0
    for record in records:
        options = record.get("options") if isinstance(record.get("options"), dict) else {}
        endpoints = _normalize_endpoint_list(options.get("custom_endpoints"))
        if not endpoints:
            continue
        all_assigned.update(endpoints)
        assigned_attempts += len(endpoints)
        if record.get("status") == "completed" and not record.get("partial"):
            completed_assigned.update(endpoints)
            completed_attempts += len(endpoints)

    endpoints_summary: dict[str, Any]
    if disjoint_strategy and all_assigned:
        discovered = len(all_assigned)
        tested = min(discovered, len(completed_assigned))
        endpoints_summary = {
            "discovered": discovered,
            "tested": tested,
            "coverage": round(tested / discovered, 3) if discovered else 0.0,
            "basis": "assigned_custom_endpoints",
        }
        if assigned_attempts != discovered:
            duplicate_prefix = "family_attempt" if normalized_strategy == "coverage_family" else "auth_attempt"
            endpoints_summary[f"{duplicate_prefix}s_assigned"] = assigned_attempts
            endpoints_summary[f"{duplicate_prefix}s_completed"] = completed_attempts
            endpoints_summary[f"{duplicate_prefix}_coverage"] = (
                round(completed_attempts / assigned_attempts, 3) if assigned_attempts else 0.0
            )
    elif covs:
        discovered = max((_ep(c, "discovered") for c in covs), default=0)
        if disjoint_strategy:
            tested = min(discovered or 10**9, sum(_ep(c, "tested") for c in covs))
        else:
            tested = max((_ep(c, "tested") for c in covs), default=0)
        endpoints_summary = {
            "discovered": discovered,
            "tested": tested,
            "coverage": round(tested / discovered, 3) if discovered else 0.0,
            "basis": "shard_smart_coverage",
        }
    else:
        return {}

    auth_state_values = {
        str(state)
        for c in covs
        for state in (c.get("auth_states_tested") or [])
        if state
    }
    for record in records:
        options = record.get("options") if isinstance(record.get("options"), dict) else {}
        state = options.get("auth_state")
        if record.get("status") == "completed" and not record.get("partial") and state:
            auth_state_values.add(str(state))
    auth_states = sorted(auth_state_values)
    sources = sorted({
        str(source)
        for c in covs
        for source in (c.get("discovery_sources") or [])
        if source
    })
    out: dict[str, Any] = {
        "endpoints": endpoints_summary,
        "aggregated_from_shards": len(records),
        "coverage_reports_from_shards": len(covs),
    }
    if auth_states:
        out["auth_states_tested"] = auth_states
    if sources:
        out["discovery_sources"] = sources
    return out


def enqueue_cancelled_parent_fold(redis_client, parent_id: str, queue_name: str) -> None:
    """Queue the merge job of a cancelled parent, which keeps what its shards kept.

    Unguarded: the merge job of a cancelled parent only rebuilds the parent's kept findings
    from its shards (idempotent), so a later shard's settlement may run it again.
    """
    payload = json.dumps(merge_job(parent_id))
    if callable(getattr(redis_client, "xadd", None)) and callable(
        getattr(redis_client, "xreadgroup", None)
    ):
        ensure_consumer_group(redis_client, queue_name)
        redis_client.xadd(stream_key(queue_name), {"payload": payload})
    else:
        redis_client.lpush(queue_name, payload)


async def reconcile_parallel_parent(conn, parent_id: str, redis_client, queue_name: str) -> bool:
    """Enqueue the merge job once all of a parent's shards are terminal.

    Safe to call repeatedly and from multiple processes: the actual enqueue is
    guarded by the live delivery receipt. Returns True iff
    this call enqueued the merge.
    """
    pid = uuid.UUID(parent_id)
    parent = await conn.fetchrow(
        "SELECT status, shard_count, options FROM scans WHERE id = $1", pid
    )
    if not parent:
        return False
    parent_status = str(parent.get("status") or "")
    if parent_status == "cancelled":
        try:
            redis_client.set(merge_guard_key(parent_id), "cancelled", nx=True, ex=86400)
        except Exception:
            pass
        return False
    parent_options = parent.get("options") or {}
    if isinstance(parent_options, str):
        try:
            parent_options = json.loads(parent_options)
        except (TypeError, ValueError, json.JSONDecodeError):
            parent_options = {}
    if not isinstance(parent_options, dict) or not parent_options.get(PARALLEL_FANOUT_COMPLETE_KEY):
        return False
    expected = int(
        parent_options.get(PARALLEL_EXPECTED_SHARDS_KEY)
        or parent.get("shard_count")
        or 0
    )
    if expected < 1:
        return False
    total = await conn.fetchval(
        "SELECT count(*) FROM scans WHERE parent_scan_id = $1 AND scan_role = 'shard'", pid
    )
    if int(total or 0) != expected:
        return False
    non_terminal = await conn.fetchval(
        """
        SELECT count(*) FROM scans
        WHERE parent_scan_id = $1 AND scan_role = 'shard'
          AND status NOT IN ('completed', 'failed', 'cancelled')
        """,
        pid,
    )
    if non_terminal:
        return False
    if callable(getattr(redis_client, "xreadgroup", None)):
        return bool(enqueue_job(redis_client, queue_name, merge_job(parent_id),
                                receipt_key=merge_guard_key(parent_id)))
    # Pre-Streams list compatibility.
    destination = queue_name
    enqueue_command = "redis.call('LPUSH', KEYS[2], ARGV[3])"
    enqueue_script = f"""
    local claimed = redis.call('SET', KEYS[1], ARGV[1], 'NX', 'EX', ARGV[2])
    if not claimed then
      return 0
    end
    {enqueue_command}
    return 1
    """
    enqueued = redis_client.eval(
        enqueue_script,
        2,
        merge_guard_key(parent_id),
        destination,
        "1",
        "86400",
        json.dumps(merge_job(parent_id)),
    )
    return bool(enqueued)
