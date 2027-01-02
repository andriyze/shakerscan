#!/usr/bin/env python3
"""
ShakerScan Worker - Open Source Edition
Redis-based job worker with PostgreSQL persistence.
"""

import asyncio
import copy
import functools
import hashlib
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
from contextlib import AsyncExitStack, asynccontextmanager
from contextvars import ContextVar
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Awaitable, Callable, Mapping, Sequence

import asyncpg
import redis

try:
    from release_identity import build_fingerprint as release_build_fingerprint
    from release_identity import published_scanner_version
except ModuleNotFoundError:
    from scanner.release_identity import build_fingerprint as release_build_fingerprint
    from scanner.release_identity import published_scanner_version

import deployment_policy
from request_guards import statement_timeout_pool_options, unbounded_statements
from scan import coverage_rollup
from retest_contract import (
    RETEST_STALE_REQUEUE_LIMIT,
    AI_ONLY_RETEST_TYPES,
    DEFAULT_REPLAY_PAYLOADS,
    SUPPORTED_RETEST_TYPES,
    VerificationPolicy,
    auth_context_to_headers,
    build_replay_commands,
    build_retest_job_payload,
    classify_retry,
    extract_auth_context,
    get_attempt_ladder,
    infer_retest_inputs,
    mark_candidate_inconclusive,
    normalize_retest_type,
    parse_json_field,
    retest_identity_refusal,
    retest_refusal_reason,
    path_segment_retest_result,
    retest_queue_binding_matches,
    stale_retest_should_requeue as _stale_retest_should_requeue,
    run_schema_migrations,
    settle_retest_subject_error,
    validate_retest_job_payload,
)
from runtime.json_fields import json_array_field, json_object_field, strip_null_bytes
from runtime import target_backoff, target_friction, target_pacing
from runtime.nuclei_index import ensure_nuclei_template_index
from runtime.heavy_slots import HeavyScannerSlot, HeavySlotUnavailable
from runtime.scanner_cancel import ThrottledCancelCheck, shared_client
from runtime.worker_startup import reject_admission_signer_material
from runtime.worker_projection import (
    AI_GATE_RUN_KINDS,
    runtime_destination_records as _runtime_destination_records,
    subprocess_parser_error_reason as _subprocess_parser_error_reason,
    truthy_module_output as _truthy_module_output,
)
import parallel_scan
import asm_inventory
import domain_rate
import target_resolution
import discovery_outcome
import family_proof
import agent_tools
import worker_queue_policy as worker_queue_policy_module
from capabilities.network import (
    CapabilityInputError,
    NetworkExecutionAdapter,
    network_capability_adapter,
)
from capabilities.browser_login_worker import prepare_hunt_browser_action, browser_worker_policy, build_hunt_browser_adapter, build_scan_browser_login_adapter
from capabilities.browser import BrowserCapabilityInputError, browser_capability_adapter
from hunt.fragment_xss_proof import hunt_browser_xss_proof_adapter as _hunt_browser_xss_proof_adapter
from hunt.browser_credentials import browser_session_headers
from capabilities.http import execute_bound_http_request
from capabilities.artifact import analyze_target_javascript, inspect_target_artifact
from capabilities.auth import (
    TargetBoundSessionCredential,
    establish_target_bound_http_session,
)
from capabilities.session_reuse import reuse_or_establish_session
from capabilities.authz import (
    authz_route_inventory_digest,
    verify_target_bound_object_authorization,
)
from capabilities.dns import inspect_dns_posture
from capabilities.inline import (
    ArtifactInspectionExecutionAdapter,
    AuthSessionExecutionAdapter,
    AuthzVerificationExecutionAdapter,
    DnsInspectionExecutionAdapter,
    HttpRequestExecutionAdapter,
    InfrastructureInspectionExecutionAdapter,
    TlsInspectionExecutionAdapter,
)
from capabilities.scanner import ScannerExecutionAdapter
from capabilities.scan import DeterministicScanExecutionAdapter
from capabilities.tls import inspect_tls_binding
from capabilities.replay import ReplayExecutionAdapter, worker_hunt_replay_budget
from hunt.service_binding import registered_hunt_locator
from scan.finding_secrets import scrub_findings, scrub_report_secrets
from scan.live_log import append_scan_log_lines
from hunt.verification_budget import record_budget_shortage
from capabilities.request_mutation import RequestMutationVerificationAdapter
from hunt.action_dispatcher import (
    HUNT_ACTION_DISPATCHER,
    HuntActionRequest,
    RegisteredHuntAdapterFactory,
)
from hunt.capability_reservations import (
    hunt_capability_action_digest,
    hunt_capability_lease_seconds,
    terminalize_hunt_capability,
)
from hunt.capability_executor import CapabilityExecutionContext, CapabilityExecutor
from hunt.deterministic_findings import materialize_verified_hunt_findings
from hunt.request_verification import admission_refusal as request_verify_dispatch_refusal
from hunt.worker_accounting import worker_hunt_budget_accounting
from runtime.budget_reservations import DurableBudgetReservation
from runtime.auth_session_store import (
    AuthSessionStoreError,
    PostgresAuthSessionStore,
)
from runtime.budgets import BudgetExceeded
from runtime.capability_settlement import terminalize_capability_reservation
from runtime.receipts import (
    CapabilityReceipt,
    redact_receipt_value as _redact_receipt_value,
)
from runtime.credential_resolver import (
    CredentialResolutionError,
    WorkerCredentialResolver,
    validate_worker_credential_authority,
)
from runtime.credential_refs import (
    CredentialReferenceError,
    select_hunt_principal_reference,
)
from runtime.models import PreparedExecution, ScanPolicy, TargetBinding, target_kinds_share_asset
from runtime.request_collection_store import (
    RequestCollectionContractError,
    RequestCollectionSelection,
    request_collection_selection_digest,
)
from runtime.scan_credential_guard import build_scan_credential_check
from runtime.scan_credentials import (
    ScanCredentialError,
    bind_resolved_scan_credential,
    bind_scan_session_headers,
    resolve_scan_http_principal,
    resolve_scan_interactive_credential,
    scan_credential_resolution_capability,
    scan_replay_resolution_capability,
)
from operations.discovery import discovery_domain, queued_domain_refusal
from scope.roots import binding_roots
from scan.collection_replay import (
    EXECUTABLE_REPLAY_POLICIES,
    ScanCollectionReplayContractError,
    merge_scan_budget_usage,
    narrow_replay_plan_to_request_manifest,
    remaining_scan_replay_capacity,
    scan_replay_authorization,
    scan_replay_ledger_limits,
    scan_replay_runtime_http_ceiling,
    scan_replay_selector,
)
from scan.parallel_outcome import (
    apply_parallel_action_budget as _apply_parallel_action_budget,
    mark_parallel_parent_coverage_incomplete as _mark_parallel_parent_coverage_incomplete,
    mark_parallel_parent_degraded as _mark_parallel_parent_degraded,
)
from scan.assessment import finalize_parallel_assessment
from scan.deployment_evidence import device_finding_blocks
from scan.capability_execution import (
    ScanCapabilityContractError,
    fit_prepared_scan_capability,
    prepare_scan_external_capability,
    prepare_scan_inline_capability,
    scan_content_discovery_capability_allocation,
    scan_dns_posture_capability_allocation,
    scan_http_baseline_capability_allocation,
    scan_budget_ledger_limits,
    scan_capability_action_digest,
    scan_external_execution_target,
    scan_network_capability_allocation,
    scan_parameterized_execution_candidates,
    scan_sqli_verification_capability_allocation,
    scan_tls_capability_allocation,
    tls_legacy_probes_affordable,
    scan_web_crawl_capability_allocation,
    scan_web_probe_capability_allocation,
    scan_xss_verification_capability_allocation,
    prepare_scan_process_capability,
)
from scan.worker_dispatch import (
    is_deterministic_dast,
    prepare_worker_dispatch,
)
from worker_handlers.retest_candidates import find_retest_candidate
from worker_handlers.ai_gate import AI_SCAN_CHECKPOINT, authority_stopped_result
from worker_handlers.non_dast import (
    NonDastWorkerHandler,
    NonDastWorkerServices,
)
from scan.authorization import (
    ActionAuthorityDecision,
    revalidate_scan_action_authority,
)
from scan.action_plan import (
    interactive_auth_input_action_ids,
    ScanAction,
    ScanActionPlan,
    ScanActionPlanError,
    ScanActionPlanCompiler,
    credential_profile_action_refs,
    request_collection_action_refs,
)
from scan.action_adapter import DatabaseNeutralScanActionDispatcher
from scan.activity import ScanActivity, scan_action_diagnostic_line
from scan.subdomain_targets import load_recorded_scan_report, record_ingested_report_subdomains
from scan.action_store import PostgresScanActionStore
from scan.operational_metrics import record_operational_event
from scan.budget_allocator import (
    ScanBudgetAllocationError,
    allocate_scan_action_plan,
)
from scan.continuation import (
    ContinuationBudgetCeiling,
    MAX_SCAN_CONTINUATION_ROUNDS,
    reconciled_continuation_ceiling,
    ScanContinuationAllocation,
    ScanContinuationError,
    ScanPlanRevision,
    amended_scan_plan_revision,
    build_discovery_continuation_manifests,
    continuation_manifest_offsets,
    discovery_shard_endpoint_worklist,
    load_discovery_shard_receipts,
    merge_scan_action_continuation,
    placed_discovery_stage_receipts,
)
from scan.manifest_store import PostgresScanManifestStore
from scan.inventory_harvest import post_scan_probes_allowed, record_scan_inventory
from scanner_tools.unsafe_actions import path_may_change_state
from scan.continuation_rounds import (
    ContinuationRuntime,
    load_continuation_request_manifests,
    materialize_local_scan_continuation,
    run_continuation_rounds,
)
from scan.parallel_inputs import (
    ParallelScanInputError,
)
from scan.parallel_compiler import (
    ParallelActionPlanCompiler,
    ParallelActionPlanError,
    ParallelPlacementCapacity,
    ParallelPrincipalLane,
    ParallelRequestWork,
    build_parallel_work_assignment,
    merge_parallel_action_executions,
    merge_parallel_work_assignments,
    parallel_capability_family_scope,
    summarize_parallel_action_coverage,
    validate_parallel_partition_record,
)
from scan.external_process import fit_reservation_scaled_profile
from scan.work_manifests import (
    ScanWorkManifest,
    ScanWorkManifestError,
    ScanWorkManifestKind,
    ScanWorkManifestReference,
    build_candidate_manifest,
    build_canonical_scan_nuclei_template_manifest,
    build_endpoint_manifest,
    entry_is_mutating,
    build_request_candidate_manifest,
    canonical_nuclei_options_for_manifest,
    execution_url_for_manifest_candidate,
    execution_url_for_manifest_endpoint,
    execution_routes_for_endpoint_manifest,
    unique_work_manifest_reference_dicts,
)
from scan.capability_result import CapabilityResultReference
from scan.execution_backend import (
    ActionLease,
    PostgresScanExecutionBackend,
)
from runtime import http_archive
from scan import scoring as scan_scoring
from scanner_tools import http_archive_capture as scanner_http_capture
from scanner_tools.tool_wire_log import scanner_archive_origin, tunnel_with_wire_log
from scan.rescan_verification import verify_fixed_after_scan
from scanner_tools.browser_profile import seed_browser_profile
from scanner_tools.process_memory import (
    ProcessTreeMemoryCeiling,
    kill_process_tree,
    signal_process_tree,
)
from scan.finalizer import finalize_scan_report
from scan.orchestrator import ScanOrchestrator, TargetLanes, scan_wave_worker_ceiling
from scan.worker_action_executor import ReceiptScanActionExecutor, scan_traffic_attribution
from scan.action_authority_guard import ScanAuthorityGuard
from scan.scan_deadline import load_scan_deadline
from scan.cancelled_report import (
    cancelled_parallel_parent_report, cancelled_scan_report, finalized_canonical_report,
    is_kept_cancelled_report, keep_report_finalized_before_cancellation,
    persist_kept_cancelled_scan,
)
from scan.action_interruption import action_interrupted
from scan.cancelled_parent import fold_cancelled_parent
from scan.running_scan_authority import ScanAuthorityStopped, running_retest_authority, running_scan_authority
from scan.retest_authority import (
    admit_retest,
    admitted_authority_json,
    retest_authority_stop,
)
from worker_handlers.retest_outcome import (  # noqa: F401 - re-exported
    _is_internal_target,
    _url_origin,
    _internal_retest_scope_authorized,
    _detect_security_block_text,
    classify_retest_outcome,
    internal_origin_reach,
    _result_status_for_verdict,
    AI_CAPPED_VERDICTS,
    ai_retest_outcome,
    replay_refusal,
)
from worker_handlers.proof_replay import run_proof_retest
from worker_handlers.retest_identity import identity_unresolved_result, retest_identity_unresolved
from worker_handlers.retest_authority import (
    ai_replay_authority_stop,
    cut_short_by_destination,
    open_retest_authority,
    record_retest_stop,
    retest_mode,
    scan_stopped_by_authority,
    settle_published_stop,
)
from scan.executor import build_native_scan_execution
from scan.stage_store import PostgresScanStageCheckpointStore
from scan.negative_control import control_slot_count, with_negative_controls
from scan.surface_manifest import build_scan_surface_manifest
from scan.placement_transport import write_private_placement_bundle
from scan.private_state import (
    SCAN_AUTH_SESSION_STATE_KIND,
    SCAN_PRIVATE_STATE_KEY_OPTION,
    ScanPrivateStateError,
    open_scan_auth_session_state,
    seal_scan_auth_session_state,
    validate_scan_private_state_key,
)
from scan.jobs import (
    CanonicalScanJob,
    CanonicalScanJobError,
    SCAN_JOB_SCHEMA,
    ScanShardAuthority,
    admitted_credential_profile_ids,
    admitted_request_collection_job_refs,
    derive_scan_shard_budget,
    scan_job_options_digest,
)
from scan.job_runtime import (
    CanonicalScanJobMaterializationError,
    materialize_canonical_scan_job,
)
from scan.runtime_dns import record_runtime_dns_revalidation
from runtime.pinned_http_replay import PinnedAiohttpReplayTransport
from runtime.observation_store import PostgresObservationManifestStore
from runtime.request_replay_executor import (
    ReplayExecutionError,
    replay_reservation_budget,
)
from runtime.reservation_recovery import recover_stale_reservations
from scan.action_budget_reconciliation import repair_settled_reservation_actions
import loop_leader
from runtime.reservation_store import (
    PostgresBudgetReservationStore,
    ReservationConflict,
    ReservationStoreError,
)
from pinned_socks_proxy import PinnedSocksProxy
import investigation_candidates
from worker_queue_policy import base_worker_queue_keys, worker_role, worker_tool_commands
from job_queue import (
    DEFAULT_WORKER_TOOL_COMMANDS,
    QueueLease,
    acknowledge_lease,
    enqueue_job,
    heartbeat_lease,
    lease_job,
    placement_from_payload,
    qualified_route_queues,
    worker_matches_placement,
)
try:
    from scanner_tools.attempt_telemetry import (
        endpoint_attempt_schema_from_report,
        normalize_endpoint_attempt,
    )
    from scanner_tools.build_fingerprint import hash_source_files, runtime_file_map
    from scanner_tools.device_web import run_pinned_device_web_scan
    from scanner_tools.request_collections import RequestSelector, replay_queue_refusal, select_requests
    from scanner_tools.request_replay import (
        ReplayAuthorization,
        RequestReplayError,
        bind_replay_credential_headers,
        build_selected_replay_plan,
    )
    from scanner_tools import device_advisories
    from scanner_tools.common import run_streaming
    from scanner_tools.url_redaction import redact_url
except ModuleNotFoundError:
    from scanner.scanner_tools.attempt_telemetry import (
        endpoint_attempt_schema_from_report,
        normalize_endpoint_attempt,
    )
    from scanner.scanner_tools.build_fingerprint import hash_source_files, runtime_file_map
    from scanner.scanner_tools.device_web import run_pinned_device_web_scan
    from scanner.scanner_tools.request_collections import RequestSelector, replay_queue_refusal, select_requests
    from scanner.scanner_tools.request_replay import (
        ReplayAuthorization,
        RequestReplayError,
        bind_replay_credential_headers,
        build_selected_replay_plan,
    )
    from scanner.scanner_tools import device_advisories
    from scanner.scanner_tools.common import run_streaming
    from scanner.scanner_tools.url_redaction import redact_url
from evidence_storage import serialize_evidence_content, store_evidence_content
from artifact_storage import (
    ArtifactStorageError,
    guess_content_type as artifact_content_type,
    object_key as artifact_object_key,
    remote_required as artifact_remote_required,
    store_bytes as store_artifact_bytes,
    store_json as store_artifact_json,
    upsert_manifest as upsert_artifact_manifest,
)
from secret_store import decrypt_secret
try:
    from redaction import redact_text, redact_sensitive
except ModuleNotFoundError:
    from scanner.redaction import redact_text, redact_sensitive
try:
    from action_scope import evaluate_runtime_destination_scope
except ImportError:
    from api.action_scope import evaluate_runtime_destination_scope

try:
    from constants import resolve_scan_budget
except ImportError:
    from scanner.constants import resolve_scan_budget
try:
    from scan.finding_identity import canonical_finding_fingerprint
    from scan.finding_reconciliation import (
        existing_finding_is_verified, merge_preserved_evidence,
        preserve_cross_tool_severity, preserve_verified_existing_finding,
        reconcile_legacy_finding_row, with_locked_retest_mode,
    )
    from scan.retired_findings import retire_after_scan, without_superseded_duplicates
    from devices.posture_completeness import device_missing_resolution
except ModuleNotFoundError as exc:
    if exc.name not in {"findings", "scan"}:
        raise
    from api.scan.finding_identity import canonical_finding_fingerprint
    from api.scan.finding_reconciliation import (
        existing_finding_is_verified, merge_preserved_evidence,
        preserve_cross_tool_severity, preserve_verified_existing_finding,
        reconcile_legacy_finding_row, with_locked_retest_mode,
    )
    from api.scan.retired_findings import retire_after_scan, without_superseded_duplicates
    from api.devices.posture_completeness import device_missing_resolution

# Configuration
REDIS_URL = os.environ.get('REDIS_URL', 'redis://localhost:6379')
DATABASE_URL = os.environ.get('DATABASE_URL', 'postgresql://scanner:scanner@localhost:5432/scanner')
RESULTS_DIR = Path(os.environ.get('RESULTS_DIR', '/results'))
QUEUE_NAME = 'scan_jobs'
DEVICE_QUEUE_NAME = os.environ.get("DEVICE_QUEUE_NAME", "device_scan_jobs")
DEVICE_ONLY_WORKER = str(os.environ.get("DEVICE_ONLY_WORKER", "false")).strip().lower() in {"1", "true", "yes", "on"}
AGENT_TOOL_ONLY_WORKER = str(os.environ.get("AGENT_TOOL_ONLY_WORKER", "false")).strip().lower() in {"1", "true", "yes", "on"}
WORKER_BUILD_REGISTRY_KEY = worker_role(device_only=DEVICE_ONLY_WORKER, agent_tool_only=AGENT_TOOL_ONLY_WORKER)[1]
RETEST_QUEUE_NAME = os.environ.get("RETEST_QUEUE_NAME", "retest_jobs")
BROKER_INGEST_QUEUE_NAME = os.environ.get("BROKER_INGEST_QUEUE_NAME", "broker_ingest_jobs")
AGENT_TOOL_QUEUE_NAME = os.environ.get("AGENT_TOOL_QUEUE_NAME", "agent_tool_jobs")
ASM_RECON_RUN_KINDS = {"asm_recon"}
ASM_BATCH_RUN_KINDS = {"asm_batch", "asm_dynamic_batch"}
_RESEARCH_DISPATCH_CORRELATION_KEY = "research_dispatch_correlation"
SCAN_LOG_TAIL = int(os.environ.get('SCAN_LOG_TAIL', '200'))
SCAN_LOG_TTL_SECONDS = int(os.environ.get('SCAN_LOG_TTL_SECONDS', '86400'))
HEARTBEAT_INTERVAL_SECONDS = int(os.environ.get('HEARTBEAT_INTERVAL_SECONDS', '30'))
WORKER_QUEUE_BLOCK_SECONDS = max(1, int(os.environ.get("WORKER_QUEUE_BLOCK_SECONDS", "30")))
# How often an agent-tool worker probes the short lane while it long-polls the agent-tool queue.
AGENT_TOOL_SHORT_LANE_PROBE_MS = 100
WORKER_BUILD_REPORT_INTERVAL_SECONDS = max(5, int(os.environ.get("SHAKERSCAN_WORKER_BUILD_REPORT_INTERVAL_SECONDS", "30")))
QUEUE_VISIBILITY_TIMEOUT_SECONDS = max(
    60,
    int(os.environ.get("SHAKERSCAN_QUEUE_VISIBILITY_TIMEOUT_SECONDS", "300")),
)
QUEUE_LEASE_HEARTBEAT_SECONDS = max(
    5,
    min(
        QUEUE_VISIBILITY_TIMEOUT_SECONDS // 3,
        int(os.environ.get("SHAKERSCAN_QUEUE_LEASE_HEARTBEAT_SECONDS", "30")),
    ),
)
QUEUE_MAX_DELIVERY_ATTEMPTS = max(
    1,
    int(os.environ.get("SHAKERSCAN_QUEUE_MAX_DELIVERY_ATTEMPTS", "5")),
)
QUEUE_LEASE_HEARTBEAT_FAILURE_LIMIT = max(
    1,
    int(os.environ.get("SHAKERSCAN_QUEUE_LEASE_HEARTBEAT_FAILURE_LIMIT", "3")),
)
ARTIFACT_CHECKPOINT_INTERVAL_SECONDS = max(
    2,
    int(os.environ.get("ARTIFACT_CHECKPOINT_INTERVAL_SECONDS", "15")),
)
ARTIFACT_REFERENCED_FILE_MAX_BYTES = max(
    1024,
    int(os.environ.get("ARTIFACT_REFERENCED_FILE_MAX_BYTES", str(25 * 1024 * 1024))),
)
ARTIFACT_REFERENCED_FILE_MAX_COUNT = max(
    1,
    int(os.environ.get("ARTIFACT_REFERENCED_FILE_MAX_COUNT", "50")),
)
WORKER_REDIS_SOCKET_TIMEOUT_SECONDS = max(
    WORKER_QUEUE_BLOCK_SECONDS + 5,
    int(os.environ.get("WORKER_REDIS_SOCKET_TIMEOUT_SECONDS", "35")),
)
TOOL_RECEIPT_ADAPTER_VERSION = "2026-07-05.v1"
DEVICE_SSH_AUTH_COOLDOWN_SECONDS = max(60, int(os.environ.get("DEVICE_SSH_AUTH_COOLDOWN_SECONDS", "1800")))
DEVICE_SSH_AUTH_DAILY_FAILURE_CAP = max(1, int(os.environ.get("DEVICE_SSH_AUTH_DAILY_FAILURE_CAP", "3")))

SCAN_BUDGET_PROFILES = {"fast", "balanced", "thorough", "deep"}
DEVICE_RUN_KINDS = {"device_posture", "device_probe", "device_web_dast"}
SCANNER_AUTH_CONFIG_KEYS = {
    "api_token",
    "auth_cookies",
    "auth_header",
    "auth_headers_json",
    "auth_scenario_json",
    "login_url",
    "login_username",
    "login_password",
    "login_extra_fields",
    "auto_auth",
    "oauth_client_id",
    "oauth_client_secret",
    "oauth_token_url",
    "oauth_scope",
    "oauth_username",
    "oauth_password",
    "user2_cookies",
    "user2_header",
    "user2_login_url",
    "user2_login_username",
    "user2_login_password",
}


def _auth_value_is_present(value: Any) -> bool:
    """Return whether an auth-config option carries an active authentication path.

    Canonical submissions may carry explicit false booleans such as
    ``auto_auth: false``. A switched-off control is not a second
    authentication path: it must neither conflict with generic credential
    references nor be projected into the secret scanner handoff.
    """
    if value is None:
        return False
    if isinstance(value, bool):
        return value is True
    if isinstance(value, str):
        return bool(value)
    if isinstance(value, (list, tuple, dict)):
        return len(value) > 0
    return True


FOCUSED_MERGE_FAMILY_RULES = {
    "sqli": {
        "tools": {"smart_sqli", "sqlmap", "sqli", "nosql_injection", "nosql"},
        "cwes": {"CWE-89", "CWE-943"},
        "title_markers": ("sql injection", "nosql", "injection"),
    },
    "xss": {
        "tools": {"active_xss", "dom_xss", "xss", "dalfox"},
        "cwes": {"CWE-79"},
        "title_markers": ("xss", "cross-site scripting", "script execution"),
    },
    "auth": {
        "tools": {"smart_auth", "auth_access"},
        "cwes": {"CWE-287", "CWE-306"},
        "title_markers": ("authentication", "authorization", "access control"),
    },
    "bola": {
        "tools": {"smart_bola", "smart_authz"},
        "cwes": {"CWE-639", "CWE-862", "CWE-863"},
        "title_markers": ("bola", "idor", "object authorization", "object level authorization"),
    },
}


def utc_now() -> datetime:
    """Return UTC as a naive datetime to match existing DB timestamp columns."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def utc_now_iso() -> str:
    return utc_now().isoformat()


def _naive_utc_timestamp(value: Any) -> datetime | None:
    """Normalize PostgreSQL TIMESTAMPTZ values to the worker's naive-UTC clock."""
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def _scanner_auth_config_from_options(options: dict[str, Any]) -> dict[str, Any]:
    """Extract DAST auth material for scanner subprocess file handoff."""
    if not isinstance(options, dict):
        return {}
    config: dict[str, Any] = {}
    for key in sorted(SCANNER_AUTH_CONFIG_KEYS):
        value = options.get(key)
        if not _auth_value_is_present(value):
            continue
        config[key] = value
    return config


def _tool_receipt_hash(payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


async def _acquire_evidence_blob_lock(conn, content: Any) -> str | None:
    """Serialize writers with retention GC for the same content-addressed blob."""
    _raw, content_sha256, _size = serialize_evidence_content(content)
    if content_sha256:
        await conn.fetchval(
            "SELECT pg_advisory_lock(hashtextextended($1, 0))",
            f"evidence-blob:{content_sha256}",
        )
    return content_sha256


async def _release_evidence_blob_lock(conn, content_sha256: str | None) -> None:
    if not content_sha256:
        return
    try:
        await conn.fetchval(
            "SELECT pg_advisory_unlock(hashtextextended($1, 0))",
            f"evidence-blob:{content_sha256}",
        )
    except Exception:
        # A broken/closed connection releases session advisory locks itself.
        pass


async def _acquire_evidence_identity_lock(
    conn, finding_id: Any, object_type: str, scan_id: Any = None,
) -> str | None:
    """Serialize a finding/object upsert with retention intent for that exact row."""
    if not finding_id or not object_type:
        return None
    key = f"evidence-row:{finding_id}:{object_type}:{scan_id or 'unscoped'}"
    await conn.fetchval("SELECT pg_advisory_lock(hashtextextended($1, 0))", key)
    return key


async def _release_evidence_identity_lock(conn, key: str | None) -> None:
    if not key:
        return
    try:
        await conn.fetchval("SELECT pg_advisory_unlock(hashtextextended($1, 0))", key)
    except Exception:
        pass


async def _persist_tool_output_artifact(
    conn,
    *,
    scan_id: str,
    tool_name: str,
    command_hash: str,
    stream_name: str,
    artifact: Any,
) -> str | None:
    if not isinstance(artifact, dict) or not artifact.get("content"):
        return None
    locked_sha: str | None = None
    try:
        content = _redact_receipt_value({
            "tool_name": tool_name,
            "command_hash": command_hash,
            "stream": stream_name,
            "content": artifact.get("content"),
            "original_length": artifact.get("original_length"),
            "redacted_length": artifact.get("redacted_length"),
            "captured_length": artifact.get("captured_length"),
            "truncated": bool(artifact.get("truncated")),
            "source_content_sha256": artifact.get("content_sha256"),
        })
        locked_sha = await _acquire_evidence_blob_lock(conn, content)
        stored = store_evidence_content(content, results_dir=RESULTS_DIR)
        row = await conn.fetchrow(
            """
            INSERT INTO evidence_objects (
                scan_id, finding_id, object_type, content_sha256, size_bytes,
                storage_uri, redaction_profile, retention_class, content
            ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
            RETURNING id
            """,
            uuid.UUID(str(scan_id)),
            None,
            f"tool_{stream_name}_artifact"[:64],
            stored["content_sha256"],
            stored["size_bytes"],
            stored["storage_uri"],
            "subprocess_output_redact_v1",
            "standard",
            stored["content"],
        )
        return str(row["id"]) if row and row["id"] else None
    except Exception as exc:
        print(f"[tool-receipt] output artifact persist failed for {tool_name}/{stream_name}: {type(exc).__name__}: {exc}", flush=True)
        return None
    finally:
        await _release_evidence_blob_lock(conn, locked_sha)


def _internal_executor_receipt_spec(options: dict[str, Any]) -> dict[str, str] | None:
    run_kind = str((options or {}).get("run_kind") or "").strip()
    if run_kind == "device_probe":
        return {
            "tool_name": "device_service_state_verifier",
            "parser_status_key": "device_probe",
            "parser": "device-probe-v1",
            "proof_contract": "fixed-device-single-service-state",
        }
    if run_kind in AI_GATE_RUN_KINDS:
        return {
            "tool_name": "ai_gate_probe_executor",
            "parser_status_key": "ai_gate",
            "parser": "ai-gate-transcript-v1",
            "proof_contract": "deterministic-or-judge-evidence",
        }
    if run_kind in ASM_RECON_RUN_KINDS:
        return {
            "tool_name": "asm_recon_executor",
            "parser_status_key": "discovery",
            "parser": "asm-recon-summary-v1",
            "proof_contract": "endpoint-inventory-evidence",
        }
    return None


async def _record_internal_executor_tool_receipt(
    conn,
    *,
    scan_id: str,
    job_id: str | None,
    target: str,
    target_id: str | None,
    ai_target_id: str | None,
    options: dict[str, Any],
    result: dict[str, Any],
    started_at: datetime,
    completed_at: datetime,
    duration_seconds: int,
    error: Any,
) -> str | None:
    """Best-effort receipt emission for built-in product executors.

    This records execution metadata only. It never promotes findings, updates
    proof state, or changes the scan terminal status.
    """
    spec = _internal_executor_receipt_spec(options)
    if not spec:
        return None
    run_kind = str((options or {}).get("run_kind") or "")
    product_payload = result.get(spec["parser_status_key"]) if isinstance(result, dict) else None
    parser_status = "parsed" if isinstance(product_payload, dict) and product_payload else ("failed" if error else "partial")
    status = "failed" if error else "success"
    redacted_argv = [
        spec["tool_name"],
        "--run-kind",
        run_kind,
        "--scan-id",
        str(scan_id),
    ]
    target_scope = _redact_receipt_value({
        "scan_id": str(scan_id),
        "job_id": str(job_id or ""),
        "target_id": str(target_id or ""),
        "ai_target_id": str(ai_target_id or ""),
        "target": target,
        "run_kind": run_kind,
    })
    command_hash = _tool_receipt_hash({
        "tool_name": spec["tool_name"],
        "redacted_argv": redacted_argv,
        "target_scope": target_scope,
    })
    metadata = _redact_receipt_value({
        "executor": "worker_internal",
        "parser": spec["parser"],
        "proof_contract": spec["proof_contract"],
        "scan_type": (options or {}).get("scan_type"),
        "duration_seconds": duration_seconds,
        "finding_count": len(result.get("findings") or []) if isinstance(result.get("findings"), list) else 0,
        "error": str(error)[:500] if error else None,
    })
    try:
        row = await conn.fetchrow(
            """
            INSERT INTO tool_receipts (
                tool_name, tool_version, adapter_version, command_hash, redacted_argv,
                worker_build, container_image, target_scope, scope_receipt_id,
                approval_receipt_id, policy_profile_id, status, parser_status,
                exit_code, timed_out, started_at, finished_at, stdout_evidence_object_id,
                stderr_evidence_object_id, parsed_evidence_instance_ids, redaction_summary,
                metadata_json, created_by
            ) VALUES (
                $1,$2,$3,$4,$5::jsonb,
                $6,$7,$8::jsonb,$9,
                $10,$11,$12,$13,
                $14,$15,$16,$17,$18,
                $19,$20::jsonb,$21,
                $22::jsonb,$23
            )
            RETURNING id
            """,
            spec["tool_name"],
            "internal",
            TOOL_RECEIPT_ADAPTER_VERSION,
            command_hash,
            json.dumps(redacted_argv),
            os.environ.get("BUILD_FINGERPRINT"),
            os.environ.get("WORKER_IMAGE"),
            json.dumps(target_scope),
            None,
            None,
            None,
            status,
            parser_status,
            1 if error else 0,
            False,
            started_at,
            completed_at,
            None,
            None,
            json.dumps([]),
            "worker internal executor receipt; sensitive target/options fields redacted",
            json.dumps(metadata),
            "worker",
        )
    except Exception as exc:
        print(f"[{str(job_id or scan_id)[:8]}] tool receipt insert error: {exc}", flush=True)
        return None
    receipt_id = str(row["id"]) if row and row["id"] else None
    if receipt_id:
        receipt_ids = result.setdefault("tool_receipt_ids", [])
        if isinstance(receipt_ids, list) and receipt_id not in receipt_ids:
            receipt_ids.append(receipt_id)
        result.setdefault("metadata", {})
        if isinstance(result.get("metadata"), dict):
            result["metadata"].setdefault("tool_receipt_ids", list(receipt_ids) if isinstance(receipt_ids, list) else [receipt_id])
        scan_metadata = result.setdefault("scan_metadata", {})
        if isinstance(scan_metadata, dict):
            scan_receipts = scan_metadata.setdefault("tool_receipt_ids", [])
            if isinstance(scan_receipts, list) and receipt_id not in scan_receipts:
                scan_receipts.append(receipt_id)
    return receipt_id


def _external_dast_tool_specs(result: dict[str, Any], options: dict[str, Any]) -> list[dict[str, Any]]:
    run_kind = str((options or {}).get("run_kind") or "").strip()
    if run_kind in AI_GATE_RUN_KINDS:
        return []
    specs: list[dict[str, Any]] = []

    discovery = result.get("discovery") if isinstance(result.get("discovery"), dict) else {}
    exposures = discovery.get("exposures") if isinstance(discovery.get("exposures"), dict) else {}
    if "httpx" in discovery:
        httpx_rows = discovery.get("httpx") if isinstance(discovery.get("httpx"), list) else []
        specs.append({
            "tool_name": "httpx",
            "parser": "httpx-json-summary-v1",
            "proof_contract": "http-observation",
            "status": "success" if httpx_rows else "recorded",
            "parser_status": "parsed" if httpx_rows else "partial",
            "summary": {
                "rows_count": len(httpx_rows),
                "status_codes": sorted({
                    str(row.get("status_code"))
                    for row in httpx_rows
                    if isinstance(row, dict) and row.get("status_code") is not None
                })[:20],
                "tech_count": sum(
                    len(row.get("tech") or [])
                    for row in httpx_rows
                    if isinstance(row, dict) and isinstance(row.get("tech"), list)
                ),
            },
        })

    if "katana_sample" in discovery or "smart_discovery" in discovery:
        katana_sample = discovery.get("katana_sample") if isinstance(discovery.get("katana_sample"), list) else []
        smart_discovery = discovery.get("smart_discovery") if isinstance(discovery.get("smart_discovery"), dict) else {}
        smart_url_count = int(smart_discovery.get("total_urls_discovered") or 0) if smart_discovery else 0
        zero_rediscovery = bool((options or {}).get("zero_rediscovery") or (options or {}).get("zero_rediscovery_scope"))
        has_katana_output = bool(katana_sample)
        specs.append({
            "tool_name": "katana",
            "parser": "katana-jsonl-summary-v1",
            "proof_contract": "crawl-observation",
            "status": "skipped" if zero_rediscovery else "success" if has_katana_output else "recorded",
            "parser_status": "not_applicable" if zero_rediscovery else "parsed" if has_katana_output else "partial",
            "summary": {
                "sample_count": len(katana_sample),
                "smart_discovery_total_urls": smart_url_count,
                "aggregate_discovery_only": bool(smart_url_count and not has_katana_output),
                "zero_rediscovery": zero_rediscovery,
            },
        })

    browser_crawl = discovery.get("browser_crawl") if isinstance(discovery.get("browser_crawl"), dict) else {}
    browser_api_endpoints = discovery.get("browser_api_endpoints") if isinstance(discovery.get("browser_api_endpoints"), list) else []
    try:
        browser_max_pages = int((options or {}).get("browser_max_pages") or 1)
    except (TypeError, ValueError):
        browser_max_pages = 1
    browser_disabled = bool((options or {}).get("no_browser")) or browser_max_pages == 0
    if "browser_api_endpoints" in discovery or "browser_crawl" in discovery or browser_disabled:
        pages_visited = int(browser_crawl.get("pages_visited") or 0) if browser_crawl else 0
        has_browser_output = bool(browser_api_endpoints or pages_visited)
        specs.append({
            "tool_name": "playwright",
            "parser": "playwright-proof-summary-v1",
            "proof_contract": "browser-observation",
            "status": "skipped" if browser_disabled else "success" if has_browser_output else "recorded",
            "parser_status": "not_applicable" if browser_disabled else "parsed" if has_browser_output else "partial",
            "summary": {
                "browser_api_endpoint_count": len(browser_api_endpoints),
                "pages_visited": pages_visited,
                "browser_disabled": browser_disabled,
            },
        })

    smart_discovery = discovery.get("smart_discovery") if isinstance(discovery.get("smart_discovery"), dict) else {}
    deep_discovery = discovery.get("deep_discovery") if isinstance(discovery.get("deep_discovery"), dict) else {}
    discovery_summary = discovery.get("summary") if isinstance(discovery.get("summary"), dict) else {}
    ffuf_disabled = bool((options or {}).get("disable_ffuf") or discovery_summary.get("spa_catch_all"))
    recursive_count = int(smart_discovery.get("total_recursive_paths") or 0) if smart_discovery else 0
    deep_count = len(deep_discovery.get("directories") or deep_discovery.get("paths") or []) if deep_discovery else 0
    ffuf_output = discovery.get("ffuf") if isinstance(discovery.get("ffuf"), (list, dict)) else None
    ffuf_count = len(ffuf_output) if isinstance(ffuf_output, list) else int(ffuf_output.get("count") or len(ffuf_output.get("results") or [])) if isinstance(ffuf_output, dict) else 0
    if smart_discovery or deep_discovery or ffuf_disabled:
        specs.append({
            "tool_name": "ffuf",
            "parser": "ffuf-json-summary-v1",
            "proof_contract": "content-discovery-observation",
            "status": "skipped" if ffuf_disabled else "success" if ffuf_count else "recorded",
            "parser_status": "not_applicable" if ffuf_disabled else "parsed" if ffuf_count else "partial",
            "summary": {
                "ffuf_result_count": ffuf_count,
                "recursive_paths": recursive_count,
                "deep_discovery_paths": deep_count,
                "aggregate_discovery_only": bool((recursive_count or deep_count) and not ffuf_count),
                "ffuf_disabled": ffuf_disabled,
            },
        })

    if (options or {}).get("subfinder") or result.get("subdomain_count") is not None or result.get("by_source") is not None:
        by_source = result.get("by_source") if isinstance(result.get("by_source"), dict) else {}
        subfinder_rows = by_source.get("subfinder") if isinstance(by_source.get("subfinder"), list) else []
        subdomain_count = int(result.get("subdomain_count") or len(result.get("subdomains") or []))
        input_payload = result.get("input") if isinstance(result.get("input"), dict) else {}
        source_payload = input_payload.get("sources") if isinstance(input_payload.get("sources"), dict) else {}
        subfinder_enabled = bool(source_payload.get("subfinder", (options or {}).get("subfinder")))
        specs.append({
            "tool_name": "subfinder",
            "parser": "subfinder-lines-summary-v1",
            "proof_contract": "passive-discovery",
            "status": "skipped" if not subfinder_enabled else "success" if subfinder_rows else "recorded",
            "parser_status": "not_applicable" if not subfinder_enabled else "parsed" if subfinder_rows else "partial",
            "summary": {
                "subdomains_count": subdomain_count,
                "subfinder_rows_count": len(subfinder_rows),
                "subfinder_enabled": subfinder_enabled,
                "aggregate_discovery_only": bool(subdomain_count and not subfinder_rows),
            },
        })

    nuclei = discovery.get("nuclei") if isinstance(discovery.get("nuclei"), dict) else exposures.get("nuclei")
    if isinstance(nuclei, dict) and _truthy_module_output(nuclei):
        completed = nuclei.get("scan_completed")
        errors = nuclei.get("errors") if isinstance(nuclei.get("errors"), list) else []
        specs.append({
            "tool_name": "nuclei",
            "parser": "nuclei-json-summary-v1",
            "proof_contract": "template-match-evidence",
            # Honesty: only an explicit completion is 'success'. Unknown completion
            # (scan_completed None) must never be stamped success — that would be a
            # phantom-tool provenance the no-phantom gate exists to prevent.
            "status": "success" if completed is True else "failed" if (completed is False or errors) else "recorded",
            "parser_status": "parsed" if completed is True else "failed" if errors else "partial",
            "summary": {
                "scan_completed": completed,
                "templates_used": nuclei.get("templates_used"),
                "vulnerabilities_count": len(nuclei.get("vulnerabilities") or []),
                "errors_count": len(errors),
            },
        })

    active = result.get("active_checks") if isinstance(result.get("active_checks"), dict) else {}
    for tool_name, parser in (("dalfox", "dalfox-active-summary-v1"), ("sqlmap", "sqlmap-active-summary-v1")):
        rows = active.get(tool_name) if isinstance(active.get(tool_name), list) else []
        errors = active.get(f"{tool_name}_errors") if isinstance(active.get(f"{tool_name}_errors"), list) else []
        if rows or errors:
            specs.append({
                "tool_name": tool_name,
                "parser": parser,
                "proof_contract": "active-replay-evidence",
                "status": "success" if rows else "failed",
                "parser_status": "parsed" if rows else "failed",
                "summary": {
                    "results_count": len(rows),
                    "errors_count": len(errors),
                    "endpoints_tested": active.get("tested_endpoints") or active.get(f"{tool_name}_endpoints_tested"),
                },
            })

    tls = result.get("tls") if isinstance(result.get("tls"), dict) else {}
    for tool_name, parser, payload_key in (
        ("nmap", "nmap-tls-summary-v1", "nmap"),
        ("sslyze", "sslyze-summary-v1", "sslyze"),
        ("testssl", "testssl-summary-v1", "testssl"),
    ):
        payload = tls.get(payload_key) if isinstance(tls.get(payload_key), dict) else {}
        if not _truthy_module_output(payload):
            continue
        completed = payload.get("scan_completed")
        raw_present = bool(payload.get("raw") or payload.get("raw_present"))
        has_structured = any(payload.get(key) for key in ("tls_versions", "cipher_suites", "vulnerabilities", "weak_indicators"))
        specs.append({
            "tool_name": tool_name,
            "parser": parser,
            "proof_contract": "tls-network-observation",
            # Honesty: success requires genuine completion or real parsed structured
            # data. raw-present alone is NOT success — `raw` also holds stderr/timeout
            # text, and an explicit completed=False (e.g. an nmap timeout) is a failure.
            "status": "success" if (completed is True or has_structured) else "failed" if completed is False else "recorded",
            "parser_status": "parsed" if has_structured else "partial" if raw_present else "failed",
            "summary": {
                "scan_completed": completed,
                "raw_present": raw_present,
                "vulnerabilities_count": len(payload.get("vulnerabilities") or []),
            },
        })
    scan_metadata = result.get("scan_metadata") if isinstance(result.get("scan_metadata"), dict) else {}
    subprocess_receipts = scan_metadata.get("subprocess_receipts") if isinstance(scan_metadata.get("subprocess_receipts"), list) else []
    known_subprocess_tools = {
        "curl", "dig", "host", "nslookup", "delv",
        "httpx", "katana", "subfinder", "ffuf", "nuclei", "dalfox",
        "sqlmap", "sqlmap.py", "nmap", "naabu", "sslyze", "testssl", "testssl.sh",
        "playwright",
    }
    for item in subprocess_receipts[:200]:
        if not isinstance(item, dict):
            continue
        tool_name = str(item.get("tool_name") or "").strip()
        if not tool_name:
            continue
        # Basename first: in the deployed image tools run by absolute path
        # (e.g. /opt/tools/nuclei), so a bare-name membership check would drop every
        # real per-subprocess receipt and leave only the synthetic summary receipt.
        tool_base = os.path.basename(tool_name)
        normalized_tool = "sqlmap" if tool_base in ("sqlmap.py", "sqlmap") else "testssl" if tool_base in ("testssl.sh", "testssl") else tool_base
        if normalized_tool not in known_subprocess_tools:
            continue
        redacted_argv = item.get("redacted_argv") if isinstance(item.get("redacted_argv"), list) else [normalized_tool]
        parser_error_reason = _subprocess_parser_error_reason(normalized_tool, item)
        status = "parser_error" if parser_error_reason else item.get("status") or "recorded"
        parser_status = "failed" if parser_error_reason else item.get("parser_status") or "not_applicable"
        specs.append({
            "tool_name": normalized_tool,
            "tool_version": "scanner-subprocess",
            "parser": "scanner-subprocess-outcome-v1",
            "proof_contract": "subprocess-exit-evidence",
            "status": status,
            "parser_status": parser_status,
            "exit_code": item.get("exit_code"),
            "timed_out": bool(item.get("timed_out")),
            "redacted_argv": redacted_argv,
            "command_hash": item.get("command_hash"),
            "stdout_artifact": item.get("stdout_artifact") if isinstance(item.get("stdout_artifact"), dict) else None,
            "stderr_artifact": item.get("stderr_artifact") if isinstance(item.get("stderr_artifact"), dict) else None,
            "summary": {
                "exact_subprocess": True,
                "timeout_seconds": item.get("timeout_seconds"),
                "duration_ms": item.get("duration_ms"),
                "stdout_length": item.get("stdout_length"),
                "stderr_length": item.get("stderr_length"),
                "stdout_preview": item.get("stdout_preview"),
                "stderr_preview": item.get("stderr_preview"),
                "stdout_artifact_available": isinstance(item.get("stdout_artifact"), dict),
                "stderr_artifact_available": isinstance(item.get("stderr_artifact"), dict),
                "parser_error_reason": parser_error_reason,
            },
        })
    return specs


def _coerce_tool_receipt_status(status: Any) -> str:
    value = str(status or "").strip()
    return value if value in {"success", "failed", "timeout", "skipped", "waived", "parser_error", "recorded"} else "recorded"


def _coerce_tool_receipt_parser_status(parser_status: Any, status: Any = None) -> str:
    value = str(parser_status or "").strip()
    if value == "skipped":
        return "not_applicable"
    if value in {"not_run", "parsed", "partial", "failed", "not_applicable"}:
        return value
    if str(status or "").strip() == "skipped":
        return "not_applicable"
    return "partial"


async def _record_external_dast_tool_receipts(
    conn,
    *,
    scan_id: str,
    job_id: str | None,
    target: str,
    target_id: str | None,
    options: dict[str, Any],
    result: dict[str, Any],
    started_at: datetime,
    completed_at: datetime,
    duration_seconds: int,
) -> list[str]:
    specs = _external_dast_tool_specs(result, options)
    if not specs:
        return []
    receipt_ids: list[str] = []
    target_scope = _redact_receipt_value({
        "scan_id": str(scan_id),
        "job_id": str(job_id or ""),
        "target_id": str(target_id or ""),
        "target": target,
        "scan_type": (options or {}).get("scan_type"),
    })
    for spec in specs:
        safe_status = _coerce_tool_receipt_status(spec.get("status"))
        safe_parser_status = _coerce_tool_receipt_parser_status(spec.get("parser_status"), safe_status)
        redacted_argv = spec.get("redacted_argv") if isinstance(spec.get("redacted_argv"), list) else [
            spec["tool_name"], "--scan-id", str(scan_id), "--target", str(target)
        ]
        redacted_argv = _redact_receipt_value(redacted_argv)
        command_hash = str(spec.get("command_hash") or "").strip() or _tool_receipt_hash({
            "tool_name": spec["tool_name"],
            "redacted_argv": redacted_argv,
            "target_scope": target_scope,
        })
        stdout_evidence_object_id = await _persist_tool_output_artifact(
            conn,
            scan_id=str(scan_id),
            tool_name=str(spec["tool_name"]),
            command_hash=command_hash,
            stream_name="stdout",
            artifact=spec.get("stdout_artifact"),
        )
        stderr_evidence_object_id = await _persist_tool_output_artifact(
            conn,
            scan_id=str(scan_id),
            tool_name=str(spec["tool_name"]),
            command_hash=command_hash,
            stream_name="stderr",
            artifact=spec.get("stderr_artifact"),
        )
        try:
            exit_code = int(spec.get("exit_code")) if spec.get("exit_code") is not None else 0 if safe_status == "success" else 124 if safe_status == "timeout" else 1
        except (TypeError, ValueError):
            exit_code = 0 if safe_status == "success" else 124 if safe_status == "timeout" else 1
        timed_out = bool(spec.get("timed_out") or safe_status == "timeout" or exit_code == 124)
        metadata = _redact_receipt_value({
            "executor": "scanner_dast_module",
            "parser": spec["parser"],
            "proof_contract": spec["proof_contract"],
            "duration_seconds": duration_seconds,
            "summary": spec.get("summary") or {},
        })
        try:
            row = await conn.fetchrow(
                """
                INSERT INTO tool_receipts (
                    tool_name, tool_version, adapter_version, command_hash, redacted_argv,
                    worker_build, container_image, target_scope, scope_receipt_id,
                    approval_receipt_id, policy_profile_id, status, parser_status,
                    exit_code, timed_out, started_at, finished_at, stdout_evidence_object_id,
                    stderr_evidence_object_id, parsed_evidence_instance_ids, redaction_summary,
                    metadata_json, created_by
                ) VALUES (
                    $1,$2,$3,$4,$5::jsonb,
                    $6,$7,$8::jsonb,$9,
                    $10,$11,$12,$13,
                    $14,$15,$16,$17,$18,
                    $19,$20::jsonb,$21,
                    $22::jsonb,$23
                )
                RETURNING id
                """,
                spec["tool_name"],
                spec.get("tool_version") or "scanner-output",
                TOOL_RECEIPT_ADAPTER_VERSION,
                command_hash,
                json.dumps(redacted_argv),
                os.environ.get("BUILD_FINGERPRINT"),
                os.environ.get("WORKER_IMAGE"),
                json.dumps(target_scope),
                None,
                None,
                None,
                safe_status,
                safe_parser_status,
                exit_code,
                timed_out,
                started_at,
                completed_at,
                uuid.UUID(stdout_evidence_object_id) if stdout_evidence_object_id else None,
                uuid.UUID(stderr_evidence_object_id) if stderr_evidence_object_id else None,
                json.dumps([]),
                "scanner module receipt from parsed DAST result; sensitive target/options fields redacted",
                json.dumps(metadata),
                "worker",
            )
        except Exception as exc:
            print(f"[{str(job_id or scan_id)[:8]}] external tool receipt insert error: {exc}", flush=True)
            continue
        receipt_id = str(row["id"]) if row and row["id"] else None
        if receipt_id:
            receipt_ids.append(receipt_id)
    if receipt_ids:
        existing = result.setdefault("tool_receipt_ids", [])
        if isinstance(existing, list):
            for receipt_id in receipt_ids:
                if receipt_id not in existing:
                    existing.append(receipt_id)
        result.setdefault("metadata", {})
        if isinstance(result.get("metadata"), dict):
            result["metadata"].setdefault("tool_receipt_ids", list(existing) if isinstance(existing, list) else receipt_ids)
    return receipt_ids


async def _record_asm_executor_tool_receipt(
    conn,
    *,
    scan_id: str,
    job_id: str | None,
    target: str,
    target_id: str | None,
    parent_scan_id: str | None,
    campaign_id: str | None,
    options: dict[str, Any],
    result: dict[str, Any],
    action: str,
    status: str,
    parser_status: str,
    started_at: datetime,
    completed_at: datetime,
    duration_seconds: int,
    endpoint_ids: list[Any] | None = None,
    auth_state: str | None = None,
    check_family: str | None = None,
    endpoint_filter: str | None = None,
    error: Any = None,
    timed_out: bool = False,
    summary: dict[str, Any] | None = None,
) -> str | None:
    """Best-effort receipt for Continuous ASM executor work.

    This records executor outcome only; it does not change findings, endpoint
    verdicts, campaigns, or scan terminal state.
    """
    action_name = str(action or "batch").strip().lower()
    tool_name = "asm_recon_executor" if action_name == "recon" else "asm_endpoint_batch_executor"
    parser = "asm-recon-summary-v1" if action_name == "recon" else "asm-endpoint-batch-summary-v1"
    proof_contract = "endpoint-inventory-evidence" if action_name == "recon" else "endpoint-attempt-ledger"
    safe_status = status if status in {"success", "failed", "timeout", "skipped", "waived", "parser_error", "recorded"} else "recorded"
    safe_parser_status = parser_status if parser_status in {"not_run", "parsed", "partial", "failed", "not_applicable"} else "partial"
    endpoint_ids = endpoint_ids or []
    target_scope = _redact_receipt_value({
        "scan_id": str(scan_id),
        "job_id": str(job_id or ""),
        "target_id": str(target_id or ""),
        "parent_scan_id": str(parent_scan_id or ""),
        "campaign_id": str(campaign_id or ""),
        "target": target,
        "action": action_name,
        "auth_state": auth_state,
        "check_family": check_family or "all",
        "endpoint_filter": endpoint_filter,
        "endpoint_count": len(endpoint_ids),
    })
    redacted_argv = _redact_receipt_value([
        tool_name,
        "--action",
        action_name,
        "--scan-id",
        str(scan_id),
        "--target",
        str(target),
    ])
    command_hash = _tool_receipt_hash({
        "tool_name": tool_name,
        "redacted_argv": redacted_argv,
        "target_scope": target_scope,
    })
    metadata = _redact_receipt_value({
        "executor": "continuous_asm",
        "parser": parser,
        "proof_contract": proof_contract,
        "duration_seconds": duration_seconds,
        "endpoint_count": len(endpoint_ids),
        "auth_state": auth_state,
        "check_family": check_family or "all",
        "endpoint_filter": endpoint_filter,
        "scan_type": (options or {}).get("scan_type"),
        "coverage_dynamic_worker": bool((options or {}).get("coverage_dynamic_worker")),
        "partial": bool((result.get("scan_metadata") or {}).get("partial")) if isinstance(result, dict) else False,
        "timed_out": bool(timed_out),
        "error": str(error)[:500] if error else None,
        "summary": summary or {},
    })
    try:
        row = await conn.fetchrow(
            """
            INSERT INTO tool_receipts (
                tool_name, tool_version, adapter_version, command_hash, redacted_argv,
                worker_build, container_image, target_scope, scope_receipt_id,
                approval_receipt_id, policy_profile_id, status, parser_status,
                exit_code, timed_out, started_at, finished_at, stdout_evidence_object_id,
                stderr_evidence_object_id, parsed_evidence_instance_ids, redaction_summary,
                metadata_json, created_by
            ) VALUES (
                $1,$2,$3,$4,$5::jsonb,
                $6,$7,$8::jsonb,$9,
                $10,$11,$12,$13,
                $14,$15,$16,$17,$18,
                $19,$20::jsonb,$21,
                $22::jsonb,$23
            )
            RETURNING id
            """,
            tool_name,
            "internal",
            TOOL_RECEIPT_ADAPTER_VERSION,
            command_hash,
            json.dumps(redacted_argv),
            os.environ.get("BUILD_FINGERPRINT"),
            os.environ.get("WORKER_IMAGE"),
            json.dumps(target_scope),
            (options or {}).get("scope_receipt_id"),
            _optional_uuid((options or {}).get("approval_receipt_id")),
            None,
            safe_status,
            safe_parser_status,
            0 if safe_status == "success" else 124 if safe_status == "timeout" else 1,
            bool(timed_out or safe_status == "timeout"),
            started_at,
            completed_at,
            None,
            None,
            json.dumps([]),
            "continuous ASM executor receipt; sensitive target/options fields redacted",
            json.dumps(metadata),
            "worker",
        )
    except Exception as exc:
        print(f"[{str(job_id or scan_id)[:8]}] ASM tool receipt insert error: {exc}", flush=True)
        return None
    receipt_id = str(row["id"]) if row and row["id"] else None
    if receipt_id and isinstance(result, dict):
        receipt_ids = result.setdefault("tool_receipt_ids", [])
        if isinstance(receipt_ids, list) and receipt_id not in receipt_ids:
            receipt_ids.append(receipt_id)
        result.setdefault("metadata", {})
        if isinstance(result.get("metadata"), dict):
            result["metadata"].setdefault("tool_receipt_ids", list(receipt_ids) if isinstance(receipt_ids, list) else [receipt_id])
        scan_metadata = result.setdefault("scan_metadata", {})
        if isinstance(scan_metadata, dict):
            scan_receipts = scan_metadata.setdefault("tool_receipt_ids", [])
            if isinstance(scan_receipts, list) and receipt_id not in scan_receipts:
                scan_receipts.append(receipt_id)
            scan_metadata.setdefault("asm_executor_receipt_id", receipt_id)
    return receipt_id


DEFAULT_MAX_DURATION_MINUTES = int(os.environ.get('SCAN_MAX_DURATION_DEFAULT_MINUTES', '120'))
SCAN_KILL_GRACE_SECONDS = int(os.environ.get('SCAN_KILL_GRACE_SECONDS', '10'))
SCAN_CANCEL_POLL_SECONDS = max(0.5, float(os.environ.get('SCAN_CANCEL_POLL_SECONDS', '2')))
SCAN_COOPERATIVE_CANCEL_GRACE_SECONDS = max(
    0.0,
    float(os.environ.get('SCAN_COOPERATIVE_CANCEL_GRACE_SECONDS', '2')),
)
RETEST_MAX_PARALLEL = max(1, int(os.environ.get("RETEST_MAX_PARALLEL", "2")))
RETEST_SLOT_KEY = os.environ.get("RETEST_SLOT_KEY", "retest:active_workers")
RETEST_SLOT_TTL_SECONDS = int(os.environ.get("RETEST_SLOT_TTL_SECONDS", "120"))
RETEST_REQUEUE_DELAY_SECONDS = int(os.environ.get("RETEST_REQUEUE_DELAY_SECONDS", "2"))
RETEST_QUEUE_MAX_RETRIES = max(1, int(os.environ.get("RETEST_QUEUE_MAX_RETRIES", "5")))
# Maximum wall-clock time to wait for a retest slot before marking verification failed.
RETEST_SLOT_WAIT_MAX_SECONDS = max(30, int(os.environ.get("RETEST_SLOT_WAIT_MAX_SECONDS", "900")))
# Maximum time budget for one AI verifier attempt per retest job. The AI
# verifier runs an agentic plan->execute->classify loop (60s per LLM call plus
# HTTP steps), so 120s was frequently too tight and the whole verification was
# discarded as a timeout instead of reaching a verdict. 240s gives it room.
RETEST_AI_BUDGET_SECONDS = max(15, int(os.environ.get("RETEST_AI_BUDGET_SECONDS", "240")))
# AI verification circuit breaker controls for transient upstream/provider failures.
RETEST_AI_CIRCUIT_KEY = os.environ.get("RETEST_AI_CIRCUIT_KEY", "retest:ai:circuit")
RETEST_AI_CIRCUIT_WINDOW_SECONDS = max(30, int(os.environ.get("RETEST_AI_CIRCUIT_WINDOW_SECONDS", "300")))
RETEST_AI_CIRCUIT_ERROR_THRESHOLD = max(1, int(os.environ.get("RETEST_AI_CIRCUIT_ERROR_THRESHOLD", "5")))
RETEST_AI_CIRCUIT_COOLDOWN_SECONDS = max(30, int(os.environ.get("RETEST_AI_CIRCUIT_COOLDOWN_SECONDS", "180")))
# Watchdog for stale retests stuck in running status.
RETEST_STALE_CHECK_INTERVAL_SECONDS = max(10, int(os.environ.get("RETEST_STALE_CHECK_INTERVAL_SECONDS", "30")))
RETEST_RUNNING_STALE_SECONDS = max(30, int(os.environ.get("RETEST_RUNNING_STALE_SECONDS", "600")))
RETEST_STALE_BATCH_SIZE = max(1, int(os.environ.get("RETEST_STALE_BATCH_SIZE", "25")))
RETEST_WATCHDOG_LOCK_KEY = os.environ.get("RETEST_WATCHDOG_LOCK_KEY", "retest:watchdog:lock")
RETEST_WATCHDOG_LOCK_SECONDS = max(10, int(os.environ.get("RETEST_WATCHDOG_LOCK_SECONDS", "30")))
_reservation_sweep_interval = int(
    os.environ.get("BUDGET_RESERVATION_SWEEP_INTERVAL_SECONDS", "30")
)
BUDGET_RESERVATION_SWEEP_INTERVAL_SECONDS = (
    0 if _reservation_sweep_interval <= 0 else max(10, _reservation_sweep_interval)
)
BUDGET_RESERVATION_SWEEP_TICK_TIMEOUT = 300.0  # a hung sweep gives up leadership
BUDGET_RESERVATION_SWEEP_BATCH_SIZE = max(
    1, min(1000, int(os.environ.get("BUDGET_RESERVATION_SWEEP_BATCH_SIZE", "100")))
)
AI_SETTINGS_KEY = os.environ.get("AI_SETTINGS_KEY", "settings:ai")
PARALLEL_SHARD_MAX_PER_PARENT = max(1, int(os.environ.get("PARALLEL_SHARD_MAX_PER_PARENT", "4")))
PARALLEL_SHARD_CONCURRENCY_HARD_MAX = max(
    PARALLEL_SHARD_MAX_PER_PARENT,
    int(os.environ.get("PARALLEL_SHARD_CONCURRENCY_HARD_MAX", "64")),
)
PARALLEL_SHARD_SLOT_TTL_SECONDS = max(
    300,
    int(os.environ.get("PARALLEL_SHARD_SLOT_TTL_SECONDS", str(8 * 60 * 60))),
)
PARALLEL_SHARD_REQUEUE_DELAY_SECONDS = max(1, int(os.environ.get("PARALLEL_SHARD_REQUEUE_DELAY_SECONDS", "2")))
DOMAIN_RATE_REQUEUE_DELAY_SECONDS = max(1, int(os.environ.get("DOMAIN_RATE_REQUEUE_DELAY_SECONDS", "60")))

# Verification policy: single source of truth for severity gates.
# Legacy env vars (AUTO_RETEST_MIN_SEVERITY, AI_VERIFY_MIN_SEVERITY) are still
# read as fallbacks inside VerificationPolicy.from_env().
_DEFAULT_POLICY = VerificationPolicy.from_env()

AUTO_RETEST_ON_SCAN_COMPLETE = _DEFAULT_POLICY.auto_retest_enabled
AUTO_RETEST_MIN_SEVERITY = _DEFAULT_POLICY.verification_min_severity
AUTO_RETEST_MAX_PER_SCAN = _DEFAULT_POLICY.auto_retest_max_per_scan
AUTO_RETEST_REQUESTED_BY = "auto_scan_policy"
# Verification Depth plan (B): stop auto-retesting a finding that has already been
# retested this many times without being proven, so a stubbornly-inconclusive finding
# can't consume the bounded retest budget every scan forever. Manual retests are
# unaffected; this only governs the automatic policy hook.
AUTO_RETEST_MAX_ATTEMPTS = int(os.environ.get("AUTO_RETEST_MAX_ATTEMPTS", "3"))

# AI verification (opt-in, Tier 2 after deterministic provers)
AI_VERIFY_ENABLED = os.environ.get("AI_VERIFY_ENABLED", "false").lower() in {"1", "true", "yes", "on"}
AI_VERIFY_URL = os.environ.get("AI_URL", "")
AI_VERIFY_API_KEY = os.environ.get("AI_API_KEY", "")
AI_VERIFY_MODEL = os.environ.get("AI_MODEL", "claude-sonnet-4-5-20250929")
AI_VERIFY_FALLBACK_MODEL = os.environ.get("AI_FALLBACK_MODEL", "")
AI_VERIFY_MAX_PER_SCAN = max(0, int(os.environ.get("AI_VERIFY_MAX_PER_SCAN", "10")))
AI_VERIFY_MIN_SEVERITY = _DEFAULT_POLICY.ai_escalation_min_severity
AI_VERIFY_USE_BROWSER = os.environ.get("AI_VERIFY_USE_BROWSER", "true").lower() in {"1", "true", "yes", "on"}
AI_SCAN_CLASSIFICATION_ENABLED = os.environ.get("AI_SCAN_CLASSIFICATION_ENABLED", "false").lower() in {
    "1", "true", "yes", "on"
}
AI_CLASSIFY_MIN_SEVERITY = os.environ.get("AI_CLASSIFY_MIN_SEVERITY", AI_VERIFY_MIN_SEVERITY).lower()

from retest_contract import SEVERITY_ORDER
try:
    from evidence_triage import (
        build_evidence_with_triage as _build_evidence_with_triage,
        redact_finding_evidence as _redact_finding_evidence,
    )
except ModuleNotFoundError as exc:
    if exc.name != "evidence_triage":
        raise
    from api.evidence_triage import (
        build_evidence_with_triage as _build_evidence_with_triage,
        redact_finding_evidence as _redact_finding_evidence,
    )

try:
    from scan_verification_state import scan_time_verification_fields as _scan_time_verification_fields_dict
except ModuleNotFoundError as exc:
    if exc.name != "scan_verification_state":
        raise
    from api.scan_verification_state import scan_time_verification_fields as _scan_time_verification_fields_dict

# Database pool (initialized in main)
db_pool = None
ASYNC_PG_ERROR = getattr(asyncpg, "PostgresError", Exception)


def _canonicalize_jsonish(value: Any) -> str | None:
    """Return a deterministic JSON string for an asyncpg JSONB cell or local dump.

    Used to compare stored vs. incoming finding evidence without false-positive
    diffs from JSONB key-order or whitespace changes.
    """
    if value is None:
        return None
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    if isinstance(value, str):
        try:
            return json.dumps(json.loads(value), sort_keys=True, separators=(",", ":"), default=str)
        except (TypeError, ValueError):
            return value
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _scan_time_verification_fields(finding: dict[str, Any]) -> tuple[str | None, str | None, float | None]:
    fields = _scan_time_verification_fields_dict(finding)
    if not fields:
        return None, None, None
    return (
        fields.get("last_verification_status"),
        fields.get("last_verification_verdict"),
        fields.get("last_verification_confidence"),
    )


def run_worker_preflight() -> None:
    """Fail fast when the container has an inconsistent scanner import graph."""
    reject_admission_signer_material()
    if os.environ.get("WORKER_PREFLIGHT_ENABLED", "true").lower() not in {"1", "true", "yes", "on"}:
        print("[preflight] worker preflight disabled", flush=True)
        return
    # Pay nuclei's whole-bundle template indexing here, not in the first scan action's wall.
    ensure_nuclei_template_index()

    try:
        try:
            from findings import apply_dast_precision_policy  # noqa: F401
        except ModuleNotFoundError as exc:
            if exc.name != "findings":
                raise
            from scanner.findings import apply_dast_precision_policy  # noqa: F401
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(
            "worker preflight failed: findings.apply_dast_precision_policy is unavailable"
        ) from exc

    timeout = int(os.environ.get("WORKER_PREFLIGHT_TIMEOUT_SECONDS", "30"))
    runtime_dir = Path("/app") if Path("/app/findings.py").exists() else Path(__file__).resolve().parent.parent / "scanner"

    def _run_check(label: str, cmd: list[str]) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            cmd,
            cwd=str(runtime_dir),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if result.returncode != 0:
            output = "\n".join(part for part in (result.stderr.strip(), result.stdout.strip()) if part)
            raise RuntimeError(
                f"worker preflight failed: {label} exited {result.returncode}: {output[:2000]}"
            )
        return result

    import_check = r"""
import hashlib
import importlib
import json
from pathlib import Path

required = {
    "constants": ["NUCLEI_PROMOTE_TEMPLATES", "SMART_SCAN_BUDGETS", "resolve_scan_budget"],
    "grading": ["grade"],
    "findings": ["normalize_finding", "deduplicate_findings", "apply_dast_precision_policy", "now_utc_iso"],
    "reporting": ["emit_config_findings"],
    "signals": ["extract_signals_from_nuclei"],
    # target_context is a top-level module imported by grading/findings/reporting.
    # It must be mounted/baked alongside them; listing it here turns a missing
    # mount into a clear preflight failure instead of a worker crash loop.
    "target_context": ["is_local_or_private_scan_target"],
}
report = {}
for module_name, symbols in required.items():
    module = importlib.import_module(module_name)
    missing = [symbol for symbol in symbols if not hasattr(module, symbol)]
    if missing:
        raise RuntimeError(f"{module_name} missing symbols: {', '.join(missing)}")
    path = Path(getattr(module, "__file__", "")).resolve()
    digest = hashlib.sha256(path.read_bytes()).hexdigest()[:16] if path.exists() else None
    report[module_name] = {"file": str(path), "sha256_16": digest}
print(json.dumps(report, sort_keys=True))
"""
    module_result = _run_check("scanner module symbol check", [sys.executable, "-c", import_check])
    module_summary = module_result.stdout.strip()
    if module_summary:
        print(f"[preflight] scanner module symbols passed: {module_summary}", flush=True)


def get_redis():
    try:
        from runtime.redis_pool import get_pooled_redis
    except ModuleNotFoundError:
        from api.runtime.redis_pool import get_pooled_redis
    return get_pooled_redis(
        REDIS_URL,
        socket_timeout=WORKER_REDIS_SOCKET_TIMEOUT_SECONDS,
        socket_connect_timeout=10,
        redis_module=redis,
    )


def _published_scanner_version() -> str | None:
    """Development build label published by the API from its live checkout.

    Official images ignore this fallback in favor of their baked release manifest.
    """
    try:
        v = get_redis().get("shakerscan:scanner_version")
        if v:
            return v.decode() if isinstance(v, (bytes, bytearray)) else str(v)
    except Exception:
        pass
    return None


def _is_truthy(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _normalize_severity(value: Any, default: str = "high") -> str:
    severity = str(value or "").strip().lower()
    if severity in SEVERITY_ORDER:
        return severity
    return default


def _decode_redis_hash(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    decoded: dict[str, str] = {}
    for key, value in raw.items():
        if isinstance(key, bytes):
            key = key.decode("utf-8", errors="ignore")
        if isinstance(value, bytes):
            value = value.decode("utf-8", errors="ignore")
        decoded[str(key)] = str(value)
    return decoded


def _load_runtime_ai_settings() -> dict[str, Any]:
    shared_ai_url = os.environ.get("AI_URL", "")
    shared_ai_key = os.environ.get("AI_API_KEY", "")
    shared_ai_model = os.environ.get("AI_MODEL", "")
    shared_ai_fallback = os.environ.get("AI_FALLBACK_MODEL", "")

    settings: dict[str, Any] = {
        "ai_url": shared_ai_url,
        "ai_api_key": shared_ai_key,
        "ai_model": shared_ai_model,
        "ai_model_fallback": shared_ai_fallback,
        "ai_mask_host": os.environ.get("AI_MASK_HOST", "example.com"),
        "ai_verify_enabled": AI_VERIFY_ENABLED,
        "ai_verify_url": shared_ai_url,
        "ai_verify_api_key": shared_ai_key,
        "ai_verify_model": shared_ai_model,
        "ai_verify_model_fallback": shared_ai_fallback,
        "ai_verify_min_severity": os.environ.get("AI_VERIFY_MIN_SEVERITY", AI_VERIFY_MIN_SEVERITY),
        "ai_scan_classification_enabled": _is_truthy(
            os.environ.get("AI_SCAN_CLASSIFICATION_ENABLED", "false"),
            default=AI_SCAN_CLASSIFICATION_ENABLED,
        ),
        "ai_classify_min_severity": os.environ.get("AI_CLASSIFY_MIN_SEVERITY", AI_CLASSIFY_MIN_SEVERITY),
        "auto_retest_on_scan_complete": AUTO_RETEST_ON_SCAN_COMPLETE,
        "auto_retest_min_severity": os.environ.get("AUTO_RETEST_MIN_SEVERITY", AUTO_RETEST_MIN_SEVERITY),
        "auto_retest_max_per_scan": max(0, int(os.environ.get("AUTO_RETEST_MAX_PER_SCAN", str(AUTO_RETEST_MAX_PER_SCAN)))),
        "verification_min_severity": os.environ.get(
            "VERIFICATION_MIN_SEVERITY",
            os.environ.get("AUTO_RETEST_MIN_SEVERITY", AUTO_RETEST_MIN_SEVERITY),
        ),
        "ai_escalation_min_severity": os.environ.get(
            "AI_ESCALATION_MIN_SEVERITY",
            os.environ.get("AI_VERIFY_MIN_SEVERITY", AI_VERIFY_MIN_SEVERITY),
        ),
        "proof_required_for_smart": _is_truthy(
            os.environ.get("PROOF_REQUIRED_FOR_SMART", "false"),
            default=False,
        ),
        "auto_fp_on_retest": _is_truthy(
            os.environ.get("AUTO_FP_ON_RETEST", "false"),
            default=False,
        ),
        "auto_fp_min_confidence": os.environ.get("AUTO_FP_MIN_CONFIDENCE", "0.9"),
    }
    try:
        r = get_redis()
        from runtime.ai_settings_secrets import load_settings
        overrides = load_settings(r, AI_SETTINGS_KEY)
    except Exception:
        overrides = {}

    for key in (
        "ai_url",
        "ai_api_key",
        "ai_model",
        "ai_model_fallback",
        "ai_mask_host",
        "ai_verify_min_severity",
        "ai_escalation_min_severity",
        "ai_classify_min_severity",
        "auto_retest_min_severity",
        "verification_min_severity",
    ):
        if key in overrides:
            settings[key] = overrides.get(key) or ""
    if "ai_api_key" not in overrides:
        # No saved key: the environment key is used only for the environment's own provider.
        try:
            from ai_provider_key import shared_key_for
        except ModuleNotFoundError:  # package-style local imports
            from api.ai_provider_key import shared_key_for

        settings["ai_api_key"] = shared_key_for(settings["ai_url"])
        settings["ai_verify_api_key"] = shared_key_for(settings["ai_verify_url"])

    # The UI presents a single "Shared Provider" whose model is authoritative for
    # retest verification ("Retest AI uses the shared provider settings"). The
    # verify-specific fields are seeded from env (AI_MODEL / AI_FALLBACK_MODEL),
    # so without this a stale env model silently overrides the saved one for
    # retests even though the UI/Redis shows the new model. Mirror the
    # Redis-configured shared model onto the verify fields so what you save wins.
    if "ai_model" in overrides:
        settings["ai_verify_model"] = settings["ai_model"]
    if "ai_model_fallback" in overrides:
        settings["ai_verify_model_fallback"] = settings["ai_model_fallback"]

    if "ai_verify_enabled" in overrides:
        settings["ai_verify_enabled"] = _is_truthy(overrides.get("ai_verify_enabled"), default=AI_VERIFY_ENABLED)
    if "auto_retest_on_scan_complete" in overrides:
        settings["auto_retest_on_scan_complete"] = _is_truthy(
            overrides.get("auto_retest_on_scan_complete"),
            default=AUTO_RETEST_ON_SCAN_COMPLETE,
        )
    if "ai_scan_classification_enabled" in overrides:
        settings["ai_scan_classification_enabled"] = _is_truthy(
            overrides.get("ai_scan_classification_enabled"),
            default=AI_SCAN_CLASSIFICATION_ENABLED,
        )
    if "proof_required_for_smart" in overrides:
        settings["proof_required_for_smart"] = _is_truthy(
            overrides.get("proof_required_for_smart"),
            default=False,
        )
    if "auto_fp_on_retest" in overrides:
        settings["auto_fp_on_retest"] = _is_truthy(
            overrides.get("auto_fp_on_retest"),
            default=False,
        )
    if "auto_fp_min_confidence" in overrides:
        settings["auto_fp_min_confidence"] = overrides.get("auto_fp_min_confidence")
    if "auto_retest_max_per_scan" in overrides:
        try:
            settings["auto_retest_max_per_scan"] = max(0, int(str(overrides.get("auto_retest_max_per_scan") or "0")))
        except (TypeError, ValueError):
            settings["auto_retest_max_per_scan"] = AUTO_RETEST_MAX_PER_SCAN

    # Canonicalize verification thresholds through shared policy.
    policy = VerificationPolicy.from_env(overrides=settings)
    settings["auto_retest_on_scan_complete"] = policy.auto_retest_enabled
    settings["auto_retest_max_per_scan"] = policy.auto_retest_max_per_scan
    settings["proof_required_for_smart"] = policy.proof_required_for_smart
    settings["auto_fp_on_retest"] = policy.auto_fp_on_retest
    settings["auto_fp_min_confidence"] = policy.auto_fp_min_confidence
    settings["verification_min_severity"] = policy.verification_min_severity
    settings["auto_retest_min_severity"] = policy.verification_min_severity
    settings["ai_escalation_min_severity"] = policy.ai_escalation_min_severity
    settings["ai_verify_min_severity"] = policy.ai_escalation_min_severity

    if "ai_classify_min_severity" not in overrides:
        settings["ai_classify_min_severity"] = settings["ai_verify_min_severity"]
    classify_severity = str(settings.get("ai_classify_min_severity") or settings["ai_verify_min_severity"]).lower()
    if classify_severity not in SEVERITY_ORDER:
        classify_severity = settings["ai_verify_min_severity"]
    settings["ai_classify_min_severity"] = classify_severity
    return settings


_MANAGED_SCAN_AUTH_OPTION_KEYS = {
    "user1": {"authorization_header": "auth_header", "cookie": "auth_cookies"},
    "user2": {"authorization_header": "user2_header", "cookie": "user2_cookies"},
}


async def _hydrate_managed_scan_credentials(options: dict[str, Any], scan_id: str) -> dict[str, Any]:
    """Resolve target-bound managed credentials in worker memory only."""
    hydrated = dict(options or {})
    raw_refs = hydrated.pop("managed_credential_profiles", None)
    if not isinstance(raw_refs, list) or not raw_refs:
        return hydrated

    refs = [dict(item) for item in raw_refs if isinstance(item, dict)][:2]
    states = [str(item.get("auth_state") or "") for item in refs]
    profile_ids = [str(item.get("profile_id") or "") for item in refs]
    if len(states) != len(set(states)) or not all(state in _MANAGED_SCAN_AUTH_OPTION_KEYS for state in states):
        raise ValueError("invalid managed credential profile references")
    if len(profile_ids) != len(set(profile_ids)):
        raise ValueError("user1 and user2 managed credential profiles must be distinct")
    try:
        profile_uuids = [uuid.UUID(value) for value in profile_ids]
        scan_uuid = uuid.UUID(str(scan_id))
    except ValueError as exc:
        raise ValueError("invalid managed credential profile id") from exc

    async with db_pool.acquire() as conn:
        rows = await conn.fetch(
            """
            SELECT cp.id, cp.auth_kind, cp.secret_value
            FROM scans s
            JOIN target_credential_profiles cp ON cp.target_id = s.target_id
            WHERE s.id = $1
              AND cp.id = ANY($2::uuid[])
              AND cp.is_active = true
              AND (cp.expires_at IS NULL OR cp.expires_at > NOW())
            """,
            scan_uuid,
            profile_uuids,
        )
    profiles = {str(row["id"]): dict(row) for row in rows}
    resolved: list[dict[str, str]] = []
    for ref in refs:
        auth_state = str(ref.get("auth_state"))
        profile_id = str(ref.get("profile_id"))
        row = profiles.get(profile_id)
        if row is None:
            raise ValueError(f"managed credential profile unavailable for {auth_state}")
        auth_kind = str(row.get("auth_kind") or "")
        expected_key = _MANAGED_SCAN_AUTH_OPTION_KEYS[auth_state].get(auth_kind)
        if not expected_key or str(ref.get("option_key") or "") != expected_key:
            raise ValueError(f"managed credential profile kind mismatch for {auth_state}")
        secret = str(decrypt_secret(row.get("secret_value")) or "")
        if not secret or secret.startswith("enc:fernet:") or "\r" in secret or "\n" in secret:
            raise ValueError(f"managed credential profile could not be decrypted for {auth_state}")
        if not hydrated.get(expected_key):
            hydrated[expected_key] = secret
        resolved.append({"auth_state": auth_state, "profile_id": profile_id, "option_key": expected_key})
    hydrated["resolved_credential_profiles"] = resolved
    return hydrated


async def _hydrate_generic_scan_credentials(
    options: dict[str, Any], scan_id: str,
) -> dict[str, Any]:
    """Resolve admitted generic profiles after worker-side target/approval validation."""
    hydrated = dict(options or {})
    # Keep the content-free references available to canonical continuation and
    # shard compilers after the secret values have been resolved in memory.
    raw_refs = hydrated.get("credential_profile_refs")
    if not isinstance(raw_refs, list) or not raw_refs:
        return hydrated
    if (
        _auth_value_is_present(hydrated.get("managed_credential_profiles"))
        or _auth_value_is_present(hydrated.get("authentication"))
        or any(
            _auth_value_is_present(hydrated.get(key))
            for key in SCANNER_AUTH_CONFIG_KEYS
        )
    ):
        raise ScanCredentialError(
            "generic Scan credential references cannot be combined with another authentication path"
        )
    refs = [dict(item) for item in raw_refs if isinstance(item, Mapping)]
    if len(refs) != len(raw_refs) or not 1 <= len(refs) <= 2:
        raise ScanCredentialError("generic Scan credential references are invalid")
    profile_ids = [str(item.get("profile_id") or "") for item in refs]
    lanes = [str(item.get("scan_lane") or "") for item in refs]
    if len(profile_ids) != len(set(profile_ids)) or len(lanes) != len(set(lanes)):
        raise ScanCredentialError("generic Scan credential references are ambiguous")
    if any(lane not in {"primary", "secondary"} for lane in lanes):
        raise ScanCredentialError("generic Scan credential lane is invalid")
    planned_principal_lane = str(
        hydrated.get("parallel_principal_lane") or "comparison"
    ).strip().lower()
    expected_lanes = {
        "primary": {"primary"},
        "secondary": {"secondary"},
        "comparison": set(lanes),
        "service": set(lanes),
    }.get(planned_principal_lane)
    if expected_lanes is None or set(lanes) != expected_lanes:
        raise ScanCredentialError(
            "generic Scan credential references differ from the planned principal lane"
        )
    try:
        scan_uuid = uuid.UUID(str(scan_id))
        for profile_id in profile_ids:
            uuid.UUID(profile_id)
    except (TypeError, ValueError, AttributeError) as exc:
        raise ScanCredentialError("generic Scan credential reference UUID is invalid") from exc

    target_kind = str(hydrated.get("credential_target_kind", "") or "").strip().lower()
    action_name = str(hydrated.get("credential_action_name", "") or "").strip()
    if target_kind not in {"web", "api", "network"} or not action_name:
        raise ScanCredentialError("generic Scan credential authority is incomplete")

    async with db_pool.acquire() as conn:
        row = await conn.fetchrow(
            """SELECT s.target_id, s.target_url, t.root_domain
               FROM scans s JOIN targets t ON t.id=s.target_id
               WHERE s.id=$1""",
            scan_uuid,
        )
        if not row:
            raise ScanCredentialError("generic Scan credential target is unavailable")
        target_url = str(row["target_url"] or "")
        parsed = urllib.parse.urlsplit(target_url)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise ScanCredentialError("generic Scan credential target URL is invalid")
        origin = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
        guard = (
            dict(hydrated.get("runtime_scope_guard") or {})
            if isinstance(hydrated.get("runtime_scope_guard"), Mapping) else {}
        )
        # A legacy spanning root (co.uk) is recomputed from the host, never kept or widened.
        roots = binding_roots(guard.get("allowed_root_domains"), row["root_domain"], parsed.hostname)
        target = TargetBinding(
            target_id=str(row["target_id"]),
            target_kind=target_kind,
            canonical_host=parsed.hostname,
            allowed_origins=(origin,),
            allowed_root_domains=roots,
            environment=str(guard.get("environment") or "unknown"),
            scope_receipt_id=str(hydrated.get("scope_receipt_id") or "") or None,
        )
        authority = await validate_worker_credential_authority(
            conn,
            owner_kind="scan",
            owner_id=scan_id,
            target=target,
            approval_receipt_id=hydrated.get("approval_receipt_id"),
            scope_receipt_id=hydrated.get("scope_receipt_id"),
            action_name=action_name,
        )
        resolver = WorkerCredentialResolver()
        resolved_refs: list[dict[str, Any]] = []
        for ref in refs:
            try:
                expected_version = int(ref.get("profile_version") or 0)
            except (TypeError, ValueError) as exc:
                raise ScanCredentialError(
                    "generic Scan credential profile version is invalid"
                ) from exc
            if expected_version < 1:
                raise ScanCredentialError("generic Scan credential profile version is invalid")
            expected_allowed = tuple(
                str(item) for item in ref.get("allowed_capabilities") or ()
                if str(item)
            )
            resolution_capability = str(
                ref.get("credential_resolution_capability")
                or scan_credential_resolution_capability(
                    expected_allowed, auth_kind=str(ref.get("auth_kind") or ""),
                )
                or ""
            )
            if not resolution_capability:
                raise ScanCredentialError(
                    "generic Scan credential has no semantic execution authority"
                )
            async with resolver.resolve(
                conn,
                profile_id=ref["profile_id"],
                target=target,
                capability=resolution_capability,
                authority=authority,
                expected_version=expected_version,
                expected_record_version=ref.get("credential_record_version"),
                expected_principal_slot=str(ref.get("principal_slot") or ""),
            ) as resolved:
                profile = resolved.profile
                if (
                    profile.current_version != expected_version
                    or profile.auth_kind != str(ref.get("auth_kind") or "")
                    or profile.principal_slot != str(ref.get("principal_slot") or "")
                    or not target_kinds_share_asset(profile.target_kind, target_kind)
                    or tuple(profile.allowed_capabilities) != expected_allowed
                ):
                    raise ScanCredentialError(
                        "generic Scan credential changed after admission"
                    )
                admitted_lane = str(ref["scan_lane"])
                # A principal-isolated secondary partition runs that exact
                # profile as the child scanner's primary session. This
                # worker-private adapter never changes the persisted reference
                # or exposes the resolved secret in the canonical queue job.
                executor_lane = (
                    "primary"
                    if planned_principal_lane == "secondary"
                    and admitted_lane == "secondary"
                    else admitted_lane
                )
                hydrated = bind_resolved_scan_credential(
                    hydrated, resolved, scan_lane=executor_lane,
                )
                resolved_refs.append({
                    **resolved.receipt_metadata(),
                    "scan_lane": admitted_lane,
                    "planned_principal_lane": planned_principal_lane,
                    "allowed_capabilities": list(expected_allowed),
                    "credential_resolution_capability": resolution_capability,
                })
    hydrated["resolved_credential_profiles"] = resolved_refs
    return hydrated


def _hydrate_scan_private_state_key(options: Mapping[str, Any]) -> dict[str, Any]:
    """Open the per-Scan checkpoint key only inside the executing worker."""
    hydrated = dict(options)
    encrypted = hydrated.get(SCAN_PRIVATE_STATE_KEY_OPTION)
    if not encrypted:
        return hydrated
    raw = decrypt_secret(encrypted)
    if not raw:
        raise ScanPrivateStateError("Scan private-state key is unavailable")
    hydrated[SCAN_PRIVATE_STATE_KEY_OPTION] = validate_scan_private_state_key(raw)
    return hydrated


async def _hydrate_device_scan_credentials(options: dict[str, Any], scan_id: str) -> dict[str, Any]:
    from devices.worker_inputs import hydrate_device_scan_credentials
    return await hydrate_device_scan_credentials(options, scan_id, pool=db_pool,
        ssh_daily_cap=DEVICE_SSH_AUTH_DAILY_FAILURE_CAP,
        ssh_cooldown_seconds=DEVICE_SSH_AUTH_COOLDOWN_SECONDS, utc_now=utc_now)


async def _hydrate_device_request_collections(options: dict[str, Any], scan_id: str) -> dict[str, Any]:
    from devices.worker_inputs import hydrate_device_request_collections
    return await hydrate_device_request_collections(options, scan_id, pool=db_pool)


async def _persist_device_credential_attempts(result: dict[str, Any], scan_id: str) -> None:
    """Persist bounded authentication outcomes without retaining any credential value."""
    posture = result.get("device_posture") if isinstance(result.get("device_posture"), dict) else {}
    attempts: dict[str, str] = {}
    for service in posture.get("services") or []:
        ssh = service.get("ssh") if isinstance(service, dict) and isinstance(service.get("ssh"), dict) else {}
        profile_id = str(ssh.get("credential_profile_id") or "")
        if not profile_id or not ssh.get("authentication_attempted"):
            continue
        attempts[profile_id] = (
            "succeeded" if ssh.get("authentication_succeeded")
            else "rejected" if "rejected" in str(ssh.get("authentication_error") or "")
            else "error"
        )
    children = posture.get("web_dast_children") if isinstance(posture.get("web_dast_children"), dict) else {}
    for child in children.get("children") or []:
        if not isinstance(child, dict) or not child.get("credentials_attempted"):
            continue
        profile_id = str(child.get("credential_profile_id") or "")
        if profile_id:
            attempts[profile_id] = "succeeded" if child.get("authenticated") else "rejected"
    if not attempts:
        return
    try:
        scan_uuid = uuid.UUID(str(scan_id))
        profile_ids = [uuid.UUID(profile_id) for profile_id in attempts]
    except ValueError:
        return
    async with db_pool.acquire() as conn:
        device_target_id = await conn.fetchval("SELECT device_target_id FROM scans WHERE id=$1", scan_uuid)
        if not device_target_id:
            return
        for profile_id in profile_ids:
            await conn.execute(
                """INSERT INTO device_credential_attempts (
                       device_target_id, credential_profile_id, scan_id, outcome
                   ) SELECT $1,$2,$3,$4
                     WHERE EXISTS (
                       SELECT 1 FROM device_credential_profiles
                       WHERE id=$2 AND device_target_id=$1
                     )
                   ON CONFLICT (scan_id, credential_profile_id) DO UPDATE
                   SET outcome=EXCLUDED.outcome, attempted_at=NOW()""",
                device_target_id, profile_id, scan_uuid, attempts[str(profile_id)],
            )


AI_GATE_CREDENTIAL_CAPABILITY = "ai_gate.scan"


def _ai_gate_runtime_credential(resolved: Any) -> dict[str, Any]:
    kind = resolved.profile.auth_kind
    if kind == "query_parameter":
        material = resolved.query_parameter()
        return {
            "auth_kind": "query_param",
            "header_name": material.name,
            "secret": material.value,
            "metadata_json": {"param_name": material.name},
        }
    material = resolved.immediate_http()
    if kind == "authorization_header":
        return {
            "auth_kind": "custom_header",
            "header_name": "Authorization",
            "secret": material.secret,
            "metadata_json": {},
        }
    if kind == "bearer_token":
        return {
            "auth_kind": "bearer",
            "header_name": "Authorization",
            "secret": material.secret,
            "metadata_json": {},
        }
    if kind == "api_key_header":
        return {
            "auth_kind": "api_key_header",
            "header_name": material.header_name,
            "secret": material.secret,
            "metadata_json": {},
        }
    if kind == "cookie":
        return {
            "auth_kind": "cookie",
            "header_name": "Cookie",
            "secret": material.secret,
            "metadata_json": {},
        }
    if kind == "basic_auth":
        return {
            "auth_kind": "basic_auth",
            "header_name": "Authorization",
            "secret": f"{material.username or ''}:{material.secret or ''}",
            "metadata_json": {},
        }
    if kind == "custom_headers":
        return {
            "auth_kind": "multi_header",
            "header_name": None,
            "secret": None,
            "metadata_json": {
                "headers": [
                    {"name": name, "value": value}
                    for name, value in sorted(material.custom_headers.items())
                ],
            },
        }
    raise CredentialResolutionError(
        "AI Gate credential authentication kind is not executable"
    )


def _validate_ai_gate_resolved_ref(resolved: Any, ref: Mapping[str, Any]) -> None:
    try:
        expected_version = int(ref.get("profile_version") or 0)
    except (TypeError, ValueError) as exc:
        raise CredentialResolutionError(
            "AI Gate credential profile version is invalid"
        ) from exc
    if (
        expected_version < 1
        or resolved.profile.current_version != expected_version
        or resolved.profile.auth_kind != str(ref.get("auth_kind") or "")
        or resolved.profile.principal_slot != str(ref.get("principal_slot") or "")
        or str(ref.get("source") or "") != "credential_profiles"
    ):
        raise CredentialResolutionError(
            "AI Gate credential changed after admission"
        )


def _ai_gate_target_binding(
    hydrated: Mapping[str, Any],
    ai_target: Mapping[str, Any],
    target_id: str,
) -> TargetBinding:
    endpoint_url = str(ai_target.get("endpoint_url") or "")
    parsed = urllib.parse.urlsplit(endpoint_url)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise CredentialResolutionError("AI Gate target URL is invalid")
    guard = (
        dict(hydrated.get("runtime_scope_guard") or {})
        if isinstance(hydrated.get("runtime_scope_guard"), Mapping)
        else {}
    )
    roots = binding_roots(guard.get("allowed_root_domains"), None, parsed.hostname)
    origins = tuple(
        str(item).strip().lower().rstrip("/")
        for item in guard.get("allowed_origins") or ()
        if str(item).strip()
    ) or (f"{parsed.scheme.lower()}://{parsed.netloc.lower()}",)
    addresses = tuple(
        str(item).strip()
        for item in guard.get("allowed_addresses") or ()
        if str(item).strip()
    )
    return TargetBinding(
        target_id=target_id,
        target_kind="api",
        canonical_host=parsed.hostname,
        allowed_origins=origins,
        allowed_addresses=addresses,
        allowed_root_domains=roots,
        environment=str(guard.get("environment") or "unknown"),
        scope_receipt_id=str(hydrated.get("scope_receipt_id") or "") or None,
    )


@asynccontextmanager
async def _hydrate_ai_gate_options(
    options: dict[str, Any], scan_id: str,
):
    hydrated = dict(options)
    ai_target = dict(hydrated.get("ai_target") or {})
    if not ai_target:
        yield hydrated
        return
    target_id = str(ai_target.get("id") or hydrated.get("ai_target_id") or "")
    try:
        uuid.UUID(target_id)
        uuid.UUID(str(scan_id))
    except (TypeError, ValueError, AttributeError) as exc:
        raise CredentialResolutionError("AI Gate credential authority is invalid") from exc

    default_ref = ai_target.pop("credential_profile_ref", None)
    legacy_ref = ai_target.pop("credential_ref", None)
    principal_refs = ai_target.pop("principal_refs", [])
    if legacy_ref and isinstance(legacy_ref, Mapping) and legacy_ref.get("configured"):
        raise CredentialResolutionError(
            "legacy AI Gate credential references are no longer executable"
        )
    if not isinstance(principal_refs, list) or any(
        not isinstance(item, Mapping) for item in principal_refs
    ):
        raise CredentialResolutionError("AI Gate principal references are invalid")
    has_credentials = isinstance(default_ref, Mapping) or any(
        isinstance(item.get("credential_profile_ref"), Mapping)
        for item in principal_refs
    )
    if any(
        item.get("credential_configured")
        and not isinstance(item.get("credential_profile_ref"), Mapping)
        for item in principal_refs
    ):
        raise CredentialResolutionError(
            "legacy AI Gate principal credentials are no longer executable"
        )

    ai_target["credential"] = {
        "auth_kind": "none", "header_name": None, "secret": None, "metadata_json": {},
    }
    ai_target["principals"] = [
        {
            "id": str(item.get("id") or ""),
            "label": item.get("label"),
            "role": item.get("role") or "attacker",
            "tenant_id": item.get("tenant_id"),
            "metadata_json": dict(item.get("metadata_json") or {}),
            "credential": {
                "auth_kind": "none", "header_name": None, "secret": None,
                "metadata_json": {},
            },
        }
        for item in principal_refs
    ]
    hydrated["ai_target"] = ai_target
    action_name = str(hydrated.pop("credential_action_name", "") or "").strip()

    resolver = WorkerCredentialResolver()
    try:
        async with AsyncExitStack() as stack:
            if has_credentials:
                if db_pool is None or not action_name:
                    raise CredentialResolutionError(
                        "AI Gate credential authority is incomplete"
                    )
                target = _ai_gate_target_binding(hydrated, ai_target, target_id)
                conn = await stack.enter_async_context(db_pool.acquire())
                authority = await validate_worker_credential_authority(
                    conn,
                    owner_kind="scan",
                    owner_id=scan_id,
                    target=target,
                    approval_receipt_id=hydrated.get("approval_receipt_id"),
                    scope_receipt_id=hydrated.get("scope_receipt_id"),
                    action_name=action_name,
                )
                if isinstance(default_ref, Mapping):
                    resolved = await stack.enter_async_context(resolver.resolve(
                        conn,
                        profile_id=default_ref.get("profile_id"),
                        target=target,
                        capability=AI_GATE_CREDENTIAL_CAPABILITY,
                        authority=authority,
                    ))
                    _validate_ai_gate_resolved_ref(resolved, default_ref)
                    ai_target["credential"] = _ai_gate_runtime_credential(resolved)
                for index, item in enumerate(principal_refs):
                    profile_ref = item.get("credential_profile_ref")
                    if not isinstance(profile_ref, Mapping):
                        continue
                    resolved = await stack.enter_async_context(resolver.resolve(
                        conn,
                        profile_id=profile_ref.get("profile_id"),
                        target=target,
                        capability=AI_GATE_CREDENTIAL_CAPABILITY,
                        authority=authority,
                    ))
                    _validate_ai_gate_resolved_ref(resolved, profile_ref)
                    ai_target["principals"][index]["credential"] = (
                        _ai_gate_runtime_credential(resolved)
                    )

            ai_runtime = _load_runtime_ai_settings()
            if ai_runtime.get("ai_url") and ai_runtime.get("ai_api_key"):
                hydrated.setdefault("ai_url", ai_runtime.get("ai_url"))
                hydrated.setdefault("ai_api_key", ai_runtime.get("ai_api_key"))
                hydrated.setdefault(
                    "ai_model", ai_runtime.get("ai_model") or "gpt-4o-mini"
                )
                hydrated.setdefault(
                    "ai_model_fallback",
                    ai_runtime.get("ai_model_fallback") or "",
                )
            yield hydrated
    finally:
        ai_target.pop("credential", None)
        for principal in ai_target.get("principals") or []:
            if isinstance(principal, dict):
                principal.pop("credential", None)


def _int_env(name: str, default: int) -> int:
    try:
        raw = os.environ.get(name)
        return int(raw) if raw is not None and raw != "" else default
    except (TypeError, ValueError):
        return default


async def init_db():
    """Initialize database connection pool."""
    global db_pool
    db_pool_min = _int_env("DB_POOL_MIN_SIZE", 1)
    db_pool_max = _int_env("DB_POOL_MAX_SIZE", 4)
    db_statement_timeout_ms = _int_env("DB_STATEMENT_TIMEOUT_MS", 60000)

    # Per-worker statement timeout, longer than the API default because save_findings can run a
    # tight loop of inserts under heavy churn. A session default, so the release reset keeps it.
    db_pool = await asyncpg.create_pool(
        DATABASE_URL,
        min_size=db_pool_min,
        max_size=db_pool_max,
        **statement_timeout_pool_options(db_statement_timeout_ms),
    )
    with unbounded_statements():
        await run_schema_migrations(db_pool, redis_provider=get_redis)


def _scan_cancel_requested(scan_id: str | None, redis_client: Any | None = None) -> bool:
    if not scan_id:
        return False
    if str(os.environ.get("SHAKERSCAN_BROKER_LEASE") or "").strip().lower() in {"1", "true", "yes", "on"}:
        return (RESULTS_DIR / f"{scan_id}_cancel").exists()
    try:
        client = redis_client or shared_client(get_redis)
        return bool(client.get(f"scan:{scan_id}:cancel"))
    except Exception:
        return False


def _signal_scanner_cancel_file(cancel_file: str | None) -> None:
    if not cancel_file:
        return
    try:
        path = Path(cancel_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("1\n", encoding="utf-8")
    except Exception:
        pass


def _descendant_process_group_ids(root_pid: int, proc_root: str = "/proc") -> set[int]:
    """Best-effort PGIDs of all live descendants of ``root_pid`` (Linux ``/proc``); empty set on any
    failure, including non-Linux hosts that have no ``/proc``.

    Scanner tools run in their OWN session (scanner_tools/common.py starts each with
    ``start_new_session=True`` so the in-scanner cooperative watcher can reap grandchildren), which
    places them OUTSIDE scanner.py's process group. The force-kill backstop must therefore reach those
    separate groups explicitly. Callers enumerate BEFORE killing the scanner so the process tree is
    still intact — once the parent is reaped its descendants reparent to init and the link is lost.
    """
    try:
        children: dict[int, list[int]] = {}
        pid_pgid: dict[int, int] = {}
        for entry in os.listdir(proc_root):
            if not entry.isdigit():
                continue
            try:
                with open(os.path.join(proc_root, entry, "stat"), "r") as handle:
                    # "pid (comm) state ppid pgrp ..." — comm may contain spaces/parens, so split
                    # after the final ") " to reach the fixed positional fields.
                    after = handle.read().rsplit(") ", 1)[1].split()
                ppid = int(after[1])
                pgrp = int(after[2])
            except (OSError, ValueError, IndexError):
                continue
            pid = int(entry)
            children.setdefault(ppid, []).append(pid)
            pid_pgid[pid] = pgrp
    except OSError:
        return set()

    pgids: set[int] = set()
    seen: set[int] = set()
    stack = list(children.get(root_pid, []))
    while stack:
        pid = stack.pop()
        if pid in seen:
            continue
        seen.add(pid)
        if pid in pid_pgid:
            pgids.add(pid_pgid[pid])
        stack.extend(children.get(pid, []))
    return pgids


# High-signal scanner stderr lines to mirror to the worker's stdout (so
# `docker compose logs worker -f` shows live scan progress). The full stderr is
# still buffered to Redis (the /scans/{id}/logs API) and dumped on completion;
# this only adds REAL-TIME visibility for the lines that matter when debugging a
# scan: phase markers, discovery/ingestion, the endpoint-scoped detectors, and
# errors. Set SHAKERSCAN_STREAM_SCANNER_LOGS=1 to mirror EVERY stderr line.
_SCANNER_LOG_FORWARD_RE = re.compile(
    r"\[(scanner|smart|discovery|bola|asm|nuclei)\]"
    r"|from OpenAPI|Auto-discovered OpenAPI|data_exposure|webhook_checks"
    r"|\bERROR\b|Traceback|\bWARN(?:ING)?\b|timed out|Exceeded max"
    r"|signature[- ]?bypass|exposure finding",
    re.IGNORECASE,
)
_STREAM_ALL_SCANNER_LOGS = str(os.environ.get("SHAKERSCAN_STREAM_SCANNER_LOGS", "")).strip().lower() in {"1", "true", "yes", "on"}

# --- Memory-aware scan admission control -----------------------------------
# Bound how many memory-heavy scanner subprocesses run AT ONCE across the whole
# fleet, so scaling to a large worker count (good for queue throughput) cannot
# OOM the Docker VM. Idle workers are cheap (~37MB); the real cost is concurrent
# ACTIVE scans (2-4GB each). A lease-based Redis semaphore caps concurrency to a
# value the API derives from Docker RAM and publishes to MAX_ACTIVE_SCANS_KEY.
# Standalone installs retain the historical best-effort fallback. Joined fleet
# nodes fail closed when Redis cannot authorize a slot or when the bounded wait
# expires; a remote node must never turn a control-plane partition into uncapped
# target pressure or memory use. Lease expiry frees a crashed holder's slot.
ACTIVE_SCAN_SLOTS_KEY = "shakerscan:active_scan_slots"
MAX_ACTIVE_SCANS_KEY = "shakerscan:max_active_scans"
_SCAN_SLOT_TTL_SECONDS = max(300, int(os.environ.get("SHAKERSCAN_SCAN_SLOT_TTL_SECONDS", "5400")))
_SCAN_SLOT_MAX_WAIT_SECONDS = max(0, int(os.environ.get("SHAKERSCAN_SCAN_SLOT_MAX_WAIT_SECONDS", "1800")))
_SCAN_SLOT_POLL_SECONDS = 3.0
_SCAN_SLOT_LUA = """
redis.call('ZREMRANGEBYSCORE', KEYS[1], 0, tonumber(ARGV[1]))
if redis.call('ZCARD', KEYS[1]) < tonumber(ARGV[3]) then
  redis.call('ZADD', KEYS[1], tonumber(ARGV[1]) + tonumber(ARGV[2]), ARGV[4])
  redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2]) + 600)
  return 1
end
return 0
"""


class FleetAdmissionUnavailable(RuntimeError):
    """The control plane could not authorize a fleet worker to start a scan."""


def _fleet_limits_required() -> bool:
    explicit = str(os.environ.get("SHAKERSCAN_ENFORCE_FLEET_LIMITS") or "").strip().lower()
    if explicit:
        return explicit in {"1", "true", "yes", "on"}
    return bool(str(os.environ.get("SHAKERSCAN_NODE_ID") or "").strip())


def _max_active_scans(r) -> int:
    """Fleet-wide concurrent active-scan cap (published by the API from Docker RAM)."""
    try:
        v = r.get(MAX_ACTIVE_SCANS_KEY)
        if v:
            return max(1, int(v))
    except Exception:
        pass
    # Fallback when the API hasn't published the cap yet (fresh/headless start).
    # The API's authoritative value is RAM-derived (_compute_max_active_scans) and
    # is published within ~120s of startup. Until then, prefer an explicit override,
    # else use a CPU-count proxy (~1-2 cores per active scan) instead of a flat 10
    # so a fresh start doesn't underuse the fleet. The published RAM-derived value
    # supersedes this on the next poll.
    try:
        env = os.environ.get("SHAKERSCAN_MAX_ACTIVE_SCANS")
        if env:
            return max(1, int(env))
    except (TypeError, ValueError):
        pass
    return max(1, min(32, os.cpu_count() or 10))


def _take_scan_slot(r, slot_id: str) -> bool:
    """Atomically take an active-scan slot if under the cap."""
    try:
        got = r.eval(
            _SCAN_SLOT_LUA, 1, ACTIVE_SCAN_SLOTS_KEY,
            time.time(), _SCAN_SLOT_TTL_SECONDS, _max_active_scans(r), slot_id,
        )
        return bool(got)
    except Exception as exc:
        if _fleet_limits_required():
            raise FleetAdmissionUnavailable(
                "fleet active-scan admission is unavailable"
            ) from exc
        return True


async def _await_scan_slot(job_id: str | None, scan_id: str | None) -> tuple[Any, str | None, bool]:
    """Wait (bounded, heartbeating) for a fleet-wide active-scan slot.

    Returns (redis_or_None, slot_id_or_None, held). Standalone mode keeps the
    compatibility fail-open posture; joined fleet nodes require authorization."""
    if str(os.environ.get("SHAKERSCAN_BROKER_LEASE") or "").strip().lower() in {"1", "true", "yes", "on"}:
        # The HTTPS broker authorizes global admission before issuing the lease.
        return None, None, False
    try:
        r = get_redis()
    except Exception as exc:
        if _fleet_limits_required():
            raise FleetAdmissionUnavailable(
                "fleet active-scan admission cannot reach Redis"
            ) from exc
        return None, None, False
    slot_id = f"{job_id or scan_id or 'scan'}:{uuid.uuid4().hex[:8]}"
    deadline = time.time() + _SCAN_SLOT_MAX_WAIT_SECONDS
    waited = False
    while True:
        if _take_scan_slot(r, slot_id):
            if waited:
                print(f"[{(job_id or scan_id or '')[:8]}] acquired active-scan slot", file=sys.stderr, flush=True)
            return r, slot_id, True
        if time.time() >= deadline:
            if _fleet_limits_required():
                raise FleetAdmissionUnavailable(
                    f"fleet active-scan admission timed out after {_SCAN_SLOT_MAX_WAIT_SECONDS}s"
                )
            print(
                f"[{(job_id or scan_id or '')[:8]}] active-scan slot wait exceeded "
                f"({_SCAN_SLOT_MAX_WAIT_SECONDS}s); proceeding (best-effort throttle)",
                file=sys.stderr, flush=True,
            )
            return r, slot_id, False
        waited = True
        # Heartbeat so the stale-scan checker doesn't reap the job while it waits.
        if job_id:
            try:
                r.hset(f"job:{job_id}", 'heartbeat', utc_now_iso())
            except Exception:
                pass
        await asyncio.sleep(_SCAN_SLOT_POLL_SECONDS)


def _effective_request_budget_mode(options: dict[str, Any] | None) -> str:
    """Resolve request metering without removing the operator's explicit off switch.

    Fleet nodes turn the compatibility default into enforcement so independently
    scheduled workers share the domain budget. An explicit ``off`` remains off,
    preserving operator control for authorized local labs and other intentional
    high-throughput targets.
    """
    raw = str(
        (options or {}).get("request_budget_mode")
        or os.environ.get("SHAKERSCAN_REQUEST_BUDGET_MODE")
        or "compatibility"
    ).strip().lower()
    if raw not in {"off", "compatibility", "enforce"}:
        raw = "compatibility"
    if raw == "compatibility" and _fleet_limits_required():
        return "enforce"
    return raw


async def run_discovery(root_domain: str) -> dict:
    """Execute subdomain discovery directly via scanner_tools.subdomain_discovery."""
    refused = queued_domain_refusal(root_domain)
    if refused:
        return refused
    try:
        from scanner_tools.subdomain_discovery import discover_subdomains
    except ModuleNotFoundError:
        from scanner.scanner_tools.subdomain_discovery import discover_subdomains
    try:
        result = await discover_subdomains(discovery_domain(root_domain))
    except Exception as exc:  # noqa: BLE001
        return {'error': str(exc), 'root_domain': root_domain, 'subdomains': []}
    subdomains = result.get('subdomains', [])
    found = {
        'subdomains': subdomains,
        'name_sources': result.get('name_sources', {}),
        'by_source': result.get('by_source', {}),
        'total': result.get('count', len(subdomains)),
        'source_errors': discovery_outcome.source_errors(result),
        'sources_answered': result.get('sources_answered'),
    }
    failed = discovery_outcome.failed_run_message(found)
    return {**found, 'error': failed} if failed else found


def generate_finding_fingerprint(finding: dict) -> str:
    """Generate a unique fingerprint for deduplication.

    Endpoint findings get a TEMPLATED, id/payload-insensitive identity so one
    BOLA route reported per object id (/orders/1../orders/46) and one SQLi param
    reported per payload variant collapse to a single DB row instead of dozens
    (docs proposed-next-steps §5). Non-endpoint findings (TLS, headers, DNS,
    config) keep the stable scanner ID so distinct config issues never merge.
    The API recomputes the same value to match report rows to persisted rows.
    """
    return canonical_finding_fingerprint(finding)


def _finding_proof_rank(finding: dict[str, Any]) -> int:
    if not isinstance(finding, dict):
        return 0
    try:
        _status, verdict, _confidence = _scan_time_verification_fields(finding)
    except Exception:
        verdict = None
    if verdict == "exploited":
        return 2
    if verdict == "likely_vulnerable" or finding.get("suspected") or finding.get("needs_verification"):
        return 1
    return 0


def _finding_strength(finding: dict[str, Any]) -> tuple[int, int, float, int]:
    if not isinstance(finding, dict):
        return (0, 0, 0.0, 0)
    severity_rank = SEVERITY_ORDER.get(str(finding.get("severity") or "").lower(), 0)
    try:
        confidence = float(finding.get("confidence") or finding.get("ai_confidence") or 0.0)
    except (TypeError, ValueError):
        confidence = 0.0
    evidence_size = len(json.dumps(finding.get("evidence") or {}, sort_keys=True, default=str))
    return (_finding_proof_rank(finding), severity_rank, confidence, evidence_size)


def _finding_merge_instance(finding: dict[str, Any]) -> dict[str, Any]:
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    return {
        "title": finding.get("title"),
        "severity": finding.get("severity"),
        "tool": finding.get("tool"),
        "url": finding.get("url") or evidence.get("url") or evidence.get("endpoint") or evidence.get("target"),
        "method": finding.get("method") or evidence.get("method"),
        "parameter": (
            finding.get("parameter")
            or finding.get("param")
            or evidence.get("parameter")
            or evidence.get("param")
        ),
        "cwe": finding.get("cwe"),
        "verified": finding.get("verified") is True,
    }


def _finding_duplicate_count(finding: dict[str, Any]) -> int:
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    dedup = finding.get("deduplication") if isinstance(finding.get("deduplication"), dict) else {}
    for value in (dedup.get("original_count"), evidence.get("duplicate_count")):
        try:
            return max(1, int(value))
        except (TypeError, ValueError):
            pass
    return 1


def _merge_parent_duplicate_finding(existing: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    """Merge duplicate parent findings without losing proof/evidence.

    Count collapse should make one product finding, not discard the stronger shard's
    proof or the concrete URLs/payloads that explain the collapsed instances.
    """
    if _finding_strength(incoming) > _finding_strength(existing):
        primary = copy.deepcopy(incoming)
    else:
        primary = copy.deepcopy(existing)

    evidence = primary.get("evidence") if isinstance(primary.get("evidence"), dict) else {}
    evidence = copy.deepcopy(evidence)

    def add_unique(key: str, value: Any) -> None:
        if value in (None, "", []):
            return
        items = evidence.setdefault(key, [])
        if not isinstance(items, list):
            items = [items]
            evidence[key] = items
        values = value if isinstance(value, list) else [value]
        for item in values:
            if item not in (None, "") and item not in items:
                items.append(item)

    for source in (existing, incoming):
        ev = source.get("evidence") if isinstance(source.get("evidence"), dict) else {}
        add_unique("all_urls", source.get("url") or ev.get("url") or ev.get("endpoint") or ev.get("target"))
        add_unique("all_payloads", ev.get("payload") or ev.get("payloads") or ev.get("attack_payload"))

    instances = evidence.setdefault("merged_instances", [])
    if not isinstance(instances, list):
        instances = []
        evidence["merged_instances"] = instances
    for source in (existing, incoming):
        instance = _finding_merge_instance(source)
        if instance not in instances:
            instances.append(instance)
    if len(instances) > 25:
        evidence["merged_instances"] = instances[:25]

    total_count = _finding_duplicate_count(existing) + _finding_duplicate_count(incoming)
    evidence["duplicate_count"] = total_count
    primary["evidence"] = evidence
    dedup = primary.setdefault("deduplication", {})
    if isinstance(dedup, dict):
        dedup["consolidated"] = True
        dedup["original_count"] = total_count
        tools = {
            str(source.get("tool"))
            for source in (existing, incoming)
            if source.get("tool")
        }
        existing_tools = dedup.get("tools_involved")
        if isinstance(existing_tools, list):
            tools.update(str(tool) for tool in existing_tools if tool)
        dedup["tools_involved"] = sorted(tools)
    return primary


def _add_parent_union_finding(union: dict[str, dict], fingerprint: str, finding: dict[str, Any]) -> None:
    if fingerprint in union:
        union[fingerprint] = _merge_parent_duplicate_finding(union[fingerprint], finding)
    else:
        union[fingerprint] = finding


def _strip_null_bytes(value):
    """Recursively remove NUL from strings bound for PostgreSQL.

    Kept as the worker-local name for the shared DB-boundary sanitizer: NUL
    reaches findings through binary content captured by raw response reads,
    and asyncpg rejects it for text and jsonb alike."""
    return strip_null_bytes(value)


def _bind_evidence_object_provenance(content, scan_id, finding_id):
    """Stamp one immutable evidence subject and reject contradictory producer claims."""
    if not content:
        return None
    if not isinstance(content, dict):
        return content
    expected_scan = str(scan_id)
    existing = content.get("_provenance")
    if isinstance(existing, dict):
        claimed_scan = existing.get("evidence_producing_scan_id")
        if claimed_scan and str(claimed_scan) != expected_scan:
            raise ValueError("evidence-producing scan subject mismatch")
    claimed_scan = content.get("evidence_producing_scan_id")
    if claimed_scan and str(claimed_scan) != expected_scan:
        raise ValueError("evidence-producing scan subject mismatch")
    bound = dict(content)
    bound["_provenance"] = {
        "evidence_producing_scan_id": expected_scan,
        "finding_id": str(finding_id),
    }
    return bound


async def _persist_evidence_object(conn, scan_uuid, finding_id, finding: dict, evidence_redacted,
                                   *, tool_override: str | None = None) -> None:
    """Best-effort: persist a finding's (already null-stripped + redacted) evidence as
    a first-class durable evidence_object. NEVER raises — an evidence-object write must
    not fail or roll back the scan; findings.evidence stays the back-compat source of
    truth. Large payloads are content-addressed under RESULTS_DIR/evidence-objects."""
    if not finding_id:
        return
    locked_sha: str | None = None
    identity_lock: str | None = None
    try:
        content = _bind_evidence_object_provenance(evidence_redacted, scan_uuid, finding_id)
        tool = tool_override or finding.get("tool")
        object_type = (f"{tool}_evidence" if tool else "finding_evidence")[:64]
        # Lock the stable row identity before checking pending state. Otherwise a
        # retention intent can land between the check and a different-content
        # upsert, making the conditional UPSERT a silent no-op after a new blob
        # was already written.
        identity_lock = await _acquire_evidence_identity_lock(
            conn, finding_id, object_type, scan_uuid,
        )
        existing_object = await conn.fetchrow(
            """
            SELECT id, retention_delete_preview_id
            FROM evidence_objects
            WHERE finding_id=$1 AND object_type=$2 AND scan_id=$3
            """,
            finding_id,
            object_type,
            scan_uuid,
        )
        # Evidence identity is append-only. A repeated producer observation for
        # the same finding/type/scan may confirm the row exists, but it cannot
        # rewrite the bytes, hash, retention state, or creation timestamp.
        if existing_object:
            return
        locked_sha = await _acquire_evidence_blob_lock(conn, content)
        stored = store_evidence_content(content, results_dir=RESULTS_DIR)
        retention = "sensitive" if (
            finding.get("request") or finding.get("response")
            or tool in ("ai_gate", "ai_session", "model_intake")
        ) else "standard"
        await conn.execute("""
            INSERT INTO evidence_objects
                (scan_id, finding_id, object_type, content_sha256, size_bytes,
                 storage_uri, redaction_profile, retention_class, content)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
            ON CONFLICT (finding_id, object_type, scan_id)
                WHERE finding_id IS NOT NULL AND scan_id IS NOT NULL
            DO NOTHING
        """, scan_uuid, finding_id, object_type,
             stored["content_sha256"], stored["size_bytes"], stored["storage_uri"],
             "redact_sensitive_v1", retention, stored["content"])
    except Exception as e:
        print(f"[evidence] persist failed for finding {finding_id}: {type(e).__name__}: {e}", flush=True)
    finally:
        await _release_evidence_blob_lock(conn, locked_sha)
        await _release_evidence_identity_lock(conn, identity_lock)


def build_application_graph(result: dict) -> tuple[dict, dict]:
    """Pure transform: scan result -> (nodes, edges) for the first-class application
    graph. nodes: node_key -> {node_type,label,attributes}; edges: (src,dst,type) ->
    attributes. Producer/consumer/object/auth-boundary structure comes from the BOLA
    resource_map (found recursively, wherever it lands in the report); route nodes
    also come from discovery so the graph has context even without a dual-user pass."""
    nodes: dict = {}
    edges: dict = {}
    if not isinstance(result, dict):
        return nodes, edges

    def add_route(method_path, attrs=None):
        mp = str(method_path or "").strip()
        if not mp:
            return None
        key = f"route:{mp}"
        node = nodes.setdefault(key, {"node_type": "route", "label": mp, "attributes": {}})
        if attrs:
            node["attributes"].update({k: v for k, v in attrs.items() if v is not None})
        return key

    def add_object(obj_key, attrs=None):
        ok = str(obj_key or "object_id").strip() or "object_id"
        key = f"object:{ok}"
        node = nodes.setdefault(key, {"node_type": "object", "label": ok, "attributes": {}})
        if attrs:
            node["attributes"].update({k: v for k, v in attrs.items() if v is not None})
        return key

    resource_maps: list = []

    def _walk(o, depth=0):
        if depth > 30:
            return
        if isinstance(o, dict):
            if o.get("producer_endpoint") and o.get("consumer_candidates") is not None:
                resource_maps.append(o)
            for v in o.values():
                _walk(v, depth + 1)
        elif isinstance(o, list):
            for v in o[:4096]:
                _walk(v, depth + 1)

    _walk(result)

    for rm in resource_maps:
        producer = add_route(rm.get("producer_endpoint"), {"role": "producer"})
        if not producer:
            continue
        sensitive = rm.get("sensitive_fields") or []
        obj = add_object(rm.get("object_id_key"),
                         {"location": rm.get("object_id_location"), "sensitive_fields": sensitive})
        edges[(producer, obj, "produces")] = {"source_principal": rm.get("source_principal")}
        for cons in (rm.get("consumer_candidates") or [])[:50]:
            c = add_route(cons, {"role": "consumer"})
            if not c:
                continue
            edges[(obj, c, "consumed_by")] = {}
            edges[(producer, c, "auth_boundary")] = {
                "object_id_key": str(rm.get("object_id_key") or ""),
                "source_principal": rm.get("source_principal"),
                "excluded_principal": rm.get("excluded_from_principal"),
                "sensitive_fields": sensitive,
            }

    # Focused authenticated preflights also emit a versioned endpoint-attempt
    # ledger. A producer may have no consumer candidates (for example both
    # principals can list the same collection), but a successful response from
    # two distinct principals is still an observed auth boundary. Keep this
    # separate from vulnerability proof: graph edges are context/leads, never
    # findings. Unknown telemetry schemas are rejected by the normalizer.
    for attempt in _active_endpoint_attempts_from_report(result):
        source_principal = str(attempt.get("source_principal") or "").strip()
        attacker_principal = str(attempt.get("attacker_principal") or "").strip()
        if not source_principal or not attacker_principal or source_principal == attacker_principal:
            continue
        try:
            owner_status = int(attempt.get("owner_status") or 0)
        except (TypeError, ValueError):
            owner_status = 0
        attacker_status_raw = (
            attempt.get("attacker_status")
            if attempt.get("attacker_status") is not None
            else attempt.get("attacker_listing_status")
        )
        try:
            attacker_status = int(attacker_status_raw or 0)
        except (TypeError, ValueError):
            attacker_status = 0
        # Do not turn guessed/404 producer paths into graph structure.  The owner
        # route must have produced a real response and the second-principal request
        # must have completed, regardless of whether it was allowed or denied.
        if not (200 <= owner_status < 400) or attacker_status <= 0:
            continue
        producer_label = str(attempt.get("producer_endpoint") or "").strip()
        consumer_label = str(attempt.get("consumer_endpoint") or "").strip()
        producer = add_route(producer_label, {"role": "producer", "observed": True})
        consumer = add_route(consumer_label, {"role": "consumer", "observed": True})
        if not producer or not consumer:
            continue
        sensitive = attempt.get("property_names_tested") or attempt.get("sensitive_fields") or []
        if not isinstance(sensitive, list):
            sensitive = []
        object_id_key = str(attempt.get("object_id_key") or "").strip()
        try:
            resource_ids_found = max(0, int(attempt.get("resource_ids_found") or 0))
        except (TypeError, ValueError):
            resource_ids_found = 0
        # Producer discovery does not always know the response field name.  Use a
        # route-scoped key only when resource identifiers were actually parsed so
        # unrelated collections are not collapsed into one generic object node.
        if not object_id_key and resource_ids_found:
            object_id_key = f"resource_id@{producer_label}"
        if object_id_key:
            obj = add_object(object_id_key, {
                "location": attempt.get("object_id_location"),
                "resource_ids_found": resource_ids_found,
                "sensitive_fields": sensitive,
            })
            edges[(producer, obj, "produces")] = {
                "source_principal": source_principal,
                "observation": "authenticated_endpoint_attempt",
            }
            edges[(obj, consumer, "consumed_by")] = {
                "observation": "authenticated_endpoint_attempt",
            }
        edges[(producer, consumer, "auth_boundary")] = {
            "object_id_key": object_id_key,
            "source_principal": source_principal,
            "excluded_principal": attacker_principal,
            "sensitive_fields": sensitive,
            "owner_status": owner_status,
            "attacker_status": attacker_status,
            "proof_type": attempt.get("proof_type"),
            "observation": "two_principal_route_comparison",
        }

    disc = result.get("discovery") if isinstance(result.get("discovery"), dict) else {}
    for ep in (disc.get("browser_api_endpoints") or [])[:500]:
        url = ep.get("url") if isinstance(ep, dict) else ep
        add_route(url, {"discovered": True})

    return nodes, edges


async def persist_application_graph(target_id: str, scan_id: str, result: dict) -> dict:
    """Best-effort: persist the application graph for a scan. Never raises (a graph
    write must not fail the scan)."""
    try:
        nodes, edges = build_application_graph(result)
        if not nodes:
            return {}
        tgt = uuid.UUID(target_id)
        sid = uuid.UUID(scan_id)
        async with db_pool.acquire() as conn:
            for key, n in nodes.items():
                await conn.execute("""
                    INSERT INTO application_graph_nodes
                        (target_id, node_type, node_key, label, attributes, scan_id, last_seen_at)
                    VALUES ($1,$2,$3,$4,$5,$6,NOW())
                    ON CONFLICT (target_id, node_type, node_key) DO UPDATE SET
                        label=EXCLUDED.label, attributes=EXCLUDED.attributes,
                        scan_id=EXCLUDED.scan_id, last_seen_at=NOW()
                """, tgt, n["node_type"], key, n["label"], json.dumps(n["attributes"]), sid)
            for (src, dst, etype), attrs in edges.items():
                await conn.execute("""
                    INSERT INTO application_graph_edges
                        (target_id, src_key, dst_key, edge_type, attributes, scan_id, last_seen_at)
                    VALUES ($1,$2,$3,$4,$5,$6,NOW())
                    ON CONFLICT (target_id, src_key, dst_key, edge_type) DO UPDATE SET
                        attributes=EXCLUDED.attributes, scan_id=EXCLUDED.scan_id, last_seen_at=NOW()
                """, tgt, src, dst, etype, json.dumps(attrs), sid)
        return {"nodes": len(nodes), "edges": len(edges)}
    except Exception as e:
        print(f"[graph] persist failed: {type(e).__name__}: {e}", flush=True)
        return {}


async def _refresh_target_active_finding_count(conn: Any, target_id: uuid.UUID) -> None:
    await conn.execute(
        """UPDATE targets t
           SET active_findings_count=(
               SELECT COUNT(*) FROM findings f
               WHERE f.target_id=t.id AND f.status='active'
           ), updated_at=NOW()
           WHERE t.id=$1""",
        target_id,
    )


async def save_findings(scan_id: str, target_id: str, findings: list) -> int:
    """Save findings to database with deduplication. Returns count of saved findings."""
    if not findings:
        return 0

    saved = 0
    target_uuid = uuid.UUID(target_id)
    scan_uuid = uuid.UUID(scan_id)
    # The same scrub as the result artifact's, for findings that reach the table another way.
    async with db_pool.acquire() as scrub_conn:
        await scrub_findings(scrub_conn, target_id=target_uuid, scan_id=scan_uuid, findings=findings)

    async with db_pool.acquire() as conn:
        for finding in findings:
            # PostgreSQL cannot store NUL bytes; strip them from every string field
            # before any INSERT/UPDATE so binary/bypass content can't crash persistence.
            finding = _strip_null_bytes(finding)
            fingerprint = generate_finding_fingerprint(finding)
            evidence_with_triage = _redact_finding_evidence(_build_evidence_with_triage(finding))
            evidence_json = json.dumps(evidence_with_triage) if evidence_with_triage else None
            ai_recommendations_json = json.dumps(finding.get('ai_recommendations')) if finding.get('ai_recommendations') else None
            ai_classification_source = finding.get('ai_classification_source')
            finding_tool = finding.get('tool')
            finding_source = finding.get('source') or ('model_intake' if finding_tool == 'model_intake' else None)
            scan_verification_status, scan_verification_verdict, scan_verification_confidence = _scan_time_verification_fields(finding)
            evidence_finding_id = None

            # Wrap each finding in a transaction so the SELECT-then-INSERT race
            # between concurrent workers (e.g. a retest + scheduled scan) is
            # serialised. The UNIQUE(target_id, fingerprint) index added in
            # run_schema_migrations is the ultimate guard; on the race-loser
            # side we fall back to UPDATE rather than crashing.
            async with conn.transaction():
                existing = await conn.fetchrow("""
                    SELECT id, status, resurfaced_count, title, tool, cwe, evidence,
                           severity, cvss_score, last_verification_verdict
                    FROM findings
                    WHERE target_id = $1 AND fingerprint = $2
                    FOR UPDATE
                """, target_uuid, fingerprint)
                existing = existing or await reconcile_legacy_finding_row(
                    conn, target_uuid=target_uuid, fingerprint=fingerprint, finding=finding)

                if existing:
                    existing = await with_locked_retest_mode(conn, existing)
                    incoming_verified = str(scan_verification_verdict or "").strip().lower() == "exploited"
                    if preserve_verified_existing_finding(
                        existing, incoming_verified=incoming_verified,
                        scan_time_verifier=_scan_time_verification_fields_dict,
                    ):
                        # Keep the existing deterministic proof, title, severity and verification state
                        # intact when a subsequent Scan emits a weaker unverified lead for the same key.
                        await conn.execute(
                            "UPDATE findings SET last_seen_at = NOW(), scan_id = $1, updated_at = NOW() WHERE id = $2",
                            scan_uuid, existing['id'],
                        )
                    else:
                        existing_verified = existing_finding_is_verified(
                            existing, scan_time_verifier=_scan_time_verification_fields_dict,
                        )
                        merged_evidence = merge_preserved_evidence(existing.get('evidence'), evidence_with_triage)
                        merged_evidence_json = json.dumps(merged_evidence) if merged_evidence else None
                        effective_severity, effective_cvss = preserve_cross_tool_severity(
                            existing, finding, existing_verified=existing_verified, incoming_verified=incoming_verified,
                        )
                        # Canonicalize JSON so cosmetic key-order/whitespace differences
                        # (PG JSONB does not preserve key order on read-back) do not
                        # falsely fire verification_signature_changed and churn
                        # last_verification_* on every re-scan.
                        existing_evidence = _canonicalize_jsonish(existing['evidence'])
                        new_evidence = _canonicalize_jsonish(merged_evidence_json)
                        verification_signature_changed = (
                            existing['title'] != finding.get('title') or
                            existing['tool'] != finding_tool or
                            existing['cwe'] != finding.get('cwe') or
                            existing_evidence != new_evidence
                        )
                        was_resolved = existing['status'] == 'resolved'
                        await conn.execute("""
                            UPDATE findings SET
                                status = CASE WHEN $23 THEN 'active' ELSE status END,
                                resolved_at = CASE WHEN $23 THEN NULL ELSE resolved_at END,
                                resurfaced_count = CASE WHEN $23 THEN $1 ELSE resurfaced_count END,
                                last_seen_at = NOW(),
                                scan_id = $2, title = $3, description = $4,
                                severity = $5, cvss_score = $6, tool = $7,
                                cwe = $8, cwe_name = $9, owasp = $10, url = $11,
                                evidence = $12, ai_verdict = $13, ai_confidence = $14,
                                ai_rationale = $15, ai_recommendations = $16,
                                ai_classification_source = $17,
                                source = COALESCE($18, source),
                                last_verification_status = CASE WHEN $20::text IS NOT NULL THEN $20 ELSE CASE WHEN $19 THEN NULL ELSE last_verification_status END END,
                                last_verification_verdict = CASE WHEN $21::text IS NOT NULL THEN $21 ELSE CASE WHEN $19 THEN NULL ELSE last_verification_verdict END END,
                                last_verification_confidence = CASE WHEN $21::text IS NOT NULL THEN $22 ELSE CASE WHEN $19 THEN NULL ELSE last_verification_confidence END END,
                                last_verified_at = CASE WHEN $21::text IS NOT NULL THEN NOW() ELSE CASE WHEN $19 THEN NULL ELSE last_verified_at END END,
                                updated_at = NOW()
                            WHERE id = $24
                        """,
                            (existing['resurfaced_count'] or 0) + 1,
                            scan_uuid, finding.get('title'), finding.get('description'),
                            effective_severity, effective_cvss, finding_tool,
                            finding.get('cwe'), finding.get('cwe_name'), finding.get('owasp'),
                            finding.get('url'), merged_evidence_json,
                            finding.get('ai_verdict'), finding.get('ai_confidence'),
                            finding.get('ai_rationale'), ai_recommendations_json,
                            ai_classification_source, finding_source,
                            verification_signature_changed, scan_verification_status,
                            scan_verification_verdict, scan_verification_confidence,
                            was_resolved, existing['id'],
                        )
                    saved += 1
                    evidence_finding_id = existing['id']
                else:
                    # Use ON CONFLICT as a belt-and-braces guard: if a
                    # concurrent worker inserted the same (target_id, fingerprint)
                    # between our SELECT and INSERT, the UNIQUE index would
                    # otherwise raise UniqueViolationError and abort the
                    # transaction. ON CONFLICT DO NOTHING lets us treat the
                    # race-loser path as "already saved" without crashing the
                    # whole save_findings batch.
                    result = await conn.fetchval("""
                        INSERT INTO findings (
                            scan_id, target_id, fingerprint, title, description,
                            severity, cvss_score, tool, cwe, cwe_name, owasp,
                            url, evidence, ai_verdict, ai_confidence, ai_rationale, ai_recommendations,
                            ai_classification_source, source, last_verification_status,
                            last_verification_verdict, last_verification_confidence, last_verified_at
                        ) VALUES (
                            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13,
                            $14, $15, $16, $17, $18, $19, $20, $21, $22,
                            CASE WHEN $21::text IS NOT NULL THEN NOW() ELSE NULL END
                        )
                        ON CONFLICT (target_id, fingerprint) WHERE target_id IS NOT NULL DO NOTHING
                        RETURNING id
                    """,
                        scan_uuid,
                        target_uuid,
                        fingerprint,
                        finding.get('title'),
                        finding.get('description'),
                        finding.get('severity', 'info'),
                        finding.get('cvss_score'),
                        finding_tool,
                        finding.get('cwe'),
                        finding.get('cwe_name'),
                        finding.get('owasp'),
                        finding.get('url'),
                        evidence_json,
                        finding.get('ai_verdict'),
                        finding.get('ai_confidence'),
                        finding.get('ai_rationale'),
                        ai_recommendations_json,
                        ai_classification_source,
                        finding_source,
                        scan_verification_status,
                        scan_verification_verdict,
                        scan_verification_confidence,
                    )
                    if result:
                        saved += 1
                        evidence_finding_id = result

            # Persist evidence as a first-class durable object — dedented to the loop
            # body so it runs AFTER the per-finding transaction commits. A Postgres
            # error inside a transaction poisons it even when caught, so the evidence
            # write must be outside (and best-effort) to never roll the finding back.
            await _persist_evidence_object(conn, scan_uuid, evidence_finding_id, finding, evidence_with_triage)

        # Scan completion is persisted before this function runs, so the
        # update_target_stats trigger has not seen this batch yet. Reconcile
        # after the canonical finding writes to keep target badges and filters
        # consistent with GET /findings.
        await _refresh_target_active_finding_count(conn, target_uuid)

    return saved


async def save_ai_findings(scan_id: str, ai_target_id: str, findings: list) -> int:
    """Save AI Gate findings against an AI target."""
    if not findings:
        return 0

    saved = 0
    ai_target_uuid = uuid.UUID(ai_target_id)
    scan_uuid = uuid.UUID(scan_id)

    async with db_pool.acquire() as conn:
        for finding in findings:
            fingerprint = generate_finding_fingerprint(finding)
            evidence_with_triage = _redact_finding_evidence(_build_evidence_with_triage(finding))
            evidence_json = json.dumps(evidence_with_triage) if evidence_with_triage else None
            ai_recommendations_json = json.dumps(finding.get('ai_recommendations')) if finding.get('ai_recommendations') else None

            existing = await conn.fetchrow("""
                SELECT id, status, resurfaced_count
                FROM findings
                WHERE ai_target_id = $1 AND fingerprint = $2
            """, ai_target_uuid, fingerprint)

            common_values = (
                scan_uuid,
                finding.get('title'),
                finding.get('description'),
                finding.get('severity', 'info'),
                finding.get('cvss_score'),
                finding.get('tool') or 'ai_gate',
                finding.get('cwe'),
                finding.get('cwe_name'),
                finding.get('owasp'),
                finding.get('url'),
                evidence_json,
                finding.get('ai_verdict'),
                finding.get('ai_confidence'),
                finding.get('ai_rationale'),
                ai_recommendations_json,
                finding.get('ai_classification_source'),
            )

            if existing:
                if existing['status'] == 'resolved':
                    await conn.execute("""
                        UPDATE findings SET
                            status = 'active',
                            resolved_at = NULL,
                            last_seen_at = NOW(),
                            resurfaced_count = $1,
                            scan_id = $2,
                            title = $3,
                            description = $4,
                            severity = $5,
                            cvss_score = $6,
                            tool = $7,
                            cwe = $8,
                            cwe_name = $9,
                            owasp = $10,
                            url = $11,
                            evidence = $12,
                            ai_verdict = $13,
                            ai_confidence = $14,
                            ai_rationale = $15,
                            ai_recommendations = $16,
                            ai_classification_source = $17,
                            source = 'ai_gate',
                            updated_at = NOW()
                        WHERE id = $18
                    """, existing['resurfaced_count'] + 1, *common_values, existing['id'])
                else:
                    await conn.execute("""
                        UPDATE findings SET
                            last_seen_at = NOW(),
                            scan_id = $1,
                            title = $2,
                            description = $3,
                            severity = $4,
                            cvss_score = $5,
                            tool = $6,
                            cwe = $7,
                            cwe_name = $8,
                            owasp = $9,
                            url = $10,
                            evidence = $11,
                            ai_verdict = $12,
                            ai_confidence = $13,
                            ai_rationale = $14,
                            ai_recommendations = $15,
                            ai_classification_source = $16,
                            source = 'ai_gate',
                            updated_at = NOW()
                        WHERE id = $17
                    """, *common_values, existing['id'])
                saved += 1
                await _persist_evidence_object(conn, scan_uuid, existing['id'], finding,
                                               evidence_with_triage, tool_override='ai_gate')
                continue

            result = await conn.fetchval("""
                INSERT INTO findings (
                    scan_id, target_id, ai_target_id, fingerprint, title, description,
                    severity, cvss_score, tool, cwe, cwe_name, owasp,
                    url, evidence, ai_verdict, ai_confidence, ai_rationale,
                    ai_recommendations, ai_classification_source, source
                ) VALUES ($1, NULL, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, 'ai_gate')
                RETURNING id
            """,
                scan_uuid,
                ai_target_uuid,
                fingerprint,
                finding.get('title'),
                finding.get('description'),
                finding.get('severity', 'info'),
                finding.get('cvss_score'),
                finding.get('tool') or 'ai_gate',
                finding.get('cwe'),
                finding.get('cwe_name'),
                finding.get('owasp'),
                finding.get('url'),
                evidence_json,
                finding.get('ai_verdict'),
                finding.get('ai_confidence'),
                finding.get('ai_rationale'),
                ai_recommendations_json,
                finding.get('ai_classification_source'),
            )
            if result:
                saved += 1
                await _persist_evidence_object(conn, scan_uuid, result, finding,
                                               evidence_with_triage, tool_override='ai_gate')

    return saved


async def save_device_findings(
    scan_id: str,
    device_target_id: str,
    findings: list,
    *,
    resolve_posture_missing: bool = False,
    resolve_web_missing: bool = False,
) -> int:
    """Persist findings in the device namespace without touching Web DAST targets."""
    scan_uuid = uuid.UUID(scan_id)
    device_uuid = uuid.UUID(device_target_id)
    saved = 0
    seen_posture_fingerprints: list[str] = []
    seen_web_fingerprints: list[str] = []
    async with db_pool.acquire() as conn, conn.transaction():
        for finding in findings:
            fingerprint = str(finding.get("fingerprint") or generate_finding_fingerprint(finding))
            if str(finding.get("tool") or "") in {"device_policy", "device_ssh", "device_posture"}:
                seen_posture_fingerprints.append(fingerprint)
            else:
                seen_web_fingerprints.append(fingerprint)
            evidence_with_triage = _redact_finding_evidence(_build_evidence_with_triage(finding))
            evidence_json = json.dumps(evidence_with_triage) if evidence_with_triage else None
            recommendations = finding.get("ai_recommendations") or finding.get("recommendations")
            recommendation_json = json.dumps(recommendations) if recommendations else None
            finding_id = await conn.fetchval(
                """
                INSERT INTO findings (
                    scan_id, target_id, ai_target_id, device_target_id, fingerprint,
                    title, description, severity, cvss_score, tool, cwe, cwe_name,
                    owasp, url, evidence, ai_verdict, ai_confidence, ai_rationale,
                    ai_recommendations, ai_classification_source, source
                ) VALUES ($1,NULL,NULL,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,'device')
                ON CONFLICT (device_target_id, fingerprint) WHERE device_target_id IS NOT NULL
                DO UPDATE SET
                    status=CASE WHEN findings.status='resolved' THEN 'active' ELSE findings.status END,
                    resolved_at=CASE WHEN findings.status='resolved' THEN NULL ELSE findings.resolved_at END,
                    resurfaced_count=findings.resurfaced_count + CASE WHEN findings.status='resolved' THEN 1 ELSE 0 END,
                    last_seen_at=NOW(), scan_id=EXCLUDED.scan_id, title=EXCLUDED.title,
                    description=EXCLUDED.description, severity=EXCLUDED.severity,
                    cvss_score=EXCLUDED.cvss_score, tool=EXCLUDED.tool, cwe=EXCLUDED.cwe,
                    cwe_name=EXCLUDED.cwe_name, owasp=EXCLUDED.owasp, url=EXCLUDED.url,
                    evidence=EXCLUDED.evidence, ai_verdict=EXCLUDED.ai_verdict,
                    ai_confidence=EXCLUDED.ai_confidence, ai_rationale=EXCLUDED.ai_rationale,
                    ai_recommendations=EXCLUDED.ai_recommendations,
                    ai_classification_source=EXCLUDED.ai_classification_source,
                    source='device', updated_at=NOW()
                RETURNING id
                """,
                scan_uuid, device_uuid, fingerprint,
                finding.get("title"), finding.get("description"), finding.get("severity", "info"),
                finding.get("cvss_score"), finding.get("tool") or "device_posture", finding.get("cwe"),
                finding.get("cwe_name"), finding.get("owasp"), finding.get("url"), evidence_json,
                finding.get("ai_verdict"), finding.get("ai_confidence"), finding.get("ai_rationale"),
                recommendation_json, finding.get("ai_classification_source"),
            )
            if finding_id:
                saved += 1
                await _persist_evidence_object(
                    conn, scan_uuid, finding_id, finding, evidence_with_triage,
                    tool_override=finding.get("tool") or "device_posture",
                )
                candidate_id = str(
                    (finding.get("evidence") or {}).get("candidate_id")
                    if isinstance(finding.get("evidence"), dict) else ""
                ).strip()
                proof = finding.get("proof_contract_v2") if isinstance(finding.get("proof_contract_v2"), dict) else {}
                if candidate_id and proof and str(finding.get("tool") or "") == "device_candidate_verifier":
                    try:
                        candidate_uuid = uuid.UUID(candidate_id)
                    except ValueError:
                        candidate_uuid = None
                    if candidate_uuid:
                        verification_id = await conn.fetchval(
                            """INSERT INTO finding_verifications (
                                   finding_id, candidate_id, scan_id, device_target_id,
                                   requested_by, status, result_status, verdict, verdict_reason,
                                   finding_type, target_url, original_url, proof, confidence,
                                   verification_mode, contract_id, contract_version, proof_basis,
                                   started_at, completed_at, updated_at
                               ) VALUES (
                                   $1,$2,$3,$4,'device_candidate_verifier','completed','success',
                                   'verified','Server-owned proof contract satisfied',
                                   $10,$5,$5,$6::jsonb,1.00,
                                   'deterministic',$7,$8,$9,NOW(),NOW(),NOW()
                               ) RETURNING id""",
                            finding_id, candidate_uuid, scan_uuid, device_uuid,
                            str(finding.get("url") or f"device://{device_target_id}"),
                            json.dumps(proof), proof.get("contract_id"), proof.get("contract_version"),
                            proof.get("proof_basis"), str(proof.get("family") or "device_candidate"),
                        )
                        proof_hash = hashlib.sha256(
                            json.dumps(proof, sort_keys=True, separators=(",", ":")).encode()
                        ).hexdigest()
                        await conn.execute(
                            """INSERT INTO evidence_instances (
                                   finding_id, candidate_id, scan_id, device_target_id,
                                   proof_observation, hash, proof_state, evidence_strength,
                                   contract_id, contract_version, proof_basis, created_by
                               ) VALUES (
                                   $1,$2,$3,$4,$5::jsonb,$6,'verified','reproduced',$7,$8,$9,
                                   'device_candidate_verifier'
                               )""",
                            finding_id, candidate_uuid, scan_uuid, device_uuid, json.dumps(proof),
                            proof_hash, proof.get("contract_id"), proof.get("contract_version"),
                            proof.get("proof_basis"),
                        )
                        await conn.execute(
                            """UPDATE investigation_candidates
                               SET status='verified', latest_verification_id=$2,
                                   verification_context=verification_context ||
                                       jsonb_build_object('finding_id',$3::text),
                                   updated_at=NOW()
                               WHERE id=$1 AND plane='device' AND device_target_id=$4""",
                            candidate_uuid, verification_id, str(finding_id), device_uuid,
                        )
                        await conn.execute(
                            """UPDATE findings
                               SET last_verification_status='completed',
                                   last_verification_verdict='verified', updated_at=NOW()
                               WHERE id=$1""",
                            finding_id,
                        )
        if resolve_posture_missing:
            await conn.execute(
                """
                UPDATE findings
                SET status='resolved', resolved_at=NOW(), updated_at=NOW()
                WHERE device_target_id=$1 AND source='device' AND status='active'
                  AND tool IN ('device_policy','device_ssh','device_posture')
                  AND NOT (fingerprint = ANY($2::text[]))
                """,
                device_uuid,
                seen_posture_fingerprints,
            )
        if resolve_web_missing:
            await conn.execute(
                """
                UPDATE findings
                SET status='resolved', resolved_at=NOW(), updated_at=NOW()
                WHERE device_target_id=$1 AND source='device' AND status='active'
                  AND tool NOT IN ('device_policy','device_ssh','device_posture','device_candidate_verifier')
                  AND NOT (fingerprint = ANY($2::text[]))
                """,
                device_uuid,
                seen_web_fingerprints,
            )
        # The rows carry the host target's id (findings.target_id), so its badge moves with them;
        # the device_targets view only reaches the device profile's count.
        await _refresh_target_active_finding_count(conn, device_uuid)
    return saved


async def refresh_device_finding_badges(device_target_id: str) -> None:
    """Recount a host's active findings on its device profile and on the host target."""
    device_uuid = uuid.UUID(device_target_id)
    async with db_pool.acquire() as conn:
        await conn.execute("""
            UPDATE device_targets SET active_findings_count=(
                SELECT COUNT(*) FROM findings
                WHERE device_target_id=$1 AND status='active'
            ), updated_at=NOW() WHERE id=$1
        """, device_uuid)
        await _refresh_target_active_finding_count(conn, device_uuid)


async def prepare_device_candidate_probe_result(
    *, result: dict[str, Any], options: dict[str, Any], device_target_id: str, target: str,
) -> dict[str, Any] | None:
    """Evaluate a device service candidate through a server-owned proof contract.

    The candidate's title, severity, and rationale are not used as proof. A verified finding is
    materialized only from the typed probe result plus the persisted device policy disposition.
    """
    candidate_id = str((options or {}).get("candidate_id") or "").strip()
    if not candidate_id or str((options or {}).get("proof_contract_id") or "") != "device.service_exposure":
        return None
    try:
        candidate_uuid = uuid.UUID(candidate_id)
        device_uuid = uuid.UUID(device_target_id)
    except ValueError:
        return None
    probe = result.get("device_probe") if isinstance(result.get("device_probe"), dict) else {}
    observation = probe.get("observation") if isinstance(probe.get("observation"), dict) else {}
    verification = probe.get("verification") if isinstance(probe.get("verification"), dict) else {}
    safety = probe.get("safety") if isinstance(probe.get("safety"), dict) else {}
    transport = str(probe.get("transport") or "").lower()
    try:
        port = int(probe.get("port") or 0)
    except (TypeError, ValueError):
        port = 0
    async with db_pool.acquire() as conn:
        candidate = await conn.fetchrow(
            """SELECT id, canonical_locus, verifier_contract_id
               FROM investigation_candidates
               WHERE id=$1 AND plane='device' AND device_target_id=$2""",
            candidate_uuid, device_uuid,
        )
        service = await conn.fetchrow(
            """SELECT state, service_name, product, version, cpe,
                      policy_disposition, policy_reason
               FROM device_services
               WHERE device_target_id=$1 AND transport=$2 AND port=$3""",
            device_uuid, transport, port,
        )
    if not candidate or str(candidate["verifier_contract_id"] or "") != "device.service_exposure":
        return None
    locus = parse_json_field(candidate["canonical_locus"]) or {}
    locus_matches = str(locus.get("transport") or "").lower() == transport and int(locus.get("port") or 0) == port
    policy_disposition = str(service["policy_disposition"] or "") if service else ""
    protocol_handshake = bool(
        locus_matches
        and observation.get("complete") is True
        and str(observation.get("state") or "") == "open"
        and str(verification.get("verdict") or "") == "satisfied"
    )
    evidence = {
        "protocol_handshake": protocol_handshake,
        "policy_denied": policy_disposition == "deny",
        "recent_observation": bool(probe),
        "service_closed": str(observation.get("state") or "") == "closed",
        "policy_allowed": policy_disposition == "allow",
        "health_degraded": bool(safety.get("halted")),
        "reexecuted_at_handoff": bool(probe),
    }
    proof = family_proof.build_proof_contract_result(
        "device_service_exposure",
        evidence,
        contract_id="device.service_exposure",
        contract_version="1.0.0",
        verifier_build=str(_worker_build_fingerprint() or "unknown"),
        subject={
            "device_target_id": device_target_id,
            "transport": transport,
            "port": port,
        },
        observations=[{
            "state": observation.get("state"),
            "complete": observation.get("complete"),
            "service_name": service["service_name"] if service else None,
            "policy_disposition": policy_disposition or None,
        }],
        controls=[{
            "health_halted": bool(safety.get("halted")),
            "locus_matches": locus_matches,
        }],
        proof_basis="protocol_handshake",
    )
    promotable, gate_reason = family_proof.proof_contract_promotion_gate(proof)
    settlement = {
        "candidate_id": candidate_id,
        "status": "verified" if promotable else (
            "refuted" if proof["verdict"] == "refuted" else "inconclusive"
        ),
        "proof": proof,
        "gate_reason": gate_reason,
    }
    result["candidate_verification"] = settlement
    if promotable:
        title = "Policy-denied connected-device service is exposed"
        finding = {
            "type": "Device service policy violation",
            "title": title,
            "severity": "high",
            "description": (
                f"A deterministic {transport.upper()} probe confirmed port {port} open, and the "
                "effective connected-device policy denies that service."
            ),
            "recommendation": "Disable the service or restrict it to the explicitly approved management segment.",
            "url": f"{transport}://{target}:{port}",
            "tool": "device_candidate_verifier",
            "source": "device",
            "cwe": "CWE-284",
            "verified": True,
            "proof_state": "verified",
            "proof_contract_v2": proof,
            "evidence": {
                "candidate_id": candidate_id,
                "transport": transport,
                "port": port,
                "observed_state": observation.get("state"),
                "policy_disposition": policy_disposition,
                "policy_reason": str(service["policy_reason"] or "")[:1000] if service else None,
                "proof_contract_v2": proof,
            },
        }
        finding["fingerprint"] = hashlib.sha256(
            json.dumps([title, device_target_id, transport, port], separators=(",", ":")).encode()
        ).hexdigest()
        result.setdefault("findings", []).append(finding)
    return settlement


async def prepare_device_candidate_posture_result(
    *, result: dict[str, Any], options: dict[str, Any], device_target_id: str, target: str,
) -> dict[str, Any] | None:
    """Evaluate TLS, imported-request auth, or SSH candidates from one fresh posture run."""
    candidate_id = str((options or {}).get("candidate_id") or "").strip()
    contract_id = str((options or {}).get("proof_contract_id") or "").strip()
    contract_families = {
        "device.tls": "device_tls",
        "device.auth_bypass": "device_auth_bypass",
        "device.ssh_posture": "device_ssh_posture",
    }
    family = contract_families.get(contract_id)
    if not candidate_id or not family:
        return None
    try:
        candidate_uuid = uuid.UUID(candidate_id)
        device_uuid = uuid.UUID(device_target_id)
    except ValueError:
        return None
    async with db_pool.acquire() as conn:
        candidate = await conn.fetchrow(
            """SELECT canonical_locus, verifier_contract_id
               FROM investigation_candidates
               WHERE id=$1 AND plane='device' AND device_target_id=$2""",
            candidate_uuid, device_uuid,
        )
    if not candidate or str(candidate["verifier_contract_id"] or "") != contract_id:
        return None
    locus = parse_json_field(candidate["canonical_locus"]) or {}
    posture = result.get("device_posture") if isinstance(result.get("device_posture"), dict) else {}
    observations: list[dict[str, Any]] = []
    controls: list[dict[str, Any]] = []
    evidence: dict[str, Any] = {"reexecuted_at_handoff": True}
    subject: dict[str, Any] = {"device_target_id": device_target_id}
    severity = "medium"
    url = f"device://{device_target_id}"
    proof_basis = "device_posture_observation"

    if family == "device_tls":
        children = ((posture.get("web_dast_children") or {}).get("children") or [])
        expected_port = int(locus.get("port") or 0)
        expected_scheme = str(locus.get("scheme") or "https").lower()
        selected = None
        for child in children:
            if not isinstance(child, dict):
                continue
            parsed = urllib.parse.urlsplit(str(child.get("origin") or ""))
            child_port = int(parsed.port or (443 if parsed.scheme == "https" else 80))
            if parsed.scheme == expected_scheme and (not expected_port or child_port == expected_port):
                selected = child
                break
        assessment = selected.get("tls_assessment") if isinstance(selected, dict) and isinstance(selected.get("tls_assessment"), dict) else {}
        origin = str((selected or {}).get("origin") or "")
        evidence.update({
            "strict_handshake_failed": bool(assessment) and assessment.get("trusted") is False,
            "endpoint_identity_bound": bool(selected and origin),
            "recent_observation": bool(selected),
            "strict_handshake_succeeded": assessment.get("trusted") is True,
        })
        subject.update({"origin": origin or None, "port": expected_port or None})
        observations.append({"origin": origin or None, **assessment})
        controls.append({"locus_matches": bool(selected), "pinned_destination": True})
        title = "Device HTTPS identity verification failed"
        description = "A fresh strict TLS handshake failed for the exact device HTTPS origin."
        recommendation = "Install or pin a certificate trusted for the device hostname."
        url = origin or url
        proof_basis = "strict_tls_handshake"
    elif family == "device_auth_bypass":
        collection_id = str(locus.get("collection_id") or "")
        request_id = str(locus.get("request_id") or "")
        selected_finding = None
        for finding in result.get("findings") or []:
            if not isinstance(finding, dict) or str(finding.get("tool") or "") != "device_request_dast":
                continue
            finding_evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
            if collection_id and str(finding_evidence.get("collection_id") or "") != collection_id:
                continue
            if request_id and str(finding_evidence.get("request_id") or "") != request_id:
                continue
            if finding_evidence.get("response_match") is True:
                selected_finding = finding
                break
        auth_evidence = selected_finding.get("evidence") if isinstance(selected_finding, dict) and isinstance(selected_finding.get("evidence"), dict) else {}
        evidence.update({
            "protected_resource_established": bool(
                selected_finding
                and 200 <= int(auth_evidence.get("authenticated_status") or 0) < 300
                and collection_id
                and request_id
            ),
            "anonymous_semantic_equivalence": bool(
                auth_evidence.get("response_match")
                and auth_evidence.get("authenticated_body_sha256")
                == auth_evidence.get("anonymous_body_sha256")
            ),
            "negative_control": bool(auth_evidence.get("negative_control_differs")),
            "anonymous_access_denied": int(auth_evidence.get("anonymous_status") or 0) in {401, 403},
            "generic_response_shell": bool(auth_evidence.get("generic_response_shell")),
        })
        url = str((selected_finding or {}).get("url") or url)
        subject.update({"collection_id": collection_id or None, "request_id": request_id or None, "url": url})
        observations.append({key: auth_evidence.get(key) for key in (
            "authenticated_status", "anonymous_status", "response_match",
            "negative_control_status", "negative_control_differs",
        )})
        controls.append({"exact_collection_bound": bool(collection_id), "exact_request_bound": bool(request_id)})
        title = "Device API authentication bypass reproduced"
        description = "A bound imported authenticated request returned the same semantic response anonymously, while a negative route control differed."
        recommendation = "Require authentication and authorization for the exact device API operation."
        proof_basis = "authenticated_anonymous_negative_control"
    else:
        expected_port = int(locus.get("port") or 0)
        service = next((
            item for item in posture.get("services") or []
            if isinstance(item, dict)
            and str(item.get("transport") or "") == "tcp"
            and int(item.get("port") or 0) == expected_port
        ), None)
        ssh = service.get("ssh") if isinstance(service, dict) and isinstance(service.get("ssh"), dict) else {}
        host_key = ssh.get("host_key") if isinstance(ssh.get("host_key"), dict) else {}
        actual_key = str(host_key.get("fingerprint_sha256") or "")
        expected_key = str(
            (options.get("expected_ssh_host_keys") or {}).get(str(expected_port)) or ""
        )
        weak_algorithms = list(ssh.get("weak_algorithms") or [])
        policy_disposition = str((service or {}).get("policy_disposition") or "")
        policy_reason = str((service or {}).get("policy_reason") or "")
        violation = bool(
            policy_disposition == "deny"
            or (policy_disposition == "require" and weak_algorithms)
            or (weak_algorithms and "weak" in policy_reason.lower())
        )
        evidence.update({
            "pinned_host_key": bool(expected_key and actual_key == expected_key),
            "negotiated_posture": bool(ssh.get("scan_completed") and ssh.get("negotiated_algorithms")),
            "policy_violation": violation,
            "policy_requirements_satisfied": bool(ssh.get("scan_completed") and not violation),
            "host_key_changed": bool(expected_key and actual_key and actual_key != expected_key),
        })
        subject.update({"transport": "tcp", "port": expected_port, "host_key_fingerprint": actual_key or None})
        observations.append({
            "host_key_fingerprint": actual_key or None,
            "negotiated_algorithms": ssh.get("negotiated_algorithms") or {},
            "weak_algorithms": weak_algorithms,
            "policy_disposition": policy_disposition or None,
        })
        controls.append({"expected_host_key_fingerprint": expected_key or None, "policy_reason": policy_reason[:500]})
        title = "Device SSH cryptographic posture violates policy"
        description = "A fresh, host-key-pinned SSH negotiation reproduced a policy violation."
        recommendation = "Disable the policy-violating SSH algorithms and preserve the pinned host identity."
        url = f"ssh://{target}:{expected_port}"
        proof_basis = "pinned_ssh_negotiation"

    proof = family_proof.build_proof_contract_result(
        family,
        evidence,
        contract_id=contract_id,
        contract_version="1.0.0",
        verifier_build=str(_worker_build_fingerprint() or "unknown"),
        subject=subject,
        observations=observations,
        controls=controls,
        proof_basis=proof_basis,
    )
    promotable, gate_reason = family_proof.proof_contract_promotion_gate(proof)
    settlement = {
        "candidate_id": candidate_id,
        "status": "verified" if promotable else (
            "refuted" if proof["verdict"] == "refuted" else "inconclusive"
        ),
        "proof": proof,
        "gate_reason": gate_reason,
    }
    result["candidate_verification"] = settlement
    if promotable:
        finding = {
            "type": title,
            "title": title,
            "severity": severity,
            "description": description,
            "recommendation": recommendation,
            "url": url,
            "tool": "device_candidate_verifier",
            "source": "device",
            "cwe": family_proof.FAMILY_CONTRACTS[family]["cwe"],
            "verified": True,
            "proof_state": "verified",
            "proof_contract_v2": proof,
            "evidence": {"candidate_id": candidate_id, "proof_contract_v2": proof},
        }
        finding["fingerprint"] = hashlib.sha256(
            json.dumps([title, device_target_id, subject], sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        result.setdefault("findings", []).append(finding)
    return settlement


async def persist_device_candidate_settlement(
    conn: Any,
    *,
    scan_id: str,
    device_target_id: str,
    settlement: dict[str, Any],
) -> uuid.UUID | None:
    """Persist every non-promoted device verifier outcome, including refutation and faults.

    Promoted outcomes are finalized by ``save_device_findings`` so their verification and evidence
    can reference the newly materialized finding. Everything else still gets a durable verification
    record and, when present, an immutable proof observation.
    """
    candidate_text = str(settlement.get("candidate_id") or "").strip()
    if not candidate_text:
        return None
    try:
        candidate_id = uuid.UUID(candidate_text)
        device_id = uuid.UUID(device_target_id)
        scan_uuid = uuid.UUID(scan_id)
    except ValueError:
        return None
    status = str(settlement.get("status") or "inconclusive")
    if status == "verified":
        await conn.execute(
            """UPDATE investigation_candidates
               SET status='verifying', verification_context=verification_context ||
                   jsonb_build_object('scan_id',$2::text,'proof',$3::jsonb,'gate_reason',$4::text),
                   updated_at=NOW()
               WHERE id=$1 AND status IN ('verification_queued','verifying','inconclusive')""",
            candidate_id, str(scan_uuid), json.dumps(settlement.get("proof") or {}),
            settlement.get("gate_reason"),
        )
        return None
    proof = settlement.get("proof") if isinstance(settlement.get("proof"), dict) else {}
    contract_id = str(
        proof.get("contract_id") or settlement.get("proof_contract_id") or "device.unknown"
    )
    verdict = str(proof.get("verdict") or status)
    result_status = "refuted" if status == "refuted" else "inconclusive"
    verification_id = await conn.fetchval(
        """INSERT INTO finding_verifications (
               finding_id, candidate_id, scan_id, device_target_id, requested_by,
               status, result_status, verdict, verdict_reason, finding_type,
               target_url, original_url, proof, verification_mode, contract_id,
               contract_version, proof_basis, started_at, completed_at, updated_at
           ) VALUES (
               NULL,$1,$2,$3,'device_candidate_verifier','completed',$4,$5,$6,$7,$8,$8,
               $9::jsonb,'deterministic',$10,$11,$12,NOW(),NOW(),NOW()
           ) RETURNING id""",
        candidate_id, scan_uuid, device_id, result_status, verdict,
        str(settlement.get("gate_reason") or settlement.get("error") or "Verifier did not promote")[:1000],
        str(proof.get("family") or "device_candidate"), f"device://{device_target_id}",
        json.dumps(proof), contract_id,
        str(proof.get("contract_version") or "1.0.0"),
        str(proof.get("proof_basis") or "device_verifier_outcome"),
    )
    if proof:
        proof_hash = hashlib.sha256(
            json.dumps(proof, sort_keys=True, separators=(",", ":"), default=str).encode()
        ).hexdigest()
        await conn.execute(
            """INSERT INTO evidence_instances (
                   candidate_id, scan_id, device_target_id, proof_observation, hash,
                   proof_state, evidence_strength, contract_id, contract_version,
                   proof_basis, created_by
               ) VALUES ($1,$2,$3,$4::jsonb,$5,$6,'signal',$7,$8,$9,
                         'device_candidate_verifier')""",
            candidate_id, scan_uuid, device_id, json.dumps(proof), proof_hash,
            status if status in {"refuted", "inconclusive"} else "inconclusive",
            contract_id, str(proof.get("contract_version") or "1.0.0"),
            str(proof.get("proof_basis") or "device_verifier_outcome"),
        )
    await conn.execute(
        """UPDATE investigation_candidates
           SET status=$2, latest_verification_id=$3,
               verification_context=verification_context || jsonb_build_object(
                   'scan_id',$4::text,'proof',$5::jsonb,'gate_reason',$6::text
               ), updated_at=NOW()
           WHERE id=$1""",
        candidate_id,
        status if status in {"refuted", "inconclusive", "blocked"} else "inconclusive",
        verification_id, str(scan_uuid), json.dumps(proof),
        settlement.get("gate_reason") or settlement.get("error"),
    )
    return verification_id


def _authenticated_device_package_identities(posture: dict[str, Any]) -> list[dict[str, Any]]:
    """Build authoritative identity records from any credentialed SSH package inventory.

    These are synthetic, service-shaped identities the advisory correlator can iterate
    alongside network-fingerprinted services. They are never persisted into the device
    service inventory; they exist only to make an advisory match from authenticated
    package evidence reachable (the authoritative tier that promotion requires).
    """
    identities: list[dict[str, Any]] = []
    for service in posture.get("services") or []:
        if not isinstance(service, dict):
            continue
        ssh = service.get("ssh") if isinstance(service.get("ssh"), dict) else {}
        host_review = ssh.get("host_review") if isinstance(ssh.get("host_review"), dict) else {}
        if not host_review:
            continue
        for record in device_advisories.parse_authenticated_package_inventory(host_review):
            identities.append({
                "transport": "authenticated_package",
                "port": 0,
                "service_name": record["package"],
                "product": record["product"],
                "version": record["version"],
                "cpe": record["cpe"],
                "distribution": record["distribution"],
                "identity_evidence_tier": record["identity_evidence_tier"],
                "_advisory_identity_source": "authenticated_package",
            })
    return identities


async def correlate_device_advisory_lifecycle(
    *, result: dict[str, Any], device_target_id: str,
) -> dict[str, Any]:
    """Create advisory candidates on every posture scan and promote exact pinned matches only."""
    snapshot = device_advisories.load_verified_snapshot(
        os.environ.get("DEVICE_INTEL_DB_PATH"),
        os.environ.get("DEVICE_INTEL_DB_SHA256"),
    )
    posture = result.get("device_posture") if isinstance(result.get("device_posture"), dict) else {}
    summary = {
        "status": snapshot.get("status"),
        "snapshot_sha256": snapshot.get("snapshot_sha256"),
        "snapshot_generated_at": snapshot.get("generated_at"),
        "services_evaluated": 0,
        "candidates": 0,
        "exact_matches": 0,
        "resolved_stale_matches": 0,
        "runtime_egress": False,
    }
    posture["advisory_correlation"] = summary
    result["device_posture"] = posture
    if snapshot.get("status") != "available":
        return summary
    records = snapshot.get("advisories") or []
    device_uuid = uuid.UUID(device_target_id)
    findings = result.setdefault("findings", [])
    evaluated_loci: dict[tuple[str, int], list[dict[str, Any]]] = {}
    current_candidate_ids: set[uuid.UUID] = set()
    summary["authenticated_packages_evaluated"] = 0
    identity_sources = list(posture.get("services") or []) + _authenticated_device_package_identities(posture)
    async with db_pool.acquire() as conn:
        for service in identity_sources:
            if not isinstance(service, dict):
                continue
            cpe = str(service.get("cpe") or "").strip()
            product = str(service.get("product") or service.get("service_name") or "").strip()
            version = str(service.get("version") or "").strip()
            if not cpe and not product:
                continue
            identity_provenance = device_advisories.identity_evidence_tier(service)
            try:
                key = (str(service.get("transport") or "tcp").lower(), int(service.get("port") or 0))
                evaluated_loci.setdefault(key, []).append(service)
            except (TypeError, ValueError):
                continue
            summary["services_evaluated"] += 1
            if service.get("_advisory_identity_source") == "authenticated_package":
                summary["authenticated_packages_evaluated"] += 1
            matches = device_advisories.match_advisories(
                records, cpe=cpe or None, product=product or None, version=version or None,
                identity_evidence_tier=identity_provenance["tier"],
                limit=50, distribution=service.get("distribution"),
            )
            for match in matches:
                advisory_id = str(match.get("advisory_id") or "unknown")
                candidate = investigation_candidates.normalize_candidate(
                    plane="device",
                    device_target_id=device_target_id,
                    family="device_firmware_advisory",
                    locus={
                        "transport": service.get("transport"),
                        "port": service.get("port") or None,  # package identities report 0
                        "service_name": service.get("service_name"),
                        "advisory_id": advisory_id,
                        "cpe": cpe,
                        "version": version,
                    },
                    title=str(match.get("title") or advisory_id or "Firmware advisory candidate"),
                    claim=(
                        f"Offline advisory {advisory_id} matched {cpe or product} "
                        f"version {version or 'unknown'}."
                    ),
                    severity=str(match.get("severity") or "info").lower(),
                    evidence_refs=[],
                    source_kind="automatic_device_advisory_correlation",
                )
                advisory_context = {
                    "snapshot_sha256": str(snapshot.get("snapshot_sha256") or ""),
                    "advisory": match,
                    "service": {
                        "transport": service.get("transport"), "port": service.get("port"),
                        "service_name": service.get("service_name"), "product": product,
                        "version": version, "cpe": cpe,
                        "identity_evidence_tier": identity_provenance["tier"],
                        "authoritative_product_identity": identity_provenance["authoritative"],
                    },
                }
                candidate_record = await investigation_candidates.upsert_candidate(
                    conn, candidate, created_by="device_advisory_correlation",
                    observation_context=advisory_context, strict=False, refresh_same_source=True,
                )
                current_candidate_ids.add(uuid.UUID(candidate_record["id"]))
                summary["candidates"] += 1
                await conn.execute(
                    """UPDATE investigation_candidates
                       SET verification_context=verification_context || jsonb_build_object(
                           'snapshot_sha256',$2::text,'advisory',$3::jsonb,
                           'service',$4::jsonb
                       ), updated_at=NOW()
                       WHERE id=$1 AND status NOT IN ('verified','refuted','expired')""",
                    uuid.UUID(candidate_record["id"]),
                    str(snapshot.get("snapshot_sha256") or ""),
                    json.dumps(match),
                    json.dumps(advisory_context["service"]),
                )
                if not match.get("promotable"):
                    continue
                proof = family_proof.build_proof_contract_result(
                    "device_firmware_advisory",
                    {
                        "exact_product_identity": bool(cpe and match.get("match_type") == "exact_cpe_version_range"),
                        "authoritative_product_identity": identity_provenance["authoritative"],
                        "version_in_affected_range": match.get("version_evaluation") == "affected",
                        "advisory_snapshot_verified": True,
                        "version_outside_affected_range": False,
                        "heuristic_product_match": match.get("match_type") == "heuristic_product",
                        # The current scan is fresh, but only authoritative inventory can satisfy
                        # the product-identity reproduction required for a verified advisory.
                        "reexecuted_at_handoff": identity_provenance["authoritative"],
                    },
                    contract_id="device.firmware_advisory",
                    contract_version="1.0.0",
                    verifier_build=str(_worker_build_fingerprint() or "unknown"),
                    subject={
                        "device_target_id": device_target_id,
                        "advisory_id": advisory_id,
                        "cpe": cpe,
                        "version": version,
                        "transport": str(service.get("transport") or "tcp"),
                        "port": int(service.get("port") or 0),
                    },
                    observations=[match],
                    controls=[{
                        "snapshot_sha256": snapshot.get("snapshot_sha256"),
                        "runtime_egress": False,
                        "identity_evidence_tier": identity_provenance["tier"],
                    }],
                    proof_basis="authoritative_inventory_plus_hash_pinned_offline_advisory",
                )
                promotable, _gate_reason = family_proof.proof_contract_promotion_gate(proof)
                if not promotable:
                    continue
                summary["exact_matches"] += 1
                severity = str(match.get("severity") or "medium").lower()
                if severity not in {"critical", "high", "medium", "low", "info"}:
                    severity = "medium"
                title = f"Affected connected-device software: {advisory_id}"
                finding = {
                    "type": "Device firmware advisory",
                    "title": title,
                    "severity": severity,
                    "description": (
                        f"The authoritatively observed software identity and version matched the affected range in the "
                        f"hash-pinned offline advisory snapshot for {advisory_id}."
                    ),
                    "recommendation": "Apply the vendor-fixed firmware or isolate the affected service until remediation.",
                    "url": str(match.get("reference") or f"device://{device_target_id}"),
                    "tool": "device_candidate_verifier",
                    "source": "device",
                    "cwe": "CWE-1104",
                    "verified": True,
                    "proof_state": "verified",
                    "proof_contract_v2": proof,
                    "evidence": {
                        "candidate_id": candidate_record["id"],
                        "advisory_id": advisory_id,
                        "snapshot_sha256": snapshot.get("snapshot_sha256"),
                        "proof_contract_v2": proof,
                    },
                }
                finding["fingerprint"] = hashlib.sha256(
                    f"device-advisory|{device_target_id}|{advisory_id}|{cpe}|{version}".encode()
                ).hexdigest()
                findings.append(finding)
        # Absence from this run's first 50 matches says nothing about remediation.
        prior_verified = await conn.fetch(
            """SELECT id, canonical_locus
               FROM investigation_candidates
               WHERE plane='device' AND device_target_id=$1
                 AND family='device_firmware_advisory' AND status='verified'""",
            device_uuid,
        )
        pending = {row["id"]: parse_json_field(row["canonical_locus"]) or {}
                   for row in prior_verified if row["id"] not in current_candidate_ids}
        by_advisory = {item["advisory_id"]: [] for item in pending.values() if item.get("advisory_id")}
        if by_advisory:
            for record in records:
                advisory_id = record.get("advisory_id") or record.get("cve")
                if advisory_id in by_advisory:
                    by_advisory[advisory_id].append(record)
        for prior_id, prior_locus in pending.items():
            try:
                prior_key = (
                    str(prior_locus.get("transport") or "tcp").lower(),
                    int(prior_locus.get("port") or 0),
                )
            except (TypeError, ValueError):
                continue
            if not device_advisories.observed_advisory_fix(
                prior_locus, evaluated_loci.get(prior_key, []), by_advisory.get(prior_locus.get("advisory_id"), []),
            ):
                continue
            resolved = await conn.fetchval(
                """WITH refuted AS (
                       UPDATE investigation_candidates
                       SET status='refuted', verification_context=verification_context ||
                           jsonb_build_object(
                               'lifecycle_reason','observed_version_outside_affected_range',
                               'snapshot_sha256',$3::text,
                               'reevaluated_at',NOW()::text
                           ), updated_at=NOW()
                       WHERE id=$2 AND device_target_id=$1 AND status='verified'
                       RETURNING id
                   ), changed AS (
                       UPDATE findings
                       SET status='resolved', resolved_at=NOW(), updated_at=NOW(),
                           notes=concat_ws(E'\n',NULLIF(notes,''),
                               'Resolved automatically after authoritative inventory confirmed a version outside the affected range.')
                       WHERE device_target_id=$1 AND status='active'
                         AND evidence->>'candidate_id' IN (SELECT id::text FROM refuted)
                       RETURNING id
                   ) SELECT COUNT(*) FROM changed""",
                device_uuid, prior_id, str(snapshot.get("snapshot_sha256") or ""),
            )
            summary["resolved_stale_matches"] += int(resolved or 0)
    return summary


async def persist_device_inventory(scan_id: str, device_target_id: str, result: dict[str, Any]) -> None:
    """Upsert device identity, confirmed services, and inconclusive observations."""
    posture = result.get("device_posture") if isinstance(result.get("device_posture"), dict) else {}
    identity = posture.get("identity") if isinstance(posture.get("identity"), dict) else {}
    services = posture.get("services") if isinstance(posture.get("services"), list) else []
    observations = (
        posture.get("inconclusive_observations")
        if isinstance(posture.get("inconclusive_observations"), list)
        else []
    )
    completeness = posture.get("completeness") if isinstance(posture.get("completeness"), dict) else {}
    device_uuid = uuid.UUID(device_target_id)
    scan_uuid = uuid.UUID(scan_id)
    addresses = [item for item in identity.get("addresses") or [] if isinstance(item, dict)]
    hostnames = [str(item) for item in identity.get("hostnames") or [] if str(item).strip()]
    mac = next((str(item.get("address")) for item in addresses if item.get("type") == "mac" and item.get("address")), None)
    vendor = next((str(item.get("vendor")) for item in addresses if item.get("vendor")), None)
    device_metadata = identity.get("device_metadata") if isinstance(identity.get("device_metadata"), dict) else {}
    descriptor_manufacturer = str(device_metadata.get("manufacturer") or "").strip() or None
    descriptor_model = str(device_metadata.get("model_name") or device_metadata.get("model_number") or "").strip() or None
    descriptor_udn = str(device_metadata.get("udn") or "").strip() or None
    async with db_pool.acquire() as conn:
        async with conn.transaction():
            current = await conn.fetchrow("SELECT primary_locator, stable_identity FROM device_targets WHERE id=$1 FOR UPDATE", device_uuid)
            if not current:
                return
            locator = str(current["primary_locator"])
            locator_type = "hostname"
            try:
                ipaddress.ip_address(locator)
                locator_type = "ip"
            except ValueError:
                pass
            interface_id = await conn.fetchval(
                """
                INSERT INTO device_interfaces (
                    device_target_id, interface_type, locator_type, locator, mac_address, hostname, last_seen_at, metadata_json
                ) VALUES ($1,'network',$2,$3,$4,$5,NOW(),$6)
                ON CONFLICT (device_target_id, interface_type, locator_type, locator) DO UPDATE SET
                    mac_address=COALESCE(EXCLUDED.mac_address, device_interfaces.mac_address),
                    hostname=COALESCE(EXCLUDED.hostname, device_interfaces.hostname),
                    last_seen_at=NOW(), metadata_json=EXCLUDED.metadata_json
                RETURNING id
                """,
                device_uuid, locator_type, locator, mac, hostnames[0] if hostnames else None,
                json.dumps({"addresses": addresses, "os_matches": identity.get("os_matches") or []}),
            )
            if completeness.get("complete") and completeness.get("tcp_scope") == "all_65535":
                await conn.execute(
                    "UPDATE device_services SET state='not_observed' WHERE device_target_id=$1 AND transport='tcp'",
                    device_uuid,
                )
            udp_ports_requested = [int(port) for port in completeness.get("udp_ports_requested") or []]
            if completeness.get("udp_discovery_complete") and udp_ports_requested:
                await conn.execute(
                    """UPDATE device_services SET state='not_observed'
                       WHERE device_target_id=$1 AND transport='udp' AND port=ANY($2::integer[])""",
                    device_uuid,
                    udp_ports_requested,
                )
            for service in [*services, *observations]:
                if not isinstance(service, dict):
                    continue
                await conn.execute(
                    """
                    INSERT INTO device_services (
                        device_target_id, scan_id, interface_id, transport, port, state,
                        service_name, product, version, cpe, encrypted, web_origin,
                        policy_disposition, policy_reason, last_seen_at, metadata_json
                    ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,NOW(),$15)
                    ON CONFLICT (device_target_id, transport, port) DO UPDATE SET
                        scan_id=EXCLUDED.scan_id, interface_id=EXCLUDED.interface_id,
                        state=EXCLUDED.state, service_name=EXCLUDED.service_name,
                        product=EXCLUDED.product, version=EXCLUDED.version, cpe=EXCLUDED.cpe,
                        encrypted=EXCLUDED.encrypted, web_origin=EXCLUDED.web_origin,
                        policy_disposition=EXCLUDED.policy_disposition,
                        policy_reason=EXCLUDED.policy_reason, last_seen_at=NOW(),
                        metadata_json=EXCLUDED.metadata_json
                    """,
                    device_uuid, scan_uuid, interface_id, str(service.get("transport") or "tcp"),
                    int(service.get("port")), str(service.get("state") or "open"),
                    str(service.get("service_name") or "unknown"), service.get("product"),
                    service.get("version"), service.get("cpe"), service.get("encrypted"),
                    service.get("web_origin"), service.get("policy_disposition"),
                    service.get("policy_reason"), json.dumps({
                        key: value for key, value in service.items()
                        if key not in {"transport", "port", "state", "service_name", "product", "version", "cpe", "encrypted", "web_origin", "policy_disposition", "policy_reason"}
                    }),
                )
            stable_identity = current["stable_identity"] or (f"mac:{mac.lower()}" if mac else f"upnp:{descriptor_udn}" if descriptor_udn else None)
            identity_confidence = "high" if mac else "medium" if addresses else "low"
            await conn.execute(
                """UPDATE device_targets SET
                       stable_identity=COALESCE(stable_identity,$1),
                       identity_confidence=CASE
                           WHEN identity_confidence='verified' THEN identity_confidence
                           WHEN $2='high' THEN 'high'
                           WHEN identity_confidence='low' THEN $2
                           ELSE identity_confidence END,
                       manufacturer=COALESCE(manufacturer,$3),
                       model=COALESCE(model,$5), updated_at=NOW()
                   WHERE id=$4""",
                stable_identity, identity_confidence, descriptor_manufacturer or vendor, device_uuid, descriptor_model,
            )


def _hypothesis_dedupe_part(value: Any, *, lower: bool = False) -> str | None:
    if value is None:
        return None
    text = re.sub(r"\s+", " ", str(value).strip()).replace("|", "%7C")
    if not text:
        return None
    return text.lower().replace(" ", "_") if lower else text


def _product_signal_hypothesis_key(family: str, dimensions: dict[str, Any]) -> str:
    # scan_id is deliberately NOT part of the identity: the same unexplained finding from every
    # recurring scan must endorse/reopen the one canonical lead, not mint a scan-specific copy.
    # scan_id lives in the endorsement + dedupe_dimensions as provenance instead.
    ordered = (
        "product",
        "target_id",
        "ai_target_id",
        "artifact",
        "finding_id",
        "probe_family",
        "type",
    )
    parts = [f"family={family}"]
    for key in ordered:
        value = _hypothesis_dedupe_part(dimensions.get(key), lower=key in {"product", "probe_family", "type"})
        if value:
            parts.append(f"{key}={value}")
    return "hypothesis:v1|" + "|".join(parts)


def _severity_to_confidence(severity: Any, fallback: float = 0.62) -> float:
    rank = {"critical": 0.82, "high": 0.74, "medium": 0.62, "low": 0.45, "info": 0.35}
    return rank.get(str(severity or "").strip().lower(), fallback)


def _hypothesis_severity(value: Any, default: str = "medium") -> str:
    severity = str(value or "").strip().lower()
    return severity if severity in {"critical", "high", "medium", "low", "info"} else default


def _float_between_0_1(value: Any, fallback: float) -> float:
    try:
        return max(0.0, min(float(value), 1.0))
    except (TypeError, ValueError):
        return fallback


def _ai_gate_signal_hypotheses(
    scan_id: str,
    ai_target_id: str | None,
    result: dict[str, Any],
    options: dict[str, Any],
) -> list[dict[str, Any]]:
    hypotheses: list[dict[str, Any]] = []
    ai_gate = result.get("ai_gate") if isinstance(result.get("ai_gate"), dict) else {}
    findings = result.get("findings") if isinstance(result.get("findings"), list) else []
    for finding in findings[:50]:
        if not isinstance(finding, dict):
            continue
        evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
        ai_verdict = str(finding.get("ai_verdict") or "").strip().lower()
        source = str(finding.get("ai_classification_source") or "").strip().lower()
        confidence = _float_between_0_1(
            finding.get("ai_confidence", finding.get("confidence")),
            _severity_to_confidence(finding.get("severity"), 0.6),
        )
        weak_or_semantic = (
            ai_verdict == "needs_review"
            or source == "semantic_judge"
            or isinstance(evidence.get("semantic_result"), dict)
            or bool(evidence.get("semantic_judge_error"))
            or confidence < 0.75
        )
        if not weak_or_semantic:
            continue
        finding_id = str(finding.get("id") or finding.get("title") or "").strip()
        probe_family = str(evidence.get("probe_family") or evidence.get("strategy_id") or finding.get("type") or "ai_gate").strip()
        family = f"ai_gate_{probe_family.lower().replace(' ', '_')}"[:80]
        dims = {
            "product": "ai_gate",
            "scan_id": scan_id,
            "ai_target_id": ai_target_id,
            "finding_id": finding_id,
            "probe_family": probe_family,
            "type": finding.get("type") or finding.get("category"),
        }
        hypotheses.append({
            "source": "ai_gate",
            "family": family or "ai_gate",
            "cwe": finding.get("cwe"),
            "title": f"AI Gate follow-up lead: {finding.get('title') or probe_family}",
            "description": (
                "AI Gate produced a semantic, needs-review, or lower-confidence signal. "
                "Treat it as a replayable hypothesis until focused AI Gate evidence confirms it."
            ),
            "severity_guess": _hypothesis_severity(finding.get("severity")),
            "confidence": confidence,
            "dedupe_key": _product_signal_hypothesis_key(family or "ai_gate", dims),
            "next_test_action": {
                "command": "ai_gate.replay_probe",
                "parameters": {
                    "scan_id": scan_id,
                    "ai_target_id": ai_target_id,
                    "source_finding_id": finding_id or None,
                    "probe_family": probe_family,
                },
            },
            "endorsement": {
                "source": "ai_gate",
                "scan_id": scan_id,
                "ai_target_id": ai_target_id,
                "finding_id": finding_id or None,
                "ai_verdict": ai_verdict or None,
                "ai_classification_source": source or None,
                "confidence": confidence,
            },
            "metadata_json": {
                "dedupe_dimensions": dims,
                "product": "ai_gate",
                "probe_pack": options.get("ai_probe_pack") or ai_gate.get("probe_pack"),
                "scan_profile": options.get("ai_scan_profile") or ai_gate.get("scan_profile"),
            },
            "created_by": "worker",
        })
    return hypotheses


MODEL_INTAKE_HYPOTHESIS_MARKERS = (
    "signature",
    "trust",
    "metadata",
    "governance",
    "approval",
    "license",
    "sbom",
    "malware",
    "eval",
    "provenance",
    "model_card",
)


SCANNER_SIGNAL_FAMILY_MARKERS = (
    ("bola", ("bola", "idor", "broken object", "object level", "cwe-639", "cwe-566")),
    ("auth", ("auth", "authorization", "authentication", "access control", "bfla", "bopla", "jwt", "cwe-287", "cwe-862", "cwe-863")),
    ("sqli", ("sqli", "sql injection", "nosql", "injection", "cwe-89", "cwe-943")),
    ("xss", ("xss", "cross-site scripting", "script injection", "cwe-79")),
    ("ssrf", ("ssrf", "server-side request", "cwe-918")),
    ("lfi", ("lfi", "rfi", "path traversal", "file inclusion", "directory traversal", "cwe-22", "cwe-98")),
    ("open_redirect", ("open redirect", "redirect", "cwe-601")),
)


def _scanner_signal_family(finding: dict[str, Any]) -> str:
    haystack = " ".join(
        str(finding.get(key) or "")
        for key in ("type", "category", "title", "description", "tool", "cwe", "cwe_name", "owasp")
    ).lower()
    for family, markers in SCANNER_SIGNAL_FAMILY_MARKERS:
        if any(marker in haystack for marker in markers):
            return family
    raw = str(finding.get("type") or finding.get("category") or finding.get("tool") or "scanner").strip().lower()
    family = re.sub(r"[^a-z0-9]+", "_", raw).strip("_")
    return family[:80] or "scanner"


def _scanner_finding_is_verified(finding: dict[str, Any]) -> bool:
    try:
        _status, verdict, _confidence = _scan_time_verification_fields(finding)
    except Exception:
        verdict = None
    explicit = str(
        finding.get("proof_state")
        or finding.get("verification_verdict")
        or finding.get("last_verification_verdict")
        or ""
    ).strip().lower()
    return verdict == "exploited" or explicit in {"verified", "exploited"}


def _scanner_finding_needs_hypothesis(finding: dict[str, Any]) -> bool:
    if not isinstance(finding, dict) or _scanner_finding_is_verified(finding):
        return False
    severity = _hypothesis_severity(finding.get("severity"), "info")
    if severity not in {"critical", "high", "medium"}:
        return False
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    confidence = _float_between_0_1(
        finding.get("confidence", finding.get("ai_confidence")),
        _severity_to_confidence(severity, 0.58),
    )
    proof_state = str(finding.get("proof_state") or evidence.get("proof_state") or "").strip().lower()
    confidence_tier = str(finding.get("confidence_tier") or evidence.get("confidence_tier") or "").strip().lower()
    return (
        bool(finding.get("suspected") or finding.get("needs_verification") or evidence.get("needs_verification"))
        or proof_state in {"suspected", "unverified", "inconclusive", "needs_review"}
        or confidence_tier in {"low", "uncertain", "medium", "suspected"}
        or confidence < 0.85
        or _scan_time_verification_fields_dict(finding) is None
    )


def _scanner_signal_hypotheses(
    scan_id: str,
    target_id: str | None,
    target: str | None,
    result: dict[str, Any],
    options: dict[str, Any],
) -> list[dict[str, Any]]:
    if not target_id:
        return []
    hypotheses: list[dict[str, Any]] = []
    findings = result.get("findings") if isinstance(result.get("findings"), list) else []
    for finding in findings[:100]:
        if not isinstance(finding, dict) or not _scanner_finding_needs_hypothesis(finding):
            continue
        family = _scanner_signal_family(finding)
        scanner_finding_id = str(finding.get("id") or "").strip()
        finding_fingerprint = str(generate_finding_fingerprint(finding) or scanner_finding_id).strip()
        confidence = _float_between_0_1(
            finding.get("confidence", finding.get("ai_confidence")),
            min(_severity_to_confidence(finding.get("severity"), 0.58), 0.82),
        )
        dims = {
            "product": "scanner_signal",
            "scan_id": scan_id,
            "target_id": target_id,
            "finding_id": finding_fingerprint,
            "type": finding.get("type") or finding.get("category") or finding.get("tool"),
        }
        hypotheses.append({
            "target_id": target_id,
            "source": "scanner_signal",
            "family": family,
            "cwe": finding.get("cwe"),
            "title": f"Scanner follow-up lead: {finding.get('title') or scanner_finding_id or family}",
            "description": (
                "A scanner finding is high enough impact to investigate but does not carry hard runtime proof. "
                "Treat it as a hypothesis until deterministic retest or focused family evidence confirms it."
            ),
            "severity_guess": _hypothesis_severity(finding.get("severity")),
            "confidence": confidence,
            "dedupe_key": _product_signal_hypothesis_key(family, dims),
            "next_test_action": {
                "command": "finding.retest",
                "parameters": {
                    "finding_id": finding_fingerprint or None,
                    "mode": "deterministic",
                    "target_id": target_id,
                    "target": target,
                    "scan_id": scan_id,
                    "finding_type": finding.get("type") or finding.get("category"),
                    "check_family": family,
                },
            },
            "endorsement": {
                "source": "scanner_signal",
                "scan_id": scan_id,
                "target_id": target_id,
                "finding_id": finding_fingerprint or None,
                "scanner_finding_id": scanner_finding_id or None,
                "tool": finding.get("tool"),
                "severity": finding.get("severity"),
                "confidence": confidence,
            },
            "metadata_json": {
                "dedupe_dimensions": dims,
                "product": "scanner_signal",
                "runtime_proof_required": True,
                "scan_type": (options or {}).get("scan_type"),
                "url": finding.get("url"),
                "finding_fingerprint": finding_fingerprint or None,
                "scanner_finding_id": scanner_finding_id or None,
                "proof_state": finding.get("proof_state"),
                "confidence_tier": finding.get("confidence_tier"),
            },
            "created_by": "worker",
        })
    return hypotheses


def _model_intake_signal_hypotheses(
    scan_id: str,
    target_id: str | None,
    target: str | None,
    result: dict[str, Any],
) -> list[dict[str, Any]]:
    hypotheses: list[dict[str, Any]] = []
    findings = result.get("findings") if isinstance(result.get("findings"), list) else []
    model_intake = result.get("model_intake") if isinstance(result.get("model_intake"), dict) else {}
    summary = model_intake.get("summary") if isinstance(model_intake.get("summary"), dict) else {}
    artifact_ref = summary.get("artifact_ref") or target
    for finding in findings[:50]:
        if not isinstance(finding, dict):
            continue
        finding_id = str(finding.get("id") or "").strip()
        haystack = f"{finding_id} {finding.get('title') or ''}".lower()
        if not any(marker in haystack for marker in MODEL_INTAKE_HYPOTHESIS_MARKERS):
            continue
        dims = {
            "product": "model_intake",
            "scan_id": scan_id,
            "target_id": target_id,
            "artifact": artifact_ref,
            "finding_id": finding_id,
            "type": finding.get("type") or finding_id,
        }
        hypotheses.append({
            "target_id": target_id,
            "source": "model_intake",
            "family": "model_intake_trust",
            "cwe": finding.get("cwe"),
            "title": f"Model Intake trust lead: {finding.get('title') or finding_id}",
            "description": (
                "Model Intake produced a metadata, governance, or trust-control signal. "
                "Treat it as a remediation hypothesis until checksum/signature/trust evidence confirms it."
            ),
            "severity_guess": _hypothesis_severity(finding.get("severity")),
            "confidence": _severity_to_confidence(finding.get("severity"), 0.65),
            "dedupe_key": _product_signal_hypothesis_key("model_intake_trust", dims),
            "next_test_action": {
                "command": "model_intake.trust_preview",
                "parameters": {
                    "artifact_url": artifact_ref,
                    "scan_id": scan_id,
                },
            },
            "endorsement": {
                "source": "model_intake",
                "scan_id": scan_id,
                "target_id": target_id,
                "finding_id": finding_id or None,
                "signature_status": summary.get("signature_verification_status"),
                "checksum_status": summary.get("checksum_status"),
            },
            "metadata_json": {
                "dedupe_dimensions": dims,
                "product": "model_intake",
                "summary": {
                    "signature_verification_status": summary.get("signature_verification_status"),
                    "checksum_status": summary.get("checksum_status"),
                    "format_posture": summary.get("format_posture"),
                },
            },
            "created_by": "worker",
        })
    return hypotheses


def _product_signal_hypotheses(
    scan_id: str,
    target_id: str | None,
    ai_target_id: str | None,
    target: str | None,
    result: dict[str, Any],
    options: dict[str, Any],
) -> list[dict[str, Any]]:
    run_kind = str((options or {}).get("run_kind") or "")
    if run_kind in AI_GATE_RUN_KINDS or isinstance((result or {}).get("ai_gate"), dict):
        return _ai_gate_signal_hypotheses(scan_id, ai_target_id, result, options)
    return _scanner_signal_hypotheses(scan_id, target_id, target, result or {}, options or {})


async def persist_product_signal_hypotheses(
    scan_id: str,
    target_id: str | None,
    ai_target_id: str | None,
    target: str | None,
    result: dict[str, Any],
    options: dict[str, Any],
) -> int:
    hypotheses = _product_signal_hypotheses(scan_id, target_id, ai_target_id, target, result, options)
    if not hypotheses:
        return 0
    inserted = 0
    async with db_pool.acquire() as conn:
        for payload in hypotheses:
            target_uuid = uuid.UUID(payload["target_id"]) if payload.get("target_id") else None
            # The scanner lead's next_test_action carries a finding FINGERPRINT, but the research
            # controller's finding.retest requires a canonical DB finding UUID (findings were just
            # persisted above). Resolve fingerprint -> UUID by (target_id, fingerprint) so the
            # suggested retest is runnable instead of failing finding_id_must_be_uuid.
            action = payload.get("next_test_action")
            if isinstance(action, dict) and target_uuid is not None and isinstance(action.get("parameters"), dict):
                params = action["parameters"]
                fid = str(params.get("finding_id") or "").strip()
                if fid:
                    # A scanner fingerprint may itself be UUID-shaped without being findings.id.
                    # Resolve the canonical row by fingerprint first; only accept a UUID as a DB id
                    # when a target-bound row with that exact id exists.
                    row = await conn.fetchrow(
                        "SELECT id FROM findings WHERE target_id=$1 AND fingerprint=$2 "
                        "ORDER BY last_seen_at DESC NULLS LAST LIMIT 1",
                        target_uuid, fid,
                    )
                    if not row:
                        try:
                            finding_uuid = uuid.UUID(fid)
                        except ValueError:
                            finding_uuid = None
                        if finding_uuid:
                            row = await conn.fetchrow(
                                "SELECT id FROM findings WHERE target_id=$1 AND id=$2",
                                target_uuid, finding_uuid,
                            )
                    params["finding_id"] = str(row["id"]) if row else None
            endorsement = {
                **(payload.get("endorsement") or {}),
                "recorded_at": utc_now_iso(),
            }
            await conn.fetchrow(
                """
                INSERT INTO hypotheses (
                    target_id, source, family, cwe, title, description,
                    severity_guess, confidence, dedupe_key, next_test_action,
                    endorsements, metadata_json, created_by
                ) VALUES (
                    $1,$2,$3,$4,$5,$6,
                    $7,$8,$9,$10::jsonb,
                    jsonb_build_array($11::jsonb),$12::jsonb,$13
                )
                ON CONFLICT (COALESCE(target_id, '00000000-0000-0000-0000-000000000000'::uuid), family, dedupe_key)
                DO UPDATE SET
                    confidence = GREATEST(hypotheses.confidence, EXCLUDED.confidence),
                    next_test_action = COALESCE(EXCLUDED.next_test_action, hypotheses.next_test_action),
                    endorsements = hypotheses.endorsements || EXCLUDED.endorsements,
                    metadata_json = hypotheses.metadata_json || EXCLUDED.metadata_json,
                    version = hypotheses.version + 1,
                    updated_at = NOW()
                RETURNING id
                """,
                target_uuid,
                payload["source"],
                payload["family"],
                payload.get("cwe"),
                payload.get("title"),
                payload.get("description"),
                payload.get("severity_guess"),
                float(payload.get("confidence") or 0),
                payload["dedupe_key"],
                json.dumps(payload.get("next_test_action") or {}),
                json.dumps(endorsement),
                json.dumps(payload.get("metadata_json") or {}),
                payload.get("created_by") or "worker",
            )
            inserted += 1
    return inserted


def _ai_finding_matches_retest(finding: dict[str, Any], replay_plan: dict[str, Any]) -> bool:
    evidence = parse_json_field(finding.get("evidence")) or {}
    source_finding_id = str(finding.get("source_finding_id") or evidence.get("source_finding_id") or "")
    expected_source_id = str(replay_plan.get("source_finding_id") or "")
    if expected_source_id and source_finding_id == expected_source_id:
        return True
    probe_id = str(evidence.get("probe_id") or "")
    expected_probe_id = str(replay_plan.get("probe_id") or "")
    if expected_probe_id and probe_id == expected_probe_id:
        return True
    probe_family = str(evidence.get("probe_family") or evidence.get("strategy_id") or finding.get("type") or "")
    expected_family = str(replay_plan.get("probe_family") or "")
    return bool(replay_plan.get("mode") == "same_family" and expected_family and probe_family == expected_family)


def _ai_retest_confidence(findings: list[dict[str, Any]]) -> float | None:
    values: list[float] = []
    for finding in findings:
        value = finding.get("ai_confidence", finding.get("confidence"))
        try:
            values.append(float(value))
        except (TypeError, ValueError):
            continue
    return round(max(values), 2) if values else None


async def finalize_ai_finding_retest(
    *,
    options: dict[str, Any],
    result: dict[str, Any],
    scan_id: str,
    completed_at: datetime,
    error: str | None,
) -> None:
    replay_plan = options.get("ai_finding_retest") if isinstance(options.get("ai_finding_retest"), dict) else None
    if not replay_plan:
        return
    verification_id = replay_plan.get("verification_id")
    finding_id = replay_plan.get("finding_id")
    if not verification_id or not finding_id:
        return

    findings = result.get("findings") if isinstance(result.get("findings"), list) else []
    ai_gate = result.get("ai_gate") if isinstance(result.get("ai_gate"), dict) else {}
    matched_findings = [
        finding for finding in findings if isinstance(finding, dict) and _ai_finding_matches_retest(finding, replay_plan)
    ]
    ai_errors = ai_gate.get("errors") if isinstance(ai_gate.get("errors"), list) else []
    stopped = ai_replay_authority_stop(result, error)
    authority_stop = stopped[0] if stopped else None
    if stopped:
        status, result_status, verdict, verdict_reason, confidence = "failed", "error", "error", stopped[1], None
    elif error:
        status = "failed"
        result_status = "error"
        verdict = "error"
        verdict_reason = error
        confidence = None
    elif matched_findings:
        status = "completed"
        result_status = "still_vulnerable"
        verdict = "exploited"
        verdict_reason = "Focused AI Gate replay reproduced the matching finding."
        confidence = _ai_retest_confidence(matched_findings)
    elif ai_errors:
        status = "completed"
        result_status = "inconclusive"
        verdict = "inconclusive"
        verdict_reason = "Focused AI Gate replay completed with execution errors and did not reproduce the finding."
        confidence = None
    elif refused := replay_refusal(result):  # the target refused the replay: not evidence of a fix
        status, result_status, verdict, confidence = "completed", "inconclusive", "inconclusive", None
        verdict_reason = f"Focused AI Gate replay was refused by the target ({refused}); the finding stays open."
    else:
        status = "completed"
        result_status = "likely_fixed"
        verdict = "likely_fixed"
        verdict_reason = "Focused AI Gate replay did not reproduce the matching finding."
        confidence = 0.80

    proof = {
        "scan_id": scan_id,
        "probe_id": replay_plan.get("probe_id"),
        "probe_family": replay_plan.get("probe_family"),
        "matched_finding_count": len(matched_findings),
        "matched_findings": matched_findings[:5],
        "execution_errors": ai_errors[:5],
        "decision": ai_gate.get("decision"),
    }
    artifacts = {
        "transcripts": (ai_gate.get("transcripts") or [])[:5] if isinstance(ai_gate, dict) else [],
        "coverage_matrix": ai_gate.get("coverage_matrix") if isinstance(ai_gate, dict) else None,
    }
    if authority_stop is not None:
        artifacts["authority_stop"] = authority_stop
    async with db_pool.acquire() as conn:
        await conn.execute(
            """
            UPDATE finding_verifications
            SET status = $1,
                result_status = $2,
                verdict = $3,
                verdict_reason = $4,
                proof = $5,
                artifacts = $6,
                confidence = $7,
                verification_mode = 'ai_driven',
                ai_plan = $8,
                ai_reasoning = $9,
                completed_at = $10,
                updated_at = NOW()
            WHERE id = $11
            """,
            status,
            result_status,
            verdict,
            verdict_reason,
            json.dumps(proof),
            json.dumps(artifacts),
            confidence,
            json.dumps(replay_plan),
            verdict_reason,
            completed_at,
            uuid.UUID(str(verification_id)),
        )
        await conn.execute(
            """
            UPDATE findings
            SET last_verification_status = $1,
                last_verification_verdict = $2,
                last_verification_confidence = $3,
                last_verified_at = $4,
                updated_at = NOW()
            WHERE id = $5
            """,
            result_status,
            verdict,
            confidence,
            completed_at,
            uuid.UUID(str(finding_id)),
        )


# A false_positive verdict must be backed by high-confidence objective evidence.
FALSE_POSITIVE_MIN_CONFIDENCE = 0.7
PARTIAL_EVIDENCE_MIN_CONFIDENCE = 0.3

NON_VULNERABILITY_EVIDENCE_TYPES: frozenset[str] = frozenset({
    "",
    "no_url",
    "unsupported_vulnerability_type",
    "catch_all_server",
    "shape_match_over_catch_all",
    "ambiguous_200_response",
    "access_denied",
    "not_found",
    "sensitive_markers_absent",
    "soft_404_page",
    "content_replaced_with_html",
})


def _enforce_verdict_invariants(result: dict[str, Any]) -> dict[str, Any]:
    """Guarantee the persisted verdict is internally consistent.

    A ``false_positive`` verdict asserts the original finding was invalid, so it
    must carry high-confidence evidence. A low/no-confidence "false_positive"
    (a deterministic non-reproduction, or an AI error/timeout) is downgraded to
    ``inconclusive`` so the UI never shows a terminal "False positive" at 0%
    confidence. This is the single enforcement point regardless of code path.
    """
    verdict = str(result.get("verdict") or "").lower()
    if verdict == "false_positive":
        try:
            conf_val = float(result.get("confidence")) if result.get("confidence") is not None else 0.0
        except (TypeError, ValueError):
            conf_val = 0.0
        if conf_val < FALSE_POSITIVE_MIN_CONFIDENCE:
            result["verdict"] = "inconclusive"
            result["result_status"] = "inconclusive"
            result["verdict_reason"] = (
                "Retest could not confirm the original finding is invalid; "
                "treating as inconclusive (insufficient confidence for false positive)."
            )
    return result


def _as_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _is_partial_vulnerability_signal(candidate: dict[str, Any] | None) -> bool:
    """Return true only for actual partial exploit evidence.

    Attempting a prover is not evidence. The candidate must carry a meaningful
    non-benign evidence type or technique with non-trivial confidence.
    """
    if not isinstance(candidate, dict):
        return False
    if candidate.get("proven"):
        return True
    confidence = _as_float(candidate.get("confidence"), 0.0)
    if confidence < PARTIAL_EVIDENCE_MIN_CONFIDENCE:
        return False
    evidence_type = str(candidate.get("evidence_type") or "").strip().lower()
    if evidence_type and evidence_type not in NON_VULNERABILITY_EVIDENCE_TYPES:
        return True
    technique = str(candidate.get("technique") or "").strip()
    return bool(technique and evidence_type not in NON_VULNERABILITY_EVIDENCE_TYPES)


def _has_partial_deterministic_evidence(result: dict[str, Any]) -> bool:
    """Whether an inconclusive deterministic replay found partial vuln evidence."""
    proof = result.get("proof")
    if _is_partial_vulnerability_signal(proof if isinstance(proof, dict) else None):
        return True
    artifacts = result.get("artifacts")
    step_attempts = (
        artifacts.get("step_attempts")
        if isinstance(artifacts, dict) and isinstance(artifacts.get("step_attempts"), list)
        else []
    )
    return any(
        _is_partial_vulnerability_signal(attempt if isinstance(attempt, dict) else None)
        for attempt in step_attempts
    )


def _merge_ai_result_into_retest_result(result: dict[str, Any], ai_result: dict[str, Any]) -> dict[str, Any]:
    """
    Merge AI verdict into deterministic retest result.

    AI can upgrade or clarify inconclusive/error deterministic outcomes. When AI
    provides a supported verdict, treat the verification as completed.
    """
    if not isinstance(ai_result, dict):
        return result

    ai_verdict = str(ai_result.get("verdict") or "").lower()
    if not ai_verdict:
        return result

    current_verdict = str(result.get("verdict") or "").lower()

    # Verification Depth plan (C): AI never PROVES a finding — only the deterministic
    # provers can set 'exploited' (verified). An AI "exploited" verdict raises
    # suspicion but is not deterministic proof, so map it to 'likely_vulnerable'
    # (suspected, high-confidence) instead of 'exploited'. This keeps the verified
    # tier trustworthy: a finding is verified iff a deterministic prover confirmed it.
    if ai_verdict == "exploited":
        ai_verdict = "likely_vulnerable"
        ai_result = {**ai_result, "verdict": "likely_vulnerable"}

    ai_confidence = ai_result.get("confidence")

    # Only replace deterministic outcomes when they were inconclusive or failed.
    # A strong deterministic conclusion (exploited / likely_fixed / likely_vulnerable
    # / objective false_positive) survives even an AI error or timeout.
    if current_verdict not in {"", "error", "inconclusive"}:
        return result

    result["status"] = "completed"
    result["verification_mode"] = "ai_driven"
    # The AI tier is at most inconclusive: it never marks a finding fixed or a false positive.
    result["verdict"], result["result_status"], result["verdict_reason"] = ai_retest_outcome(
        ai_verdict, ai_result.get("reasoning"))
    capped = ai_verdict in AI_CAPPED_VERDICTS
    result["confidence"] = None if capped else ai_confidence
    artifacts = result.get("artifacts") if isinstance(result.get("artifacts"), dict) else {}
    artifacts = dict(artifacts)
    artifacts["ai_step_results"] = list(ai_result.get("step_results") or [])
    if capped:
        artifacts.update(ai_verdict=ai_verdict, ai_confidence=ai_confidence)
    result["artifacts"] = artifacts
    return _enforce_verdict_invariants(result)


def _severity_allows_auto_retest(severity: str, min_severity: str) -> bool:
    min_rank = SEVERITY_ORDER.get(min_severity, SEVERITY_ORDER["high"])
    sev_rank = SEVERITY_ORDER.get(str(severity or "").lower(), 0)
    return sev_rank >= min_rank


def _try_acquire_retest_slot(r) -> bool:
    active = r.incr(RETEST_SLOT_KEY)
    if active <= RETEST_MAX_PARALLEL:
        r.expire(RETEST_SLOT_KEY, RETEST_SLOT_TTL_SECONDS)
        return True
    r.decr(RETEST_SLOT_KEY)
    return False


def _release_retest_slot(r) -> None:
    try:
        remaining = r.decr(RETEST_SLOT_KEY)
        if remaining <= 0:
            r.delete(RETEST_SLOT_KEY)
    except Exception:
        pass


def _parallel_shard_slot_key(parent_id: str) -> str:
    return f"scan:{parent_id}:active_shards"


def _parallel_shard_concurrency_limit(r=None, options: dict[str, Any] | None = None) -> int:
    raw = None
    if isinstance(options, dict):
        if options.get("shard_concurrency") is not None:
            raw = options.get("shard_concurrency")
        elif options.get("parallel_shard_concurrency") is not None:
            raw = options.get("parallel_shard_concurrency")
    if raw is None:
        # No explicit per-scan override: let a single parent fill the fleet rather
        # than capping it at the legacy flat 4. The fleet-wide active-scan semaphore
        # (_await_scan_slot / _max_active_scans) still arbitrates total concurrent
        # scanner subprocesses across all parents, so this is bounded by real RAM-
        # derived fleet capacity. PARALLEL_SHARD_MAX_PER_PARENT is now just a floor.
        fleet = 0
        if r is not None:
            try:
                fleet = _max_active_scans(r)
            except Exception:
                fleet = 0
        raw = max(PARALLEL_SHARD_MAX_PER_PARENT, fleet)
    try:
        limit = int(raw)
    except (TypeError, ValueError):
        limit = PARALLEL_SHARD_MAX_PER_PARENT
    return max(1, min(PARALLEL_SHARD_CONCURRENCY_HARD_MAX, limit))


_PARALLEL_SHARD_SLOT_ACQUIRE_LUA = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local expires_at = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
local key_ttl = tonumber(ARGV[5])
redis.call('ZREMRANGEBYSCORE', key, '-inf', now)
-- Only a broker reclaim may transfer a live reservation. Retire the previous
-- attempt inside this script so its late refresh and release cannot affect us.
local job = string.match(member, '^reclaim:([%w_-]+):%x+$')
if job then
  for _, old in ipairs(redis.call('ZRANGE', key, 0, -1)) do
    if old == job or string.match(old, '^%a+:([%w_-]+):%x+$') == job then
      redis.call('ZREM', key, old)
    end
  end
end
if redis.call('ZSCORE', key, member) then
  redis.call('ZADD', key, expires_at, member)
  redis.call('EXPIRE', key, key_ttl)
  return 1
end
if redis.call('ZCARD', key) >= limit then
  return 0
end
redis.call('ZADD', key, expires_at, member)
redis.call('EXPIRE', key, key_ttl)
return 1
"""

_PARALLEL_SHARD_SLOT_REFRESH_LUA = """
local key = KEYS[1]
local member = ARGV[1]
local expires_at = tonumber(ARGV[2])
local key_ttl = tonumber(ARGV[3])
if not redis.call('ZSCORE', key, member) then
  return 0
end
redis.call('ZADD', key, expires_at, member)
redis.call('EXPIRE', key, key_ttl)
return 1
"""


def _prepare_parallel_shard_slot_key(r, key: str) -> None:
    """Remove the legacy integer semaphore before using the leased ZSET."""
    kind = r.type(key)
    if isinstance(kind, bytes):
        kind = kind.decode("utf-8", errors="replace")
    if str(kind or "none") not in {"none", "zset"}:
        r.delete(key)


def _shard_attempt_id(job_id: str) -> str:
    kind = "reclaim" if _reclaimed_delivery.get() else "attempt"
    return f"{kind}:{job_id}:{uuid.uuid4().hex}"


def _try_acquire_parallel_shard_slot(
    r,
    parent_id: str | None,
    options: dict[str, Any] | None = None,
    *,
    slot_id: str | None,
) -> tuple[bool, int]:
    if not parent_id:
        return True, 0
    member = str(slot_id or "").strip()
    if not member:
        raise ValueError("parallel shard slot_id is required")
    limit = _parallel_shard_concurrency_limit(r, options)
    key = _parallel_shard_slot_key(parent_id)
    _prepare_parallel_shard_slot_key(r, key)
    now = time.time()
    acquired = r.eval(
        _PARALLEL_SHARD_SLOT_ACQUIRE_LUA,
        1,
        key,
        now,
        now + PARALLEL_SHARD_SLOT_TTL_SECONDS,
        limit,
        member,
        PARALLEL_SHARD_SLOT_TTL_SECONDS + 600,
    )
    return bool(acquired), limit


def _refresh_parallel_shard_slot(r, parent_id: str | None, slot_id: str | None) -> bool:
    if not parent_id or not slot_id:
        return False
    key = _parallel_shard_slot_key(parent_id)
    _prepare_parallel_shard_slot_key(r, key)
    return bool(r.eval(
        _PARALLEL_SHARD_SLOT_REFRESH_LUA,
        1,
        key,
        str(slot_id),
        time.time() + PARALLEL_SHARD_SLOT_TTL_SECONDS,
        PARALLEL_SHARD_SLOT_TTL_SECONDS + 600,
    ))


def _release_parallel_shard_slot(r, parent_id: str | None, slot_id: str | None) -> None:
    if not parent_id or not slot_id:
        return
    key = _parallel_shard_slot_key(parent_id)
    try:
        _prepare_parallel_shard_slot_key(r, key)
        r.zrem(key, str(slot_id))
        # ZREM removes an empty set atomically. A later DEL could erase a new owner.
    except Exception:
        pass


def _row_get(row: Any, key: str, default: Any = None) -> Any:
    if row is None:
        return default
    try:
        return row[key]
    except Exception:
        try:
            return row.get(key, default)
        except Exception:
            return default


def _known_endpoint_count(options: dict[str, Any] | None) -> int:
    endpoints = (options or {}).get("custom_endpoints") if isinstance(options, dict) else None
    return len(endpoints) if isinstance(endpoints, list) else 0


def _standalone_scan_rate_reservation_amount(options: dict[str, Any] | None) -> int:
    """Active endpoints the immutable canonical Scan plan may test: the domain quota's unit.

    Never the HTTP request budget (a different unit). Missing V2 authority is rejected by
    ``prepare_worker_dispatch``.
    """
    return domain_rate.planned_endpoints(
        options, prepare=prepare_worker_dispatch, is_dast=is_deterministic_dast,
    )


async def _reserve_target_domain_endpoint_budget(
    conn,
    r,
    *,
    target_id: str | None,
    amount: int,
    already_reserved: int = 0,
    all_or_nothing: bool = False,
    entry_id: str | None = None,
    work: str = domain_rate.WORK_BACKGROUND,
) -> dict[str, Any]:
    """Admit endpoint work against its root domain's hourly test ledger (``domain_rate``).

    Background work is limited by ``cap - database window - ledger``; operator work is recorded
    without limit. A denial carries an estimated ``resume_at``.
    """
    amount = max(0, int(amount or 0))
    if amount <= 0:
        return {"granted": 0, "limited": False, "reason": "no_known_endpoints"}
    try:
        tid = uuid.UUID(str(target_id))
    except (TypeError, ValueError):
        return {"granted": amount, "limited": False, "reason": "no_target_id"}
    row = await conn.fetchrow("SELECT root_domain, asm_config FROM targets WHERE id = $1", tid)
    root_domain = str(_row_get(row, "root_domain") or "").strip().lower()
    cfg = asm_inventory.merge_asm_config(parse_json_field(_row_get(row, "asm_config")) or {})
    cap = int(cfg.get("max_requests_per_hour_per_domain") or 0)
    if not root_domain or cap <= 0:
        return {"granted": amount, "limited": False, "reason": "unlimited", "root_domain": root_domain, "cap": cap}
    used = await asm_inventory.domain_tested_recently_count(conn, root_domain, hours=1)
    rate = domain_rate.admit(
        r, root_domain=root_domain, cap=cap, db_used=int(used or 0), entry_id=entry_id,
        amount=amount, work=work, all_or_nothing=all_or_nothing,
    )
    rate["already_reserved"] = max(0, int(already_reserved or 0))
    if rate["held"] > 0:
        domain_rate.track(root_domain, rate["entry_id"])
    if rate["limited"] and rate["granted"] <= 0:
        try:
            rate["resume_at"] = await domain_rate.resume_estimate(conn, r, rate)
        except Exception as exc:  # advisory only; the wait itself is still recorded
            print(f"[domain-rate] resume estimate unavailable for {root_domain}: {exc}", flush=True)
    return rate


async def _requeue_for_domain_rate(
    r,
    job_data: dict[str, Any],
    *,
    job_id: str,
    scan_id: str | None,
    parent_id: str | None = None,
    log_prefix: str,
    rate: dict[str, Any],
) -> None:
    canonical_queue = isinstance(job_data.get("_canonical_queue_payload"), Mapping)
    wait_cycles = domain_rate.wait_cycles(r, job_data, job_id)
    requeued = _safe_requeue_payload(job_data)
    if not canonical_queue:
        requeued["domain_rate_wait_cycles"] = wait_cycles
        requeued["last_domain_rate_wait_at"] = utc_now_iso()
    enqueue_job(r, QUEUE_NAME, requeued)
    mapping = {
        "status": "queued",
        "scan_id": scan_id or "",
        "current_phase": domain_rate.WAITING_PHASE,
        "domain_rate_wait_cycles": str(wait_cycles),
        "domain_rate_root_domain": str(rate.get("root_domain") or ""),
        "domain_rate_requested": str(rate.get("requested") or ""),
        "domain_rate_granted": str(rate.get("granted") or 0),
        "domain_rate_cap": str(rate.get("cap") or ""),
        "domain_rate_resume_at": str(rate.get("resume_at") or ""),
    }
    if parent_id:
        mapping["parent_scan_id"] = parent_id
    r.hset(f"job:{job_id}", mapping=mapping)
    r.expire(f"job:{job_id}", 86400)
    rate["wait_cycles"] = wait_cycles
    print(
        f"[{log_prefix}] waiting for domain rate budget "
        f"({rate.get('root_domain') or 'unknown'}: granted {rate.get('granted') or 0}/"
        f"{rate.get('requested') or 0}, cap={rate.get('cap') or 'unlimited'}, "
        f"resume about {rate.get('resume_at') or 'unknown'})",
        flush=True,
    )
    await asyncio.sleep(DOMAIN_RATE_REQUEUE_DELAY_SECONDS)


async def _release_claimed_endpoints_for_domain_rate(conn, endpoint_ids: list[Any], lease_owner: str) -> None:
    if not endpoint_ids:
        return
    await conn.execute(
        """UPDATE target_endpoints
           SET test_status='stale', last_attempt_status='rate_limited',
               lease_owner=NULL, lease_expires_at=NULL, updated_at=NOW()
           WHERE id = ANY($1::uuid[]) AND test_status='in_progress' AND lease_owner=$2""",
        endpoint_ids, lease_owner,
    )


def _parse_iso_datetime(raw: Any) -> datetime | None:
    if not raw:
        return None
    text = str(raw).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text)
    except Exception:
        return None


def _slot_wait_state(job_data: dict[str, Any], now: datetime) -> tuple[datetime, int, int]:
    """
    Return (wait_started_at, wait_cycles, waited_seconds) for slot contention handling.
    """
    wait_started_at = _parse_iso_datetime(job_data.get("slot_wait_started_at")) or now
    try:
        previous_cycles = int(job_data.get("slot_wait_cycles") or 0)
    except (TypeError, ValueError):
        previous_cycles = 0
    wait_cycles = max(1, previous_cycles + 1)
    waited_seconds = max(0, int((now - wait_started_at).total_seconds()))
    return wait_started_at, wait_cycles, waited_seconds


def _slot_wait_backoff_seconds(wait_cycles: int) -> int:
    base = max(1, RETEST_REQUEUE_DELAY_SECONDS)
    # Exponential backoff with cap to avoid hot-loop queue churn under saturation.
    return max(1, min(base * (2 ** min(max(wait_cycles - 1, 0), 4)), 30))


RETRYABLE_AI_ERROR_PATTERNS: tuple[str, ...] = (
    "network error",
    "connection",
    "connection closed",
    "connection reset",
    "timeout",
    "timed out",
    "temporarily unavailable",
    "rate limit",
    "overloaded",
    "server_error",
    "internal server error",
    "service unavailable",
    "bad gateway",
    "capacity",
    "429",
    "500",
    "502",
    "503",
    "504",
)

NON_RETRYABLE_AI_ERROR_PATTERNS: tuple[str, ...] = (
    "401",
    "403",
    "invalid_api_key",
    "invalid api key",
    "unauthorized",
    "model_not_found",
    "model not found",
    "content_policy",
    "content policy",
    "billing",
    "quota exceeded",
)


def _is_non_retryable_ai_error(error_text: str | None) -> bool:
    text = str(error_text or "").strip().lower()
    if not text:
        return False
    return any(pattern in text for pattern in NON_RETRYABLE_AI_ERROR_PATTERNS)


def _is_retryable_ai_error(error_text: str | None) -> bool:
    text = str(error_text or "").strip().lower()
    if not text:
        return False
    if _is_non_retryable_ai_error(text):
        return False
    return any(pattern in text for pattern in RETRYABLE_AI_ERROR_PATTERNS)


def _should_open_ai_circuit(error_count: int) -> bool:
    return int(error_count) >= RETEST_AI_CIRCUIT_ERROR_THRESHOLD


def _is_ai_circuit_open(open_until: datetime | None, now: datetime) -> bool:
    return bool(open_until and open_until > now)


def _get_ai_circuit_state(r, now: datetime) -> dict[str, Any]:
    state: dict[str, Any] = {"error_count": 0, "open_until": None, "is_open": False}
    try:
        raw = _decode_redis_hash(r.hgetall(RETEST_AI_CIRCUIT_KEY))
    except Exception:
        return state
    try:
        state["error_count"] = max(0, int(raw.get("error_count") or 0))
    except (TypeError, ValueError):
        state["error_count"] = 0
    state["open_until"] = _parse_iso_datetime(raw.get("open_until"))
    state["is_open"] = _is_ai_circuit_open(state["open_until"], now)
    return state


def _register_ai_circuit_failure(r, error_text: str, now: datetime) -> tuple[bool, int]:
    if not _is_retryable_ai_error(error_text):
        return False, 0

    try:
        error_count = max(0, int(r.hincrby(RETEST_AI_CIRCUIT_KEY, "error_count", 1)))
        r.hset(
            RETEST_AI_CIRCUIT_KEY,
            mapping={
                "last_error": str(error_text)[:400],
                "last_error_at": now.isoformat(),
            },
        )
        if _should_open_ai_circuit(error_count):
            open_until = now + timedelta(seconds=RETEST_AI_CIRCUIT_COOLDOWN_SECONDS)
            r.hset(
                RETEST_AI_CIRCUIT_KEY,
                mapping={
                    "open_until": open_until.isoformat(),
                    "opened_at": now.isoformat(),
                },
            )
            r.expire(RETEST_AI_CIRCUIT_KEY, max(RETEST_AI_CIRCUIT_WINDOW_SECONDS, RETEST_AI_CIRCUIT_COOLDOWN_SECONDS * 2))
            return True, error_count
        r.expire(RETEST_AI_CIRCUIT_KEY, RETEST_AI_CIRCUIT_WINDOW_SECONDS)
        return False, error_count
    except Exception:
        return False, 0


def _clear_ai_circuit_state(r) -> None:
    try:
        r.delete(RETEST_AI_CIRCUIT_KEY)
        # Signal that blocked retests should be re-queued on next watchdog cycle
        r.set("retest:ai:circuit_recovered", "1", ex=120)
    except Exception:
        pass


def _current_retest_capabilities() -> dict[str, bool]:
    """
    Snapshot proof-engine capabilities for standardized observability.

    This keeps report keys stable even when scanner runtime dependencies differ
    across worker images/environments.
    """
    capabilities = {finding_type: False for finding_type in SUPPORTED_RETEST_TYPES}
    try:
        from scanner_tools import proof_of_exploit as poe
    except Exception:
        return capabilities

    func_map = {
        "xss": "prove_xss",
        "sqli": "prove_sqli",
        "ssrf": "prove_ssrf",
        "path_traversal": "prove_path_traversal",
        "open_redirect": "prove_open_redirect",
        "cors": "prove_cors",
        "command_injection": "prove_command_injection",
        "ssti": "prove_ssti",
        "xxe": "prove_xxe",
        "jwt": "prove_jwt",
        "idor": "prove_bola",
        "bola": "prove_bola",
        "exposed_file": "prove_exposed_file",
        "nosqli": "prove_nosqli",
    }
    # AI-only types (2fa_bypass, generic_http) keep False: there is no
    # deterministic prover, the AI verification tier handles them.
    for finding_type, func_name in func_map.items():
        capabilities[finding_type] = callable(getattr(poe, func_name, None))
    return capabilities


async def run_finding_retest(verification: dict) -> dict:
    """Execute a proof-based retest for a finding verification record."""
    started_at = utc_now()
    capabilities = _current_retest_capabilities()
    try:
        from scanner_tools.proof_of_exploit import (
            end_scan_session,
            prove_bola,
            prove_command_injection,
            prove_cors,
            prove_exposed_file,
            prove_jwt,
            prove_nosqli,
            prove_open_redirect,
            prove_path_traversal,
            prove_sqli,
            prove_sqli_reflection_fp,
            prove_ssrf,
            prove_ssrf_oob,
            prove_ssti,
            prove_xss,
            prove_xss_headless,
            prove_xxe,
            start_scan_session,
        )
        from scanner_tools import proof_of_exploit
    except ImportError as e:
        replay_commands = build_replay_commands(infer_retest_inputs(verification))
        retry_class, retryable = classify_retry(str(e))
        return {
            "status": "failed",
            "result_status": "error",
            "verdict": "error",
            "verdict_reason": "Proof module unavailable in worker runtime.",
            "error_message": f"Proof module unavailable: {e}",
            "confidence": None,
            "proof": None,
            "replay_commands": replay_commands,
            "artifacts": {
                "started_at": started_at.isoformat(),
                "completed_at": utc_now_iso(),
                "failure_stage": "module_import",
                "tool_capabilities": capabilities,
            },
            "message": "Retest could not run because proof module is unavailable",
            "attempt_ladder": [],
            "attempts_exhausted": True,
            "retry_class": retry_class,
            "retryable": retryable,
        }

    inputs = infer_retest_inputs(verification)
    replay_commands = build_replay_commands(inputs)
    finding_type = inputs.get("finding_type")
    attempt_ladder = get_attempt_ladder(finding_type)
    if finding_type not in SUPPORTED_RETEST_TYPES:
        return {
            "status": "failed",
            "result_status": "error",
            "verdict": "error",
            "verdict_reason": "Finding type is unsupported by proof engine.",
            "error_message": f"Unsupported finding type: {finding_type}",
            "confidence": None,
            "proof": None,
            "replay_commands": replay_commands,
            "artifacts": {
                "started_at": started_at.isoformat(),
                "completed_at": utc_now_iso(),
                "failure_stage": "type_check",
                "finding_type": finding_type,
                "tool_capabilities": capabilities,
            },
            "message": f"Unsupported finding type: {finding_type}",
            "attempt_ladder": attempt_ladder,
            "attempts_exhausted": True,
            "retry_class": "validation",
            "retryable": False,
        }

    if declined := path_segment_retest_result(inputs, replay_commands):
        return {**declined, "attempt_ladder": attempt_ladder}
    # A finding found signed in is never retested anonymously: no tier sends anything.
    if retest_identity_unresolved(verification):
        return identity_unresolved_result(
            replay_commands=replay_commands, ladder=attempt_ladder, verification=verification)
    # A proven Scan finding is retested by the check that proved it, with the request it proved.
    proven = await run_proof_retest(
        verification, inputs, poe=proof_of_exploit, replay_commands=replay_commands,
        ladder=attempt_ladder, cancelled=action_interrupted,
    )
    if proven is not None:
        return proven
    test_url = inputs.get("original_url") or inputs.get("target_url")
    if not test_url:
        return {
            "status": "failed",
            "result_status": "error",
            "verdict": "error",
            "verdict_reason": "Missing replay URL for verification.",
            "error_message": "Missing target/original URL for retest",
            "confidence": None,
            "proof": None,
            "replay_commands": replay_commands,
            "artifacts": {
                "started_at": started_at.isoformat(),
                "completed_at": utc_now_iso(),
                "failure_stage": "input_validation",
                "tool_capabilities": capabilities,
            },
            "message": "Missing target/original URL for retest",
            "attempt_ladder": attempt_ladder,
            "attempts_exhausted": True,
            "retry_class": "validation",
            "retryable": False,
        }
    internal_target_authorized = _internal_retest_scope_authorized(verification, test_url)

    # AI-only types (2fa_bypass, generic_http) rely on AI reasoning (Tier 2)
    # rather than a deterministic prover. Return a deterministic "inconclusive"
    # base result that explicitly allows AI escalation.
    if finding_type in AI_ONLY_RETEST_TYPES:
        completed_at = utc_now()
        has_ai_step = "ai_reasoning" in attempt_ladder
        return {
            "status": "completed",
            "result_status": "inconclusive",
            "verdict": "inconclusive",
            "verdict_reason": f"No deterministic prover available for {finding_type}; escalating to AI reasoning.",
            "error_message": None,
            "confidence": None,
            "proof": None,
            "replay_commands": replay_commands,
            "artifacts": {
                "started_at": started_at.isoformat(),
                "completed_at": completed_at.isoformat(),
                "finding_type": finding_type,
                "target_url": test_url,
                "tool_capabilities": capabilities,
                "attempt_ladder": attempt_ladder,
                "steps_tried": [],
                "step_attempts": [],
                "succeeded_step": None,
                "deterministic_skipped_reason": "ai_only_type",
            },
            "message": f"Deterministic prover unavailable for {finding_type}; AI verification required.",
            "attempt_ladder": attempt_ladder,
            "attempts_exhausted": False,
            "deterministic_exhausted": True,
            "has_ai_step": has_ai_step,
            "retry_class": "none",
            "retryable": False,
            "verification_mode": "deterministic",
        }

    verification_id = str(verification.get("id", "unknown"))
    session_id = f"retest-{verification_id}"

    # Build auth headers from verification's auth_context
    auth_ctx = parse_json_field(verification.get("auth_context"))
    auth_headers = auth_context_to_headers(auth_ctx) if auth_ctx else None

    # Deterministic reflection check (SQLi): a finding whose parameter merely
    # echoes input — with no real SQL execution — is an objective false positive.
    # Settle it here without spending an AI call, so reflection FPs are cleared
    # reliably even when the AI provider is unavailable.
    if finding_type == "sqli":
        try:
            fp_proof = await prove_sqli_reflection_fp(
                test_url, inputs.get("param", ""), headers=auth_headers,
            )
        except Exception as _refl_err:
            fp_proof = None
        if fp_proof is not None and getattr(fp_proof, "is_false_positive", False):
            fp_data = fp_proof.to_dict()
            completed_at = utc_now()
            return {
                "status": "completed",
                "result_status": "inconclusive",
                "verdict": "false_positive",
                "verdict_reason": fp_proof.extracted_data or "Parameter reflects input; no SQL execution.",
                "error_message": None,
                "confidence": fp_proof.confidence,
                "proof": fp_data,
                "replay_commands": replay_commands,
                "artifacts": {
                    "started_at": started_at.isoformat(),
                    "completed_at": completed_at.isoformat(),
                    "finding_type": finding_type,
                    "target_url": test_url,
                    "tool_capabilities": capabilities,
                    "technique": fp_proof.technique,
                    "evidence_type": fp_proof.evidence_type,
                    "deterministic_fp": True,
                },
                "message": "Deterministic reflection check proved the finding is a false positive.",
                "attempt_ladder": attempt_ladder,
                "attempts_exhausted": True,
                "deterministic_exhausted": True,
                # Objective evidence — do not escalate to AI.
                "has_ai_step": False,
                "retry_class": "none",
                "retryable": False,
                "verification_mode": "deterministic",
            }

    # -- Attempt ladder execution --
    # Iterate through escalating proof strategies, stop on first proven result.
    proof = None
    succeeded_step: str | None = None
    last_error: str | None = None
    steps_tried: list[str] = []
    step_attempts: list[dict[str, Any]] = []

    # Map ladder step names to prover calls via shared verification engine.
    from scanner_tools.verification_engine import dispatch_ladder_step

    _prover_map = {
        "prove_xss": prove_xss,
        "prove_xss_headless": prove_xss_headless,
        "prove_sqli": prove_sqli,
        "prove_ssrf": prove_ssrf,
        "prove_ssrf_oob": prove_ssrf_oob,
        "prove_path_traversal": prove_path_traversal,
        "prove_open_redirect": prove_open_redirect,
        "prove_cors": prove_cors,
        "prove_command_injection": prove_command_injection,
        "prove_ssti": prove_ssti,
        "prove_xxe": prove_xxe,
        "prove_jwt": prove_jwt,
        "prove_bola": prove_bola,
        "prove_exposed_file": prove_exposed_file,
        "prove_nosqli": prove_nosqli,
    }

    def _call_prover(step_name: str):
        param = inputs.get("param", "")
        payload = inputs.get("payload") or None
        evidence = inputs.get("evidence", {})
        return dispatch_ladder_step(
            finding_type, step_name, test_url, param, payload,
            evidence=evidence,
            **_prover_map,
        )

    try:
        try:
            start_scan_session(session_id, auth_headers=auth_headers)
        except Exception:
            pass

        # If no ladder defined, do a single-shot proof call
        effective_ladder = attempt_ladder if attempt_ladder else ["default"]

        for step in effective_ladder:
            # Skip AI step here — handled by the AI verifier tier in process_finding_retest_job
            if step == "ai_reasoning":
                continue
            # Authorization withdrawn while the retest runs: no further step is sent
            # (running_retest_authority records the stop; the result is discarded).
            if action_interrupted():
                break

            steps_tried.append(step)
            try:
                coro, step_meta = _call_prover(step)
                if coro is None:
                    last_error = f"No prover for finding type: {finding_type}"
                    step_attempts.append({
                        "step": step,
                        "error": last_error,
                    })
                    break
                proof = await coro
                step_attempts.append({
                    "step": step,
                    "meta": step_meta,
                    "proven": bool(getattr(proof, "proven", False)) if proof else False,
                    "confidence": getattr(proof, "confidence", None) if proof else None,
                    "technique": getattr(proof, "technique", None) if proof else None,
                    "evidence_type": getattr(proof, "evidence_type", None) if proof else None,
                })

                if proof and getattr(proof, "proven", False):
                    succeeded_step = step
                    break
            except Exception as step_err:
                last_error = str(step_err)
                step_attempts.append({
                    "step": step,
                    "error": last_error,
                })
                # Continue to next ladder step on failure
                continue

    except Exception as e:
        result_status, verdict, verdict_reason = classify_retest_outcome(
            proof=None, proven=False, confidence=None, inputs=inputs, error_message=str(e),
            internal_target_authorized=internal_target_authorized,
        )
        retry_class, retryable = classify_retry(str(e))
        return {
            "status": "failed",
            "result_status": result_status,
            "verdict": verdict,
            "verdict_reason": verdict_reason,
            "error_message": f"Retest execution failed: {e}",
            "confidence": None,
            "proof": None,
            "replay_commands": replay_commands,
            "artifacts": {
                "started_at": started_at.isoformat(),
                "completed_at": utc_now_iso(),
                "failure_stage": "execution",
                "finding_type": finding_type,
                "tool_capabilities": capabilities,
            },
            "message": "Retest execution failed",
            "attempt_ladder": attempt_ladder,
            "attempts_exhausted": True,
            "retry_class": retry_class,
            "retryable": retryable,
        }
    finally:
        try:
            end_scan_session(session_id)
        except Exception:
            pass

    proof_data = proof.to_dict() if proof else None
    still_vulnerable = bool(getattr(proof, "proven", False))
    confidence = getattr(proof, "confidence", None)

    if not still_vulnerable and last_error and not proof:
        result_status, verdict, verdict_reason = classify_retest_outcome(
            proof=None, proven=False, confidence=None, inputs=inputs, error_message=last_error,
            internal_target_authorized=internal_target_authorized,
        )
    else:
        reached, reach_reason = (None, None) if still_vulnerable else await internal_origin_reach(
            test_url, authorized=internal_target_authorized)
        result_status, verdict, verdict_reason = classify_retest_outcome(
            proof=proof_data, proven=still_vulnerable, confidence=confidence, inputs=inputs,
            internal_target_authorized=internal_target_authorized, origin_reached=reached, reach_reason=reach_reason,
        )

    # Deterministic ladder is exhausted only when all non-AI steps have been tried
    deterministic_exhausted = not still_vulnerable and len(steps_tried) >= len([s for s in attempt_ladder if s != "ai_reasoning"])
    # Check if AI step is available but not yet tried
    has_ai_step = "ai_reasoning" in attempt_ladder

    completed_at = utc_now()
    artifacts = {
        "started_at": started_at.isoformat(),
        "completed_at": completed_at.isoformat(),
        "finding_type": finding_type,
        "target_url": test_url,
        "attempted_url": (proof_data or {}).get("request"),
        "technique": (proof_data or {}).get("technique"),
        "evidence_type": (proof_data or {}).get("evidence_type"),
        "payload_used": inputs.get("payload") or DEFAULT_REPLAY_PAYLOADS.get(finding_type),
        "tool_capabilities": capabilities,
        "attempt_ladder": attempt_ladder,
        "steps_tried": steps_tried,
        "step_attempts": step_attempts,
        "succeeded_step": succeeded_step,
    }

    return {
        "status": "completed",
        "result_status": result_status,
        "verdict": verdict,
        "verdict_reason": verdict_reason,
        "error_message": last_error if not still_vulnerable else None,
        "confidence": confidence,
        "proof": proof_data,
        "replay_commands": replay_commands,
        "artifacts": artifacts,
        "message": verdict_reason,
        "attempt_ladder": attempt_ladder,
        "attempts_exhausted": deterministic_exhausted and not has_ai_step,
        "deterministic_exhausted": deterministic_exhausted,
        "has_ai_step": has_ai_step,
        "retry_class": "none",
        "retryable": False,
        "verification_mode": "deterministic",
    }


async def process_finding_retest_job(job_data: dict):
    """Process a queued finding retest job."""
    valid, reason = validate_retest_job_payload(job_data)
    job_id = str(job_data.get("job_id", "unknown"))
    verification_id = str(job_data.get("verification_id", ""))
    try:
        attempt = max(1, int(job_data.get("attempt", 1) or 1))
    except (TypeError, ValueError):
        attempt = 1
    trigger = str(job_data.get("trigger") or "unspecified")
    requested_mode = str(job_data.get("mode") or "").strip().lower()
    r = get_redis()
    retest_key = f"retest_job:{job_id}"

    if not valid:
        r.hset(retest_key, mapping={
            "status": "failed",
            "error": f"invalid_job_payload:{reason}",
            "job_id": job_id,
        })
        r.expire(retest_key, 86400)
        print(f"[retest:{job_id[:8]}] Invalid job payload: {reason}", flush=True)
        return

    # validate_retest_job_payload already proved both parse; this only narrows
    # the exhaustion UPDATE to the exact subject the queue message named.
    queued_finding_uuid = _optional_uuid(job_data.get("finding_id"))
    queued_candidate_uuid = _optional_uuid(job_data.get("candidate_id"))
    print(f"[retest:{job_id[:8]}] Starting retest {verification_id}", flush=True)
    now = utc_now()
    if not _try_acquire_retest_slot(r):
        # Wait with bounded backoff/time budget; do not consume retest attempt
        # counters just because global worker slots are currently saturated.
        wait_started_at, wait_cycles, waited_seconds = _slot_wait_state(job_data, now)
        if waited_seconds >= RETEST_SLOT_WAIT_MAX_SECONDS:
            r.hset(retest_key, mapping={
                "status": "failed",
                "verification_id": verification_id,
                "error": "retest_slot_exhausted",
                "attempt": str(attempt),
                "slot_wait_cycles": str(wait_cycles),
                "slot_waited_seconds": str(waited_seconds),
                "attempts_exhausted": "true",
            })
            r.expire(retest_key, 86400)
            async with db_pool.acquire() as conn:
                try:
                    exhausted = await conn.fetchrow("""
                        UPDATE finding_verifications
                        SET status = 'failed',
                            result_status = 'error',
                            verdict = 'error',
                            verdict_reason = 'Retest retries exhausted waiting for worker slot.',
                            attempt_count = $2,
                            attempts_exhausted = TRUE,
                            retry_class = 'transient',
                            retryable = FALSE,
                            error_message = $3,
                            completed_at = NOW(),
                            updated_at = NOW()
                        WHERE id = $1 AND job_id = $4
                          AND (
                            ($5::uuid IS NOT NULL AND finding_id=$5 AND candidate_id IS NULL)
                            OR
                            ($6::uuid IS NOT NULL AND candidate_id=$6 AND finding_id IS NULL)
                          )
                        RETURNING finding_id, candidate_id
                    """,
                        uuid.UUID(verification_id), attempt,
                        f"Retest slot wait exceeded {RETEST_SLOT_WAIT_MAX_SECONDS}s.",
                        job_id, queued_finding_uuid, queued_candidate_uuid,
                    )
                    await settle_retest_subject_error(
                        conn, exhausted,
                        verification_id=verification_id,
                        error="retest_slot_exhausted",
                    )
                except Exception:
                    pass
            print(
                f"[retest:{job_id[:8]}] Exhausted retest slot wait budget "
                f"({waited_seconds}s >= {RETEST_SLOT_WAIT_MAX_SECONDS}s)",
                flush=True,
            )
            return

        requeued_payload = build_retest_job_payload(
            job_id=job_id,
            verification_id=verification_id,
            submitted_at=str(job_data["submitted_at"]),
            trigger=trigger,
            attempt=attempt,
            finding_id=str(job_data.get("finding_id") or "") or None,
            candidate_id=str(job_data.get("candidate_id") or "") or None,
        )
        if requested_mode in {"ai", "deterministic"}:
            requeued_payload["mode"] = requested_mode
        # A retest an earlier engine queued is bound at start to the approval its message names.
        requeued_payload.update({k: job_data[k] for k in ("approval_receipt_id", "scope_receipt_id") if job_data.get(k)})
        requeued_payload["slot_wait_started_at"] = wait_started_at.isoformat()
        requeued_payload["slot_wait_cycles"] = wait_cycles
        backoff_seconds = _slot_wait_backoff_seconds(wait_cycles)
        r.hset(retest_key, mapping={
            "status": "queued",
            "verification_id": verification_id,
            "requeued_at": now.isoformat(),
            "note": "waiting_for_retest_slot",
            "attempt": str(attempt),
            "slot_wait_cycles": str(wait_cycles),
            "slot_waited_seconds": str(waited_seconds),
            "next_backoff_seconds": str(backoff_seconds),
        })
        enqueue_job(r, RETEST_QUEUE_NAME, requeued_payload)
        r.expire(retest_key, 86400)
        await asyncio.sleep(backoff_seconds)
        return

    try:
        async with db_pool.acquire() as conn:
            verification = await conn.fetchrow("""
                SELECT fv.*,
                       COALESCE(f.title, c.title) AS title,
                       COALESCE(f.tool, 'investigation_candidate') AS tool,
                       COALESCE(f.evidence, c.verification_context) AS evidence,
                       COALESCE(f.url, fv.original_url, fv.target_url) AS finding_url,
                       COALESCE(f.severity, c.claimed_severity) AS severity,
                       c.family AS candidate_family,
                       c.canonical_locus AS candidate_locus,
                       s.target_url as source_scan_target_url,
                       s.options as source_scan_options,
                       s.scan_type as source_scan_type
                FROM finding_verifications fv
                LEFT JOIN findings f ON fv.finding_id = f.id
                LEFT JOIN investigation_candidates c ON fv.candidate_id = c.id
                LEFT JOIN scans s ON fv.scan_id = s.id
                WHERE fv.id = $1
            """, uuid.UUID(verification_id))

            if not verification:
                r.hset(retest_key, mapping={
                    "status": "failed",
                    "error": "verification_not_found",
                })
                r.expire(retest_key, 86400)
                print(f"[retest:{job_id[:8]}] Verification not found: {verification_id}", flush=True)
                return

            if not retest_queue_binding_matches(verification, job_data):
                r.hset(retest_key, mapping={
                    "status": "failed",
                    "error": "invalid_job_binding",
                    "verification_id": verification_id,
                })
                r.expire(retest_key, 86400)
                print(
                    f"[retest:{job_id[:8]}] Queue identity does not match durable verification",
                    flush=True,
                )
                return

            claimed = await conn.fetchrow("""
                UPDATE finding_verifications
                SET status = 'running',
                    started_at = NOW(),
                    attempt_count = GREATEST(COALESCE(attempt_count, 0), $2),
                    updated_at = NOW()
                WHERE id = $1 AND status = 'queued'
                RETURNING id
            """, verification["id"], attempt)
            if not claimed:
                current_status = await conn.fetchval(
                    "SELECT status FROM finding_verifications WHERE id=$1",
                    verification["id"],
                )
                if str(current_status or "") == "cancelled":
                    r.hset(retest_key, mapping={
                        "status": "cancelled",
                        "verification_id": verification_id,
                        "finding_id": str(verification["finding_id"]),
                    })
                    r.expire(retest_key, 86400)
                    print(f"[retest:{job_id[:8]}] Retest cancelled before execution", flush=True)
                    return
                r.hset(retest_key, mapping={
                    "status": str(current_status or "ignored"),
                    "verification_id": verification_id,
                    "note": "duplicate_or_nonqueued_retest_job",
                })
                r.expire(retest_key, 86400)
                return

            r.hset(retest_key, mapping={
                "status": "running",
                "verification_id": verification_id,
                "started_at": now.isoformat(),
                "attempt": str(attempt),
            })

            await conn.execute("""
                UPDATE findings
                SET last_verification_status = 'running',
                    last_verification_verdict = NULL,
                    updated_at = NOW()
                WHERE id = $1
            """, verification["finding_id"])
            if verification.get("candidate_id"):
                await conn.execute(
                    """UPDATE investigation_candidates
                       SET status='verifying', latest_verification_id=$2, updated_at=NOW()
                       WHERE id=$1""",
                    verification["candidate_id"], verification["id"],
                )

            # The retest re-checks its authorization before and while it runs, as a device or
            # AI run does (running_retest_authority). A stop records no verdict.
            authority_stop: dict[str, Any] | None = None
            try:
                run_authority = await open_retest_authority(
                    db_pool, verification, job_data, watch=running_retest_authority,
                    record_event=lambda name: record_operational_event(get_redis(), name))
                async with run_authority:
                    requested_mode = retest_mode(verification, requested_mode)
                    ai_runtime = _load_runtime_ai_settings()
                    force_ai = requested_mode == "ai"
                    ai_verify_enabled = bool(ai_runtime.get("ai_verify_enabled"))
                    ai_verify_url = str(ai_runtime.get("ai_verify_url") or ai_runtime.get("ai_url") or "")
                    ai_verify_api_key = str(ai_runtime.get("ai_verify_api_key") or ai_runtime.get("ai_api_key") or "")
                    ai_verify_model = str(ai_runtime.get("ai_verify_model") or ai_runtime.get("ai_model") or AI_VERIFY_MODEL)
                    ai_verify_fallback_model = str(
                        ai_runtime.get("ai_verify_model_fallback")
                        or ai_runtime.get("ai_model_fallback")
                        or AI_VERIFY_FALLBACK_MODEL
                    )
                    _retest_policy = VerificationPolicy.from_env(overrides=ai_runtime)
                    ai_verify_min_severity = _retest_policy.ai_escalation_min_severity
                    ai_config_ready = bool(ai_verify_enabled and ai_verify_url and ai_verify_api_key)

                    # A retest that cannot run as its finding's signed-in identity sends nothing,
                    # in the deterministic and the AI-driven tier alike.
                    identity_unresolved = retest_identity_unresolved(verification)
                    # Tier 1: Deterministic proof (fast, free) — skip if forced AI
                    if identity_unresolved:
                        result = identity_unresolved_result(verification=verification)
                    elif force_ai and not ai_config_ready:
                        result = {
                            "status": "failed",
                            "result_status": "error",
                            "verdict": "error",
                            "verdict_reason": "AI verification requested but AI verifier is not configured",
                            "deterministic_exhausted": True,
                            "has_ai_step": True,
                            "verification_mode": "ai_driven",
                            "confidence": None,
                            "proof": None,
                            "replay_commands": [],
                            "artifacts": {},
                            "attempt_ladder": [],
                            "attempts_exhausted": True,
                            "retry_class": "config",
                            "retryable": False,
                            "message": "AI retest requested but AI verifier is disabled or missing credentials",
                            "error_message": "AI verifier not configured",
                        }
                    elif not force_ai:
                        result = await run_finding_retest(dict(verification))
                        if requested_mode == "deterministic" and result.get("verdict") != "exploited":
                            result["has_ai_step"] = False
                            result["attempts_exhausted"] = bool(result.get("deterministic_exhausted"))
                    else:
                        result = {
                            "status": "completed",
                            "result_status": "inconclusive",
                            "verdict": "inconclusive",
                            "verdict_reason": "Skipped deterministic tier (mode=ai)",
                            "deterministic_exhausted": True,
                            "has_ai_step": True,
                            "verification_mode": "ai_driven",
                            "confidence": None,
                            "proof": None,
                            "replay_commands": [],
                            "artifacts": {},
                            "attempt_ladder": [],
                            "retry_class": "none",
                            "retryable": False,
                        }

                    # Tier 2: AI-driven verification — escalate when deterministic didn't prove it
                    ai_result = None
                    ai_failure_error: str | None = None
                    still_vulnerable_deterministic = result.get("verdict") == "exploited"
                    should_try_ai = (
                        not identity_unresolved
                        and not still_vulnerable_deterministic
                        and requested_mode != "deterministic"
                        and (result.get("has_ai_step") or force_ai)
                        and ai_config_ready
                    )

                    finding_severity = str(verification.get("severity") or "").lower()
                    if not finding_severity and verification.get("finding_id"):
                        # Look up severity from the finding itself
                        f_row = await conn.fetchrow("SELECT severity FROM findings WHERE id = $1", verification["finding_id"])
                        finding_severity = str(f_row["severity"]).lower() if f_row else ""

                    severity_ok = force_ai or (
                        SEVERITY_ORDER.get(finding_severity, 0)
                        >= SEVERITY_ORDER.get(ai_verify_min_severity, SEVERITY_ORDER["high"])
                    )

                    # A retest whose authorization was withdrawn sends no AI-driven traffic.
                    if should_try_ai and severity_ok and not action_interrupted():
                        circuit_state = _get_ai_circuit_state(r, utc_now())
                        if circuit_state.get("is_open"):
                            open_until = circuit_state.get("open_until")
                            open_until_text = open_until.isoformat() if isinstance(open_until, datetime) else "unknown"
                            ai_failure_error = f"AI verification bypassed: circuit open until {open_until_text}"
                            result.update({
                                "status": "completed",
                                "result_status": "inconclusive",
                                "verdict": "inconclusive",
                                "verdict_reason": ai_failure_error,
                                "message": ai_failure_error,
                                "retry_class": "transient",
                                "retryable": True,
                                "attempts_exhausted": False,
                            })
                            if force_ai:
                                result["verification_mode"] = "ai_driven"
                            print(f"[retest:{job_id[:8]}] {ai_failure_error}", flush=True)
                        else:
                            try:
                                from ai_verifier import ai_verify_finding, AI_VERIFIABLE_TYPES

                                finding_type = str(verification.get("finding_type") or "")
                                if finding_type in AI_VERIFIABLE_TYPES:
                                    auth_ctx = parse_json_field(verification.get("auth_context"))
                                    target = str(verification.get("target_url") or "")

                                    print(
                                        f"[retest:{job_id[:8]}] Escalating to AI verification "
                                        f"(budget={RETEST_AI_BUDGET_SECONDS}s)",
                                        flush=True,
                                    )
                                    ai_result = await asyncio.wait_for(
                                        ai_verify_finding(
                                            finding=dict(verification),
                                            auth_context=auth_ctx if auth_ctx else None,
                                            ai_url=ai_verify_url,
                                            ai_api_key=ai_verify_api_key,
                                            model=ai_verify_model,
                                            fallback_models=ai_verify_fallback_model or None,
                                            target_url=target,
                                        ),
                                        timeout=RETEST_AI_BUDGET_SECONDS,
                                    )

                                    if ai_result and ai_result.get("error"):
                                        ai_failure_error = str(ai_result.get("error"))
                                    if ai_result:
                                        result = _merge_ai_result_into_retest_result(result, ai_result)
                                else:
                                    ai_failure_error = f"AI verifier does not support finding_type={finding_type}"
                            except asyncio.TimeoutError:
                                ai_failure_error = (
                                    f"AI verification timeout: exceeded {RETEST_AI_BUDGET_SECONDS}s budget"
                                )
                                ai_result = {
                                    "verdict": "inconclusive",
                                    "confidence": None,
                                    "reasoning": ai_failure_error,
                                    "error": ai_failure_error,
                                }
                                result = _merge_ai_result_into_retest_result(result, ai_result)
                                print(f"[retest:{job_id[:8]}] {ai_failure_error}", flush=True)
                            except ImportError:
                                ai_failure_error = "AI verifier module not available"
                                print(f"[retest:{job_id[:8]}] {ai_failure_error}", flush=True)
                            except Exception as ai_err:
                                ai_failure_error = f"AI verification error: {type(ai_err).__name__}: {ai_err}"
                                ai_result = {
                                    "verdict": "inconclusive",
                                    "confidence": None,
                                    "reasoning": ai_failure_error,
                                    "error": ai_failure_error,
                                }
                                result = _merge_ai_result_into_retest_result(result, ai_result)
                                print(f"[retest:{job_id[:8]}] {ai_failure_error}", flush=True)

                            if ai_failure_error and _is_retryable_ai_error(ai_failure_error):
                                opened, error_count = _register_ai_circuit_failure(r, ai_failure_error, utc_now())
                                result["retry_class"] = "transient"
                                result["retryable"] = True
                                result["attempts_exhausted"] = False
                                if opened:
                                    print(
                                        f"[retest:{job_id[:8]}] AI circuit opened after {error_count} retryable errors",
                                        flush=True,
                                    )
                            elif ai_failure_error and not _is_retryable_ai_error(ai_failure_error):
                                # Non-retryable AI error: don't trip circuit breaker
                                pass
                            elif ai_result and not ai_result.get("error"):
                                _clear_ai_circuit_state(r)
                if run_authority.reason is not None:
                    authority_stop = retest_authority_stop(run_authority.reason, before_start=False)
            except ScanAuthorityStopped as stopped:
                authority_stop = retest_authority_stop(stopped.reason, before_start=stopped.before_start)
            if authority_stop is not None:
                await record_retest_stop(db_pool, r, retest_key, verification, authority_stop, attempt=attempt,
                                         mode=requested_mode, finish_campaign=asm_inventory.finish_campaign)
                print(f"[retest:{job_id[:8]}] Retest {verification_id} stopped: "
                      f"{authority_stop['stop_reason']} ({authority_stop['reason_code']})", flush=True)
                return

            # Deterministic fallback: if AI was unavailable and deterministic tier
            # found partial evidence, promote from inconclusive → likely_vulnerable.
            _current_verdict = str(result.get("verdict") or "").lower()
            if _current_verdict == "inconclusive" and result.get("deterministic_exhausted"):
                if _has_partial_deterministic_evidence(result):
                    result["verdict"] = "likely_vulnerable"
                    result["verdict_reason"] = (
                        (result.get("verdict_reason") or "")
                        + " [promoted from inconclusive: deterministic tier found partial evidence]"
                    ).strip()
                    result["result_status"] = _result_status_for_verdict(result["verdict"])
                    print(f"[retest:{job_id[:8]}] Promoted inconclusive → likely_vulnerable (partial deterministic evidence)", flush=True)

            result = cut_short_by_destination(result, run_authority)
            # Final consistency guard before persistence: never write a
            # low-confidence "false_positive" (single enforcement point).
            result = _enforce_verdict_invariants(result)

            if (
                verification.get("candidate_id")
                and not verification.get("finding_id")
                and str(result.get("verdict") or "").lower() == "exploited"
            ):
                candidate_context = parse_json_field(verification.get("evidence")) or {}
                candidate_locus = parse_json_field(verification.get("candidate_locus")) or {}
                finding_url = str(
                    verification.get("original_url")
                    or verification.get("target_url")
                    or verification.get("finding_url")
                    or ""
                )
                family_name = str(
                    verification.get("candidate_family")
                    or verification.get("finding_type")
                    or "verified_candidate"
                )
                fingerprint = hashlib.sha256(json.dumps({
                    "target_id": str(verification.get("target_id") or ""),
                    "family": family_name,
                    "locus": candidate_locus,
                    "source": "deep_hunt_candidate_retest",
                }, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
                finding_id = await conn.fetchval(
                    """INSERT INTO findings (
                           target_id, fingerprint, title, description, severity, tool, cwe,
                           url, evidence, notes, source, status,
                           last_verification_status, last_verification_verdict,
                           last_verification_confidence, last_verified_at, verification_count
                       ) VALUES ($1,$2,$3,$4,$5,'autonomous_workflow',$6,$7,$8::jsonb,
                                 'Created only after deterministic candidate verification.',
                                 'autonomous','active','completed','exploited',$9,NOW(),1)
                       ON CONFLICT (target_id, fingerprint) WHERE target_id IS NOT NULL
                       DO UPDATE SET status='active', resolved_at=NULL, last_seen_at=NOW(),
                           evidence=EXCLUDED.evidence, tool='autonomous_workflow',
                           last_verification_status='completed',
                           last_verification_verdict='exploited',
                           last_verification_confidence=EXCLUDED.last_verification_confidence,
                           last_verified_at=NOW(), updated_at=NOW()
                       RETURNING id""",
                    verification.get("target_id"), fingerprint,
                    str(verification.get("title") or "Verified Deep Hunt candidate")[:300],
                    str(candidate_context.get("proof") or verification.get("title") or "Verified candidate")[:8000],
                    finding_severity if finding_severity in SEVERITY_ORDER else "high",
                    str(candidate_context.get("cwe") or "")[:32] or None,
                    finding_url,
                    json.dumps({
                        "candidate_id": str(verification.get("candidate_id")),
                        "family": family_name,
                        "canonical_locus": candidate_locus,
                        "deterministic_retest": _redact_finding_evidence(result.get("proof") or {}),
                    }),
                    result.get("confidence"),
                )
                await conn.execute(
                    "UPDATE finding_verifications SET finding_id=$2 WHERE id=$1",
                    verification["id"], finding_id,
                )
                verification = dict(verification)
                verification["finding_id"] = finding_id

            completed_at = utc_now()
            verification_mode = result.get("verification_mode", "deterministic")
            ai_plan_json = json.dumps(ai_result.get("ai_plan")) if ai_result and ai_result.get("ai_plan") else None
            ai_reasoning = ai_result.get("reasoning") if ai_result else None

            if result["status"] == "completed" or result.get("verdict") == "exploited":
                await conn.execute("""
                    UPDATE finding_verifications
                    SET status = 'completed',
                        result_status = $1,
                        verdict = $2,
                        verdict_reason = $3,
                        replay_commands = $4,
                        proof = $5,
                        artifacts = $6,
                        confidence = $7,
                        attempt_count = $8,
                        attempts_exhausted = $9,
                        retry_class = $10,
                        retryable = $11,
                        message = $12,
                        error_message = NULL,
                        completed_at = $13,
                        verification_mode = $14,
                        ai_plan = $15,
                        ai_reasoning = $16,
                        updated_at = NOW()
                    WHERE id = $17
                """,
                    result.get("result_status"),
                    result.get("verdict"),
                    result.get("verdict_reason"),
                    json.dumps(result.get("replay_commands")) if result.get("replay_commands") else None,
                    json.dumps(result.get("proof")) if result.get("proof") else None,
                    json.dumps(result.get("artifacts")) if result.get("artifacts") else None,
                    result.get("confidence"),
                    attempt,
                    bool(result.get("attempts_exhausted")),
                    result.get("retry_class"),
                    bool(result.get("retryable")),
                    result.get("message"),
                    completed_at,
                    verification_mode,
                    ai_plan_json,
                    ai_reasoning,
                    verification["id"],
                )
            else:
                await conn.execute("""
                    UPDATE finding_verifications
                    SET status = 'failed',
                        result_status = $1,
                        verdict = $2,
                        verdict_reason = $3,
                        replay_commands = $4,
                        proof = $5,
                        artifacts = $6,
                        confidence = $7,
                        attempt_count = $8,
                        attempts_exhausted = $9,
                        retry_class = $10,
                        retryable = $11,
                        message = $12,
                        error_message = $13,
                        completed_at = $14,
                        verification_mode = $15,
                        ai_plan = $16,
                        ai_reasoning = $17,
                        updated_at = NOW()
                    WHERE id = $18
                """,
                    result.get("result_status") or "error",
                    result.get("verdict") or "error",
                    result.get("verdict_reason"),
                    json.dumps(result.get("replay_commands")) if result.get("replay_commands") else None,
                    json.dumps(result.get("proof")) if result.get("proof") else None,
                    json.dumps(result.get("artifacts")) if result.get("artifacts") else None,
                    result.get("confidence"),
                    attempt,
                    bool(result.get("attempts_exhausted", True)),
                    result.get("retry_class"),
                    bool(result.get("retryable")),
                    result.get("message"),
                    result.get("error_message"),
                    completed_at,
                    verification_mode,
                    ai_plan_json,
                    ai_reasoning,
                    verification["id"],
                )

            await conn.execute("""
                UPDATE findings
                SET last_verification_status = $1,
                    last_verification_verdict = $2,
                    last_verification_confidence = $3,
                    last_verified_at = $4,
                    verification_count = COALESCE(verification_count, 0) + 1,
                    updated_at = NOW()
                WHERE id = $5
            """,
                result.get("result_status") if result.get("verdict") == "exploited" or result.get("status") == "completed" else "error",
                result.get("verdict") if result.get("verdict") == "exploited" or result.get("status") == "completed" else "error",
                result.get("confidence"),
                completed_at,
                verification["finding_id"],
            )
            # Link Deep Hunt's durable candidate to the existing deterministic retest record.
            # The retest verdict, never the model claim, owns the candidate lifecycle.
            candidate = await find_retest_candidate(conn, verification)
            if candidate:
                final_candidate_verdict = str(result.get("verdict") or "").lower()
                candidate_status = (
                    "verified" if final_candidate_verdict == "exploited"
                    else "refuted" if final_candidate_verdict in {"false_positive", "likely_fixed"}
                    else "inconclusive"
                )
                proof_basis = str(
                    (result.get("proof") or {}).get("evidence_type")
                    if isinstance(result.get("proof"), dict) else ""
                ) or str(result.get("verification_mode") or "deterministic_retest")
                await conn.execute(
                    """UPDATE finding_verifications
                       SET candidate_id=$2, contract_id=COALESCE(contract_id,$3),
                           contract_version=COALESCE(contract_version,'deterministic-retest/v1'),
                           proof_basis=COALESCE(proof_basis,$4)
                       WHERE id=$1""",
                    verification["id"], candidate["id"], candidate["verifier_contract_id"], proof_basis,
                )
                proof_observation = _redact_finding_evidence(result.get("proof") or {})
                proof_hash = hashlib.sha256(
                    json.dumps(proof_observation, sort_keys=True, separators=(",", ":"), default=str).encode()
                ).hexdigest()
                await conn.execute(
                    """INSERT INTO evidence_instances (
                           finding_id, candidate_id, scan_id, target_id, proof_observation,
                           hash, proof_state, evidence_strength, contract_id, contract_version,
                           proof_basis, created_by
                       ) VALUES (
                           $1,$2,$3,$4,$5::jsonb,$6,$7,$8,$9,'deterministic-retest/v1',$10,
                           'deep_hunt_candidate_retest'
                       )""",
                    verification["finding_id"], candidate["id"], verification["scan_id"],
                    verification["target_id"], json.dumps(proof_observation), proof_hash,
                    "verified" if candidate_status == "verified" else candidate_status,
                    "reproduced" if candidate_status == "verified" else "signal",
                    candidate["verifier_contract_id"], proof_basis,
                )
                await conn.execute(
                    """UPDATE investigation_candidates
                       SET status=$2, latest_verification_id=$3,
                           verification_context=verification_context || jsonb_build_object(
                               'verdict',$4::text,'verified_at',$5::text
                           ), updated_at=NOW()
                       WHERE id=$1""",
                    candidate["id"], candidate_status, verification["id"],
                    final_candidate_verdict or "inconclusive", completed_at.isoformat(),
                )
            campaign_status = (
                'completed'
                if result.get("verdict") == "exploited" or result.get("status") == "completed"
                else 'failed'
            )
            await asm_inventory.finish_campaign(
                conn,
                str(_row_get(verification, "campaign_id")) if _row_get(verification, "campaign_id") else None,
                status=campaign_status,
            )

            # Optional policy: auto-close a finding when a retest concludes a
            # high-confidence false positive. OFF by default and intentionally
            # conservative — a wrong auto-FP hides a real vulnerability. Only an
            # active finding is touched, the action is audited via analyst_verdict
            # fields, and it remains fully reversible by an analyst.
            auto_fp_applied = False
            try:
                final_verdict = str(result.get("verdict") or "").lower()
                final_conf = float(result.get("confidence")) if result.get("confidence") is not None else 0.0
            except (TypeError, ValueError):
                final_verdict, final_conf = "", 0.0
            if (
                _retest_policy.auto_fp_on_retest
                and final_verdict == "false_positive"
                and final_conf >= _retest_policy.auto_fp_min_confidence
            ):
                audit_note = (
                    f"Auto-set false positive by retest {verification_id} "
                    f"(mode={verification_mode}, confidence={final_conf:.2f}). Reversible by an analyst."
                )
                updated_status = await conn.fetchval("""
                    UPDATE findings
                    SET status = 'false_positive',
                        analyst_verdict = 'false_positive',
                        analyst_verdict_at = NOW(),
                        analyst_verdict_notes = $2,
                        resolved_at = NOW(),
                        updated_at = NOW()
                    WHERE id = $1 AND status = 'active'
                    RETURNING id
                """, verification["finding_id"], audit_note)
                auto_fp_applied = updated_status is not None
                if auto_fp_applied:
                    print(
                        f"[retest:{job_id[:8]}] Auto-closed finding {verification['finding_id']} "
                        f"as false_positive (confidence={final_conf:.2f})",
                        flush=True,
                    )

        r.hset(retest_key, mapping={
            "status": "completed" if result.get("verdict") == "exploited" or result["status"] == "completed" else "failed",
            "result_status": result.get("result_status") or "error",
            "verdict": result.get("verdict") or "error",
            "verification_mode": verification_mode,
            "retry_class": result.get("retry_class") or "none",
            "retryable": str(bool(result.get("retryable"))).lower(),
            "attempt": str(attempt),
            "completed_at": completed_at.isoformat(),
        })
        if result.get("error_message"):
            r.hset(retest_key, "error", result["error_message"])
        r.expire(retest_key, 86400)

        print(
            f"[retest:{job_id[:8]}] Completed retest {verification_id} -> "
            f"{result.get('verdict') or result.get('result_status')} (mode={verification_mode})",
            flush=True,
        )
    except Exception as exc:
        candidate_value = job_data.get("candidate_id")
        if candidate_value:
            try:
                async with db_pool.acquire() as conn:
                    await mark_candidate_inconclusive(
                        conn, uuid.UUID(str(candidate_value)),
                        verification_id=verification_id,
                        error=f"worker_error:{type(exc).__name__}",
                    )
            except Exception:
                pass
        raise
    finally:
        _release_retest_slot(r)


async def queue_auto_retests_for_scan(scan_id: str, target_id: str | None, target_url: str | None) -> dict[str, int]:
    """
    Auto-enqueue retests for high-risk findings from a completed scan.

    This is a best-effort policy hook and should never fail the scan job itself.
    """
    runtime_settings = _load_runtime_ai_settings()
    policy = VerificationPolicy.from_env(overrides=runtime_settings)
    auto_retest_enabled = policy.auto_retest_enabled
    auto_retest_max_per_scan = policy.auto_retest_max_per_scan
    auto_retest_min_severity = policy.verification_min_severity

    if not auto_retest_enabled or auto_retest_max_per_scan <= 0:
        return {"queued": 0, "skipped": 0}

    r = get_redis()
    queued = 0
    skipped = 0

    async with db_pool.acquire() as conn:
        # Look up scan options to extract auth context for retests
        scan_row = await conn.fetchrow(
            "SELECT options FROM scans WHERE id = $1", uuid.UUID(scan_id)
        )
        scan_options = parse_json_field(scan_row["options"]) if scan_row else {}
        scan_approval = (scan_options or {}).get("approval_receipt_id")
        if await scan_stopped_by_authority(conn, scan_id):  # its retests would be refused at start
            return {"queued": 0, "skipped": 0}
        auth_ctx = extract_auth_context(scan_options)
        auth_ctx_json = json.dumps(auth_ctx) if auth_ctx else None
        # A signed-in Scan whose identity no retest can apply queues none: each would send nothing,
        # read inconclusive and still count towards the finding's auto-retest attempts.
        identity_refused = retest_identity_refusal(scan_options, auth_ctx) is not None

        # The auto-retest budget is bounded, so spend it on findings that still need
        # PROOF (suspected/unverified), highest severity first — not on findings the
        # scan already proved ('exploited'). This directly lifts the verified ratio:
        # the budget targets the suspected High/Critical wall instead of re-confirming
        # already-verified findings. (Verification Depth plan, workstream B.)
        rows = await conn.fetch("""
            SELECT f.*, t.url as target_url
            FROM findings f
            LEFT JOIN targets t ON f.target_id = t.id
            WHERE f.scan_id = $1 AND f.status = 'active'
            ORDER BY
                CASE WHEN f.last_verification_verdict = 'exploited' THEN 1 ELSE 0 END,
                CASE f.severity
                    WHEN 'critical' THEN 1
                    WHEN 'high' THEN 2
                    WHEN 'medium' THEN 3
                    WHEN 'low' THEN 4
                    ELSE 5
                END,
                f.last_seen_at DESC
        """, uuid.UUID(scan_id))

        for row in rows:
            if queued >= auto_retest_max_per_scan:
                break
            if identity_refused:
                skipped += 1
                continue

            finding = dict(row)
            # Already proven by the scan — don't spend a retest slot re-confirming it.
            if str(finding.get("last_verification_verdict") or "") == "exploited":
                skipped += 1
                continue
            # Attempt ceiling: a finding retested AUTO_RETEST_MAX_ATTEMPTS times without
            # proof won't be auto-retested again (it surfaces as stuck in /asm/gaps).
            if int(finding.get("verification_count") or 0) >= AUTO_RETEST_MAX_ATTEMPTS:
                skipped += 1
                continue
            if not _severity_allows_auto_retest(
                str(finding.get("severity") or ""),
                auto_retest_min_severity,
            ):
                skipped += 1
                continue

            pending = await conn.fetchval("""
                SELECT 1
                FROM finding_verifications
                WHERE finding_id = $1
                  AND status IN ('queued', 'running')
                LIMIT 1
            """, finding["id"])
            if pending:
                skipped += 1
                continue

            inferred = infer_retest_inputs({
                **finding,
                "finding_url": finding.get("url"),
                "target_url": finding.get("target_url") or target_url or "",
            })
            finding_type = inferred.get("finding_type")
            effective_target = inferred.get("target_url") or target_url or ""

            # An AI-only type (generic_http, 2fa_bypass) has no prover, and the AI tier alone is
            # at most inconclusive: such a retest could never conclude. Nor could one of a proven
            # finding whose request cannot be sent again as its proof sent it.
            if retest_refusal_reason(finding, finding_type) is not None or not effective_target:
                skipped += 1
                continue
            # Bound to the target's authorization and the Scan's approval; a retest whose replay
            # host the admitting scope does not cover is not queued.
            retest_target_id = finding.get("target_id") or (uuid.UUID(target_id) if target_id else None)
            admitted, out_of_scope = await admit_retest(conn, target_id=retest_target_id, approval_receipt_id=scan_approval,
                                                        destination=inferred.get("original_url") or effective_target)
            if out_of_scope is not None:
                skipped += 1
                continue

            if scan_options.get("model_egress") == "deny":
                admitted["model_egress"] = "deny"
            replay_commands = build_replay_commands(inferred)
            verification_id = uuid.uuid4()
            job_id = str(uuid.uuid4())

            await conn.execute("""
                INSERT INTO finding_verifications (
                    id, finding_id, scan_id, target_id, job_id, requested_by, status,
                    finding_type, target_url, original_url, param, payload, method, request_body,
                    replay_commands, auth_context, admitted_authority
                ) VALUES (
                    $1, $2, $3, $4, $5, $6, 'queued',
                    $7, $8, $9, $10, $11, $12, $13, $14, $15, $16::jsonb
                )
            """,
                verification_id,
                finding["id"],
                finding.get("scan_id"),
                retest_target_id,
                job_id,
                AUTO_RETEST_REQUESTED_BY,
                finding_type,
                effective_target,
                inferred.get("original_url") or effective_target,
                inferred.get("param") or None,
                inferred.get("payload") or None,
                inferred.get("method") or "GET",
                inferred.get("request_body") or None,
                json.dumps(replay_commands) if replay_commands else None,
                auth_ctx_json,
                admitted_authority_json(admitted),
            )

            await conn.execute("""
                UPDATE findings
                SET last_verification_status = 'queued',
                    last_verification_verdict = NULL,
                    updated_at = NOW()
                WHERE id = $1
            """, finding["id"])

            job_payload = build_retest_job_payload(
                job_id=job_id,
                verification_id=str(verification_id),
                finding_id=str(finding["id"]),
                submitted_at=utc_now_iso(),
                trigger=AUTO_RETEST_REQUESTED_BY,
            )
            if admitted.get("model_egress") == "deny":
                job_payload["mode"] = "deterministic"
            valid, reason = validate_retest_job_payload(job_payload)
            if not valid:
                skipped += 1
                await conn.execute("""
                    UPDATE finding_verifications
                    SET status = 'failed',
                        result_status = 'error',
                        verdict = 'error',
                        verdict_reason = $2,
                        attempts_exhausted = TRUE,
                        retry_class = 'validation',
                        retryable = FALSE,
                        error_message = $2,
                        completed_at = NOW(),
                        updated_at = NOW()
                    WHERE id = $1
                """, verification_id, f"Retest job payload invalid: {reason}")
                continue
            enqueue_job(r, RETEST_QUEUE_NAME, job_payload)
            r.hset(f"retest_job:{job_id}", mapping={
                "status": "queued",
                "verification_id": str(verification_id),
                "finding_id": str(finding["id"]),
                "trigger": AUTO_RETEST_REQUESTED_BY,
                "queue_schema_version": str(job_payload.get("queue_schema_version", "")),
                "attempt": str(job_payload.get("attempt", 1)),
            })
            r.expire(f"retest_job:{job_id}", 86400)
            queued += 1

    return {"queued": queued, "skipped": skipped}


async def reap_stale_retests(now: datetime | None = None) -> dict[str, int]:
    """
    Recover retests stuck in `running` state beyond SLA.

    For stale rows we either requeue once (bounded by RETEST_STALE_REQUEUE_LIMIT)
    or fail them explicitly to prevent permanent `running` noise.
    """
    if RETEST_RUNNING_STALE_SECONDS <= 0:
        return {"requeued": 0, "failed": 0}

    now = now or utc_now()
    cutoff = now - timedelta(seconds=RETEST_RUNNING_STALE_SECONDS)
    r = get_redis()

    # Best-effort distributed lock across worker replicas.
    lock_token = str(uuid.uuid4())
    try:
        acquired = bool(r.set(RETEST_WATCHDOG_LOCK_KEY, lock_token, nx=True, ex=RETEST_WATCHDOG_LOCK_SECONDS))
    except Exception:
        acquired = False
    if not acquired:
        return {"requeued": 0, "failed": 0}

    requeued = 0
    failed = 0

    async with db_pool.acquire() as conn:
        rows = await conn.fetch(
            """
            SELECT id, finding_id, candidate_id, job_id, attempt_count
            FROM finding_verifications
            WHERE status = 'running'
              AND started_at IS NOT NULL
              AND started_at < $1
            ORDER BY started_at ASC
            LIMIT $2
            """,
            cutoff,
            RETEST_STALE_BATCH_SIZE,
        )

        for row in rows:
            verification_id = row["id"]
            finding_id = row["finding_id"]
            candidate_id = row["candidate_id"]
            old_job_id = str(row["job_id"] or "")
            attempt_count = max(1, int(row["attempt_count"] or 1))
            stale_reason = (
                f"Retest watchdog detected stale running job "
                f"(>{RETEST_RUNNING_STALE_SECONDS}s)."
            )

            if await settle_published_stop(db_pool, r, row, finish_campaign=asm_inventory.finish_campaign):
                failed += 1  # stopped by its authorization, settled now rather than requeued
                continue
            if _stale_retest_should_requeue(attempt_count):
                new_job_id = str(uuid.uuid4())
                next_attempt = attempt_count + 1
                payload = build_retest_job_payload(
                    job_id=new_job_id,
                    verification_id=str(verification_id),
                    submitted_at=now.isoformat(),
                    trigger="stale_watchdog_requeue",
                    attempt=next_attempt,
                    finding_id=str(finding_id) if finding_id else None,
                    candidate_id=str(candidate_id) if candidate_id else None,
                )
                valid, reason = validate_retest_job_payload(payload)
                if valid:
                    await conn.execute(
                        """
                        UPDATE finding_verifications
                        SET status = 'queued',
                            job_id = $2,
                            started_at = NULL,
                            completed_at = NULL,
                            result_status = NULL,
                            verdict = NULL,
                            verdict_reason = $3,
                            message = $3,
                            error_message = NULL,
                            attempt_count = $4,
                            attempts_exhausted = FALSE,
                            retry_class = 'transient',
                            retryable = TRUE,
                            updated_at = NOW()
                        WHERE id = $1
                        """,
                        verification_id,
                        new_job_id,
                        stale_reason,
                        next_attempt,
                    )
                    await conn.execute(
                        """
                        UPDATE findings
                        SET last_verification_status = 'queued',
                            last_verification_verdict = NULL,
                            updated_at = NOW()
                        WHERE id = $1
                        """,
                        finding_id,
                    )

                    enqueue_job(r, RETEST_QUEUE_NAME, payload)
                    r.hset(
                        f"retest_job:{new_job_id}",
                        mapping={
                            "status": "queued",
                            "verification_id": str(verification_id),
                            "finding_id": str(finding_id),
                            "trigger": "stale_watchdog_requeue",
                            "queue_schema_version": str(payload.get("queue_schema_version", "")),
                            "attempt": str(payload.get("attempt", next_attempt)),
                        },
                    )
                    r.expire(f"retest_job:{new_job_id}", 86400)
                    if old_job_id:
                        r.hset(
                            f"retest_job:{old_job_id}",
                            mapping={
                                "status": "failed",
                                "error": "stale_job_requeued",
                                "completed_at": now.isoformat(),
                            },
                        )
                        r.expire(f"retest_job:{old_job_id}", 86400)
                    requeued += 1
                    continue
                stale_reason = f"{stale_reason} Requeue blocked: {reason}"

            await conn.execute(
                """
                UPDATE finding_verifications
                SET status = 'failed',
                    result_status = 'error',
                    verdict = 'error',
                    verdict_reason = $2,
                    message = $2,
                    error_message = $2,
                    attempts_exhausted = TRUE,
                    retry_class = 'transient',
                    retryable = FALSE,
                    completed_at = NOW(),
                    updated_at = NOW()
                WHERE id = $1
                """,
                verification_id,
                stale_reason,
            )
            await conn.execute(
                """
                UPDATE findings
                SET last_verification_status = 'error',
                    last_verification_verdict = 'error',
                    last_verification_confidence = NULL,
                    last_verified_at = NOW(),
                    verification_count = COALESCE(verification_count, 0) + 1,
                    updated_at = NOW()
                WHERE id = $1
                """,
                finding_id,
            )
            if old_job_id:
                r.hset(
                    f"retest_job:{old_job_id}",
                    mapping={
                        "status": "failed",
                        "error": "stale_retest_failed",
                        "completed_at": now.isoformat(),
                    },
                )
                r.expire(f"retest_job:{old_job_id}", 86400)
            failed += 1

    if requeued or failed:
        print(
            f"[watchdog] stale retests recovered: requeued={requeued}, failed={failed}",
            flush=True,
        )
    return {"requeued": requeued, "failed": failed}


RETEST_INCONCLUSIVE_RETRY_AFTER_HOURS = max(1, int(os.environ.get("RETEST_INCONCLUSIVE_RETRY_AFTER_HOURS", "24")))
RETEST_INCONCLUSIVE_MAX_REQUEUE = max(0, int(os.environ.get("RETEST_INCONCLUSIVE_MAX_REQUEUE", "25")))


async def requeue_circuit_recovered_retests() -> dict[str, int]:
    """Re-queue inconclusive retests that were blocked by AI circuit breaker.

    Called from the watchdog loop when the circuit-recovered signal is set.
    Also handles stale inconclusive findings older than the retry window.
    """
    r = get_redis()
    recovered_signal = r.get("retest:ai:circuit_recovered")
    if not recovered_signal:
        return {"requeued": 0}

    r.delete("retest:ai:circuit_recovered")
    requeued = 0
    try:
        async with db_pool.acquire() as conn:
            cutoff = utc_now() - timedelta(hours=RETEST_INCONCLUSIVE_RETRY_AFTER_HOURS)
            rows = await conn.fetch("""
                SELECT fv.id, fv.finding_id, fv.candidate_id, fv.retry_class, fv.attempt_count
                FROM finding_verifications fv
                WHERE fv.verdict = 'inconclusive'
                  AND fv.retry_class IN ('transient', 'rate_limited')
                  AND fv.retryable = TRUE
                  AND fv.completed_at < $1
                ORDER BY fv.completed_at ASC
                LIMIT $2
            """, cutoff, RETEST_INCONCLUSIVE_MAX_REQUEUE)

            for row in rows:
                verification_id = str(row["id"])
                finding_id = str(row["finding_id"]) if row["finding_id"] else None
                candidate_id = str(row["candidate_id"]) if row["candidate_id"] else None
                job_id = f"circuit-recovery-{uuid.uuid4().hex[:12]}"
                now_iso = utc_now_iso()
                payload = build_retest_job_payload(
                    job_id=job_id,
                    verification_id=verification_id,
                    submitted_at=now_iso,
                    trigger="circuit_recovery",
                    attempt=int(row["attempt_count"] or 0) + 1,
                    finding_id=finding_id,
                    candidate_id=candidate_id,
                )
                enqueue_job(r, RETEST_QUEUE_NAME, payload)
                requeued += 1

            if requeued:
                print(f"[watchdog] circuit recovery: requeued {requeued} inconclusive retests", flush=True)
    except Exception as err:
        print(f"[watchdog] circuit recovery requeue error: {err}", flush=True)
    return {"requeued": requeued}


def save_result_file(result: dict, job_id: str) -> str:
    """Save scan result to JSON file."""
    target = result.get('input', {}).get('normalized_host', 'unknown')
    target_safe = "".join(c if c.isalnum() or c in '.-_' else '_' for c in target)

    target_dir = RESULTS_DIR / target_safe
    target_dir.mkdir(parents=True, exist_ok=True)

    timestamp = utc_now().strftime('%Y%m%d_%H%M%S')
    filename = f"{timestamp}_{job_id[:8]}.json"
    filepath = target_dir / filename

    from data_lifecycle.erasure import result_directory_lock

    # Stage complete files before swapping either visible path. A concurrent
    # cleanup must recheck the owner under this same directory lock.
    with tempfile.TemporaryDirectory(dir=target_dir) as staging:
        staged = Path(staging) / filename
        encoded = json.dumps(result, indent=2)
        staged.write_text(encoded)
        latest = Path(staging) / 'latest.json'
        latest.write_text(encoded)
        with result_directory_lock(target_dir):
            staged.replace(filepath)
            try:
                latest.replace(target_dir / 'latest.json')
            except OSError:
                pass

    return str(filepath)


async def persist_scan_artifact_bytes(
    data: bytes,
    *,
    scan_id: str,
    artifact_type: str,
    filename: str,
    parent_scan_id: str | None = None,
    shard_index: int | None = None,
    content_type: str = "application/octet-stream",
    metadata: dict[str, Any] | None = None,
    executing_node_id: str | None = None,
    conn: Any | None = None,
) -> dict[str, Any]:
    """Upload bytes and commit the matching manifest as one worker contract."""
    if (parent_scan_id is None and shard_index is None) or executing_node_id is None:
        try:
            if conn is not None:
                lineage = await conn.fetchrow(
                    "SELECT parent_scan_id, shard_index, executing_node_id FROM scans WHERE id=$1",
                    uuid.UUID(scan_id),
                )
            else:
                async with db_pool.acquire() as lineage_conn:
                    lineage = await lineage_conn.fetchrow(
                        "SELECT parent_scan_id, shard_index, executing_node_id FROM scans WHERE id=$1",
                        uuid.UUID(scan_id),
                    )
            if lineage:
                parent_scan_id = str(lineage["parent_scan_id"]) if lineage["parent_scan_id"] else None
                shard_index = lineage["shard_index"]
                executing_node_id = str(lineage.get("executing_node_id") or "") or None
        except Exception:
            if artifact_remote_required():
                raise

    key = artifact_object_key(
        scan_id=scan_id,
        artifact_type=artifact_type,
        shard_index=shard_index,
        filename=filename,
    )
    descriptor = await asyncio.to_thread(
        store_artifact_bytes,
        data,
        results_dir=RESULTS_DIR,
        scan_id=scan_id,
        artifact_type=artifact_type,
        shard_index=shard_index,
        filename=filename,
        content_type=content_type,
    )

    async def record(active_conn):
        return await upsert_artifact_manifest(
            active_conn,
            scan_id=scan_id,
            parent_scan_id=parent_scan_id,
            shard_index=shard_index,
            artifact_type=artifact_type,
            artifact_key=key,
            descriptor=descriptor,
            metadata=metadata,
            executing_node_id=executing_node_id,
        )

    if conn is not None:
        row = await record(conn)
    else:
        async with db_pool.acquire() as artifact_conn:
            row = await record(artifact_conn)
    return {**descriptor, "manifest": row}


def _referenced_artifact_path(key: str, value: Any) -> Path | None:
    if not isinstance(value, str) or not value.startswith("/"):
        return None
    lowered = str(key or "").lower()
    if "screenshot" not in lowered and not lowered.endswith(("_path", "_file")):
        return None
    candidate = Path(value)
    if candidate.is_symlink():
        return None
    try:
        resolved = candidate.resolve(strict=True)
    except OSError:
        return None
    if not resolved.is_file():
        return None
    allowed = False
    for root in (RESULTS_DIR, Path(tempfile.gettempdir())):
        try:
            resolved.relative_to(root.resolve())
            allowed = True
            break
        except (OSError, ValueError):
            continue
    if not allowed:
        return None
    try:
        size = resolved.stat().st_size
    except OSError:
        return None
    if size < 0 or size > ARTIFACT_REFERENCED_FILE_MAX_BYTES:
        return None
    return resolved


async def centralize_referenced_artifacts(
    value: Any,
    *,
    scan_id: str,
    parent_scan_id: str | None = None,
    shard_index: int | None = None,
) -> int:
    """Replace bounded worker-local result paths with API-proxied references."""
    references: list[tuple[Any, Any, str, Path]] = []

    def collect(current: Any) -> None:
        if len(references) >= ARTIFACT_REFERENCED_FILE_MAX_COUNT:
            return
        if isinstance(current, dict):
            for key, item in list(current.items()):
                path = _referenced_artifact_path(str(key), item)
                if path is not None:
                    references.append((current, key, str(key), path))
                else:
                    collect(item)
        elif isinstance(current, list):
            for index, item in enumerate(list(current)):
                path = _referenced_artifact_path("artifact_file", item)
                if path is not None:
                    references.append((current, index, "artifact_file", path))
                else:
                    collect(item)

    collect(value)
    uploaded: dict[str, str] = {}
    for container, key, source_key, path in references:
        cache_key = str(path)
        download_url = uploaded.get(cache_key)
        if download_url is None:
            artifact_type = "screenshot" if "screenshot" in source_key.lower() else "attachment"
            try:
                persisted = await persist_scan_artifact_bytes(
                    await asyncio.to_thread(path.read_bytes),
                    scan_id=scan_id,
                    parent_scan_id=parent_scan_id,
                    shard_index=shard_index,
                    artifact_type=artifact_type,
                    filename=path.name,
                    content_type=artifact_content_type(path.name),
                    metadata={"source_key": source_key, "source_filename": path.name},
                )
            except Exception:
                if artifact_remote_required():
                    raise
                continue
            artifact_id = str((persisted.get("manifest") or {}).get("id") or "")
            if not artifact_id:
                raise ArtifactStorageError("referenced artifact manifest has no id")
            download_url = f"/scans/{scan_id}/artifacts/{artifact_id}"
            uploaded[cache_key] = download_url
        container[key] = download_url
    return len(uploaded)


async def persist_result_artifact(
    result: dict,
    job_id: str,
    scan_id: str,
    *,
    parent_scan_id: str | None = None,
    shard_index: int | None = None,
    conn: Any | None = None,
) -> str:
    """Persist the compatibility result file and centralized artifact.

    A joined fleet node fails the job lease if either the object upload or its
    durable manifest cannot be committed. Standalone mode keeps the historical
    local result path and treats a manifest failure as degraded compatibility.
    """
    # Secrets a check put into finding evidence are kept in the target's discovered secrets and
    # replaced by references before the result is written anywhere.
    try:
        await scrub_report_secrets(db_pool, scan_id=scan_id, result=result)
    except Exception as scrub_err:
        print(f"[secrets] finding scrub error: {type(scrub_err).__name__}", flush=True)
    executing_node_id: str | None = None
    try:
        if conn is not None:
            lineage = await conn.fetchrow(
                "SELECT parent_scan_id, shard_index, executing_node_id FROM scans WHERE id=$1",
                uuid.UUID(scan_id),
            )
        else:
            async with db_pool.acquire() as lineage_conn:
                lineage = await lineage_conn.fetchrow(
                    "SELECT parent_scan_id, shard_index, executing_node_id FROM scans WHERE id=$1",
                    uuid.UUID(scan_id),
                )
        if lineage:
            parent_scan_id = parent_scan_id or (
                str(lineage["parent_scan_id"]) if lineage["parent_scan_id"] else None
            )
            shard_index = shard_index if shard_index is not None else lineage["shard_index"]
            executing_node_id = str(lineage.get("executing_node_id") or "") or None
    except Exception:
        if artifact_remote_required():
            raise

    await centralize_referenced_artifacts(
        result,
        scan_id=scan_id,
        parent_scan_id=parent_scan_id,
        shard_index=shard_index,
    )
    # Every writer, including partial and skipped runs, needs verifiable ownership.
    result["scan_id"] = str(scan_id)
    result["job_id"] = str(job_id)
    local_result_path = save_result_file(result, job_id)
    artifact_key = artifact_object_key(
        scan_id=scan_id,
        artifact_type="result",
        shard_index=shard_index,
        filename="result.json",
    )
    try:
        descriptor = await asyncio.to_thread(
            store_artifact_json,
            result,
            results_dir=RESULTS_DIR,
            scan_id=scan_id,
            artifact_type="result",
            shard_index=shard_index,
            filename="result.json",
        )
        async def record(active_conn):
            await upsert_artifact_manifest(
                active_conn,
                scan_id=scan_id,
                parent_scan_id=parent_scan_id,
                shard_index=shard_index,
                artifact_type="result",
                artifact_key=artifact_key,
                descriptor=descriptor,
                metadata={"job_id": job_id, "canonical": True},
                executing_node_id=executing_node_id,
            )
        if conn is not None:
            await record(conn)
        else:
            async with db_pool.acquire() as acquired_conn:
                await record(acquired_conn)
        return str(descriptor["storage_uri"])
    except Exception as exc:
        if artifact_remote_required():
            if isinstance(exc, ArtifactStorageError):
                raise
            raise ArtifactStorageError(
                f"artifact manifest persistence failed ({type(exc).__name__})"
            ) from exc
        print(
            f"[{job_id[:8]}] artifact manifest degraded to local result: "
            f"{type(exc).__name__}: {exc}",
            flush=True,
        )
        return local_result_path


def send_heartbeats(
    job_id: str,
    stop_event: threading.Event,
    parent_id: str | None = None,
    shard_slot_id: str | None = None,
):
    """Send periodic heartbeats from a dedicated thread.

    This avoids heartbeat starvation when the asyncio event loop is busy with
    synchronous CPU/JSON work.
    """
    # Dedicated client with socket timeouts so a stalled connection cannot block
    # the hset forever — otherwise the heartbeat silently stops and the stale-scan
    # checker reaps a still-running scan, discarding all its findings (observed on
    # long finalize/verification phases of large scans). Reconnect on failure.
    def _hb_client():
        try:
            return redis.from_url(REDIS_URL, socket_timeout=10, socket_connect_timeout=10)
        except Exception:
            return None
    r = _hb_client()
    while not stop_event.is_set():
        try:
            if r is None:
                r = _hb_client()
            if r is not None:
                r.hset(f"job:{job_id}", 'heartbeat', utc_now_iso())
                if parent_id and shard_slot_id:
                    _refresh_parallel_shard_slot(r, parent_id, shard_slot_id)
                _write_worker_build_report(r)
        except Exception as e:
            print(f"[{job_id[:8]}] Heartbeat error (reconnecting): {e}", flush=True)
            r = None  # force reconnect next tick instead of reusing a wedged socket
        stop_event.wait(timeout=HEARTBEAT_INTERVAL_SECONDS)


async def update_scan_progress(scan_id: str, phase: str, progress: int, job_id: str | None = None):
    """Update scan progress in database (and Redis if job_id provided)."""
    async with db_pool.acquire() as conn:
        await conn.execute("""
            UPDATE scans SET current_phase = $1, progress = $2
            WHERE id = $3
        """, phase, progress, uuid.UUID(scan_id))
    if job_id:
        try:
            r = get_redis()
            now_iso = utc_now_iso()
            r.hset(
                f"job:{job_id}",
                mapping={
                    'current_phase': phase,
                    'progress': str(progress),
                    'heartbeat': now_iso,
                },
            )
        except Exception:
            pass


def _append_scan_log_line(scan_id: str, line: str) -> None:
    """Persist one bounded, generated Scan activity line for the UI."""
    normalized = str(line or "").strip()[:1000]
    if not normalized.startswith("[scan]"):
        return
    try:
        append_scan_log_lines(get_redis(), scan_id, [normalized], tail=SCAN_LOG_TAIL,
                              ttl_seconds=SCAN_LOG_TTL_SECONDS)
    except Exception:
        pass


def _local_scan_action_activity_callback(
    *,
    plan: ScanActionPlan,
    scan_id: str,
    job_id: str,
    progress_start: int,
    progress_end: int,
    backend: PostgresScanExecutionBackend,
) -> Callable[
    [ScanAction, str, CapabilityResultReference | None], Awaitable[None]
]:
    tracker = ScanActivity(plan, progress_start, progress_end)
    progress_lock = asyncio.Lock()

    async def record(action, event, result) -> None:
        async with progress_lock:
            activity = tracker.record(action, event, result)
            _append_scan_log_line(scan_id, activity["line"])
            await update_scan_progress(
                scan_id, str(activity["phase"]), int(activity["progress"]), job_id=job_id,
            )
        if event == "settled" and result is not None:
            try:
                receipt = await backend.load_action_receipt(action.action_id)
                diagnostic = scan_action_diagnostic_line(
                    action=action,
                    result=result,
                    receipt=receipt,
                )
                if diagnostic:
                    _append_scan_log_line(scan_id, diagnostic)
            except Exception:
                # Activity diagnostics must never change action settlement.
                pass

    return record


_DEVICE_ACTIVITY_MESSAGES = {
    "device_inventory": "Starting device reachability and inventory checks",
    "device_tcp_discovery": "Scanning the requested TCP port scope",
    "tcp_priority_discovery": "Checking common and device-specific TCP ports",
    "device_service_fingerprinting": "Fingerprinting confirmed listening services",
    "device_udp_discovery": "Checking curated UDP services",
    "device_protocol_discovery": "Testing device protocols such as SSDP and mDNS",
    "device_web_discovery": "Detecting HTTP and HTTPS on confirmed ports",
    "device_application_discovery": "Identifying device platforms and testing known APIs",
    "device_ssh_posture": "Reviewing SSH posture on confirmed SSH services",
    "device_policy": "Evaluating device policy and evidence completeness",
    "device_web_dast": "Testing discovered web and API interfaces",
    "completed": "Connected-device scan completed",
    "failed": "Connected-device scan failed",
}


def _append_device_activity(
    scan_id: str,
    *,
    kind: str,
    phase: str,
    message: str | None = None,
    progress: int | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Persist bounded, secret-free device events for the user-facing live feed."""
    safe_details = {}
    for key, value in (details or {}).items():
        if key in {
            "confirmed_services", "web_origins", "origin", "status", "error_type",
            "executed_requests", "skipped_requests", "findings_count", "collection_count",
            "platforms", "api_endpoints", "auth_boundaries", "available_control_families",
        }:
            safe_details[str(key)] = value
    event = {
        "timestamp": utc_now_iso(),
        "kind": str(kind)[:80],
        "phase": str(phase)[:120],
        "message": str(message or _DEVICE_ACTIVITY_MESSAGES.get(phase) or phase.replace("_", " ").capitalize())[:500],
        "progress": max(0, min(100, int(progress))) if progress is not None else None,
        "details": safe_details,
    }
    try:
        redis_client = get_redis()
        key = f"scan:{scan_id}:device_activity"
        redis_client.rpush(key, json.dumps(event, separators=(",", ":"), default=str))
        redis_client.ltrim(key, -250, -1)
        redis_client.expire(key, SCAN_LOG_TTL_SECONDS)
    except Exception:
        pass


# Bind process infrastructure once. The product behavior lives in the extracted
# handler and this module does not duplicate or wrap its dispatch implementation.
_NON_DAST_WORKER_HANDLER = NonDastWorkerHandler(NonDastWorkerServices(
    update_scan_progress=lambda *args, **kwargs: update_scan_progress(
        *args, **kwargs,
    ),
    # A withdrawn target authorization stops the run through the same checks as a cancel.
    scan_cancel_requested=lambda scan_id: action_interrupted() or _scan_cancel_requested(scan_id),
    append_device_activity=lambda *args, **kwargs: _append_device_activity(
        *args, **kwargs,
    ),
    strip_null_bytes=lambda value: _strip_null_bytes(value),
    get_redis=lambda: get_redis(),
    hydrate_ai_gate_options=lambda options, scan_id: _hydrate_ai_gate_options(
        options, scan_id,
    ),
    results_dir=RESULTS_DIR,
    scan_log_tail=SCAN_LOG_TAIL,
    scan_log_ttl_seconds=SCAN_LOG_TTL_SECONDS,
))
run_scan = _NON_DAST_WORKER_HANDLER.run


def _runtime_scope_guard_applies(options: dict[str, Any]) -> bool:
    guard = (options or {}).get("runtime_scope_guard")
    return isinstance(guard, dict) and bool(guard.get("requires_runtime_destination_check"))


def _evaluate_runtime_destination_records(
    records: list[dict[str, Any]],
    options: dict[str, Any],
) -> dict[str, Any]:
    if not records:
        return evaluate_runtime_destination_scope((options or {}).get("runtime_scope_guard"), None)

    checks: list[dict[str, Any]] = []
    blocked_by: list[str] = []
    warnings: list[str] = []
    all_resolution_observations: list[dict[str, Any]] = []
    for record in records:
        resolved_ips = record.get("resolved_ips") if isinstance(record.get("resolved_ips"), list) else []
        resolved_host = str(record.get("resolved_host") or "").strip()
        if resolved_host and resolved_ips:
            observation = {"host": resolved_host, "ips": resolved_ips}
            if observation not in all_resolution_observations:
                all_resolution_observations.append(observation)
    for record in records:
        url = str(record.get("url") or "").strip()
        final_url = str(record.get("final_url") or url).strip()
        redirects = record.get("redirect_urls") if isinstance(record.get("redirect_urls"), list) else []
        if url and final_url and final_url != url and final_url not in redirects:
            redirects = [*redirects, final_url]
        check = evaluate_runtime_destination_scope(
            (options or {}).get("runtime_scope_guard"),
            url or final_url,
            redirect_urls=redirects or None,
            resolution_observations=all_resolution_observations,
        )
        check["label"] = record.get("label")
        check["source"] = record.get("source")
        check["url"] = url or final_url
        check["final_url"] = final_url or url
        checks.append(check)
        if check.get("status") == "blocked":
            for reason in check.get("blocked_by") or ():
                if reason not in blocked_by:
                    blocked_by.append(reason)
        for warning in check.get("warnings") or ():
            if warning not in warnings:
                warnings.append(warning)

    first = checks[0] if checks else {}
    return {
        "verdict": "blocked" if blocked_by else ("degraded" if warnings else "allowed"),
        "status": "blocked" if blocked_by else ("degraded" if warnings else "allowed"),
        "blocked_by": blocked_by,
        "warnings": warnings,
        "checks": checks,
        "destinations": records,
        "runtime_scope_guard_present": True,
        "scope_receipt_id": first.get("scope_receipt_id") or ((options or {}).get("runtime_scope_guard") or {}).get("scope_receipt_id"),
    }


def _apply_runtime_scope_guard_to_result(result: dict[str, Any], options: dict[str, Any]) -> dict[str, Any]:
    """Fail closed when a guarded scan cannot prove touched runtime destinations are in scope."""
    if not isinstance(result, dict) or result.get("error") or not _runtime_scope_guard_applies(options):
        return result
    check = _evaluate_runtime_destination_records(_runtime_destination_records(result, options), options)
    metadata = result.get("scan_metadata") if isinstance(result.get("scan_metadata"), dict) else {}
    metadata["runtime_scope_check"] = check
    record_runtime_dns_revalidation(metadata, options)
    result["scan_metadata"] = metadata
    if check.get("status") == "allowed":
        return result
    if check.get("status") == "degraded":
        metadata["runtime_scope_degraded"] = True
        metadata["runtime_scope_degraded_reason"] = ",".join(
            str(item) for item in check.get("warnings") or [] if str(item).strip()
        ) or "runtime_scope_degraded"
        return result

    blocked_by = check.get("blocked_by") if isinstance(check.get("blocked_by"), list) else []
    reason = ",".join(str(item) for item in blocked_by if str(item).strip()) or "runtime_scope_blocked"
    metadata["status"] = "failed"
    metadata["runtime_scope_blocked"] = True
    metadata["runtime_scope_block_reason"] = reason
    result["error"] = f"Runtime destination failed scope re-check: {reason}"
    result["findings"] = []
    if not isinstance(result.get("result"), dict):
        result["result"] = {}
    result["result"]["score"] = None
    result["result"]["grade"] = None
    return result


def _optional_uuid(value: Any) -> uuid.UUID | None:
    if not value:
        return None
    try:
        return uuid.UUID(str(value))
    except (TypeError, ValueError):
        return None


async def _record_runtime_scope_command_result(
    conn,
    *,
    scan_id: str | None,
    campaign_id: str | None,
    target: str | None,
    options: dict[str, Any],
    runtime_scope_check: dict[str, Any],
) -> str | None:
    status = "degraded" if runtime_scope_check.get("status") == "degraded" else "blocked"
    reasons = runtime_scope_check.get("warnings") if status == "degraded" else runtime_scope_check.get("blocked_by")
    reasons = reasons if isinstance(reasons, list) else []
    default_reason = "runtime_scope_degraded" if status == "degraded" else "runtime_scope_blocked"
    reason = ",".join(str(item) for item in reasons if str(item).strip()) or default_reason
    try:
        row = await conn.fetchrow(
            """
            INSERT INTO command_results (
                command, status, dry_run, risk_tier, operation_plan_id,
                scope_receipt_id, approval_receipt_id, campaign_id, scan_id,
                finding_ids, hypothesis_ids, evidence_object_ids, tool_receipt_ids,
                blocked_by, next_action, operator_message, result_json, created_by
            ) VALUES (
                $1,$2,$3,$4,$5,
                $6,$7,$8,$9,
                $10::jsonb,$11::jsonb,$12::jsonb,$13::jsonb,
                $14::jsonb,$15,$16,$17::jsonb,$18
            )
            RETURNING id
            """,
            "scan.runtime_scope_check",
            status,
            False,
            str((options or {}).get("risk_tier") or "active"),
            _optional_uuid((options or {}).get("operation_plan_id")),
            (options or {}).get("scope_receipt_id"),
            _optional_uuid((options or {}).get("approval_receipt_id")),
            _optional_uuid(campaign_id or (options or {}).get("campaign_id")),
            _optional_uuid(scan_id),
            json.dumps([]),
            json.dumps([]),
            json.dumps([]),
            json.dumps([]),
            json.dumps(reasons or [default_reason]),
            f"/scans/{scan_id}" if scan_id else None,
            (
                f"Degraded scan at runtime: destination DNS evidence was incomplete ({reason})"
                if status == "degraded"
                else f"Blocked scan at runtime: actual destination failed scope re-check ({reason})"
            ),
            json.dumps({
                "target": target,
                "runtime_scope_check": runtime_scope_check,
            }),
            "worker",
        )
        return str(row["id"]) if row and row.get("id") else None
    except Exception as exc:
        print(f"[worker] runtime scope command_result insert failed: {exc}", flush=True)
        return None


async def _record_runtime_scope_block_command_result(conn, **kwargs) -> str | None:
    """Backward-compatible wrapper for callers/tests using the phase-1 name."""
    return await _record_runtime_scope_command_result(conn, **kwargs)


def _failure_result_for_scan_error(result: dict[str, Any], error: Any, diag: Any) -> dict[str, Any]:
    if result.get("schema_version") == "canonical-scan-report/v2":
        # Keep the failed run's receipts, coverage and budget evidence. Reducing
        # an unreachable canonical report to an error string hides its cause.
        failure = copy.deepcopy(result)
        failure["error"] = error
        return failure
    metadata = result.get("scan_metadata") if isinstance(result.get("scan_metadata"), dict) else {}
    metadata.setdefault("status", "failed")
    if diag is not None:
        metadata["failure_diagnostics"] = diag
    return {
        "error": error,
        "failure_diagnostics": diag,
        "tool_receipt_ids": result.get("tool_receipt_ids", []),
        "scan_metadata": metadata,
    }


def _unexpected_scan_exception_result(target: str, exc: Exception) -> dict[str, Any]:
    """Turn an unhandled scanner exception into a durable terminal failure.

    Letting the exception escape leaves the already-claimed scan in ``running``;
    a redelivered queue message then refuses the running row and acknowledges it.
    Preserve bounded diagnostics so the ordinary failure-finalization path can
    mark both PostgreSQL and Redis terminal instead.
    """
    error_type = type(exc).__name__
    message = str(exc).replace("\x00", "")[:1000]
    error = f"{error_type}: {message}" if message else error_type
    return {
        "target": target,
        "error": error,
        "result": {"score": None, "grade": None},
        "findings": [],
        "failure_diagnostics": {
            "failure_type": "unhandled_scan_exception",
            "exception_type": error_type,
        },
    }


_QUEUE_HANDOFF_CONFIRMATION_KEY = "queue_handoff_confirmed"
QUEUE_HANDOFF_CONFIRM_RECHECKS = 5
QUEUE_HANDOFF_CONFIRM_RECHECK_SECONDS = 0.1


def _queue_handoff_confirmation_marker(row: Any) -> bool | None:
    raw_options = _row_get(row, "options")
    options = parse_json_field(raw_options) if raw_options is not None else {}
    if not isinstance(options, dict) or _QUEUE_HANDOFF_CONFIRMATION_KEY not in options:
        return None
    return options.get(_QUEUE_HANDOFF_CONFIRMATION_KEY) is True


async def _confirmed_scan_handoff_status(scan_id: str) -> str:
    """Wait briefly for a two-phase queue handoff, then fail it closed.

    Legacy scans have no marker and remain claimable. Two-phase enqueue paths persist
    ``false`` before enqueue and flip it to ``true`` only after Redis acknowledges.
    """
    scan_uuid = uuid.UUID(str(scan_id))
    row = None
    for attempt in range(QUEUE_HANDOFF_CONFIRM_RECHECKS + 1):
        async with db_pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT status, options, campaign_id FROM scans WHERE id=$1",
                scan_uuid,
            )
        if not row:
            return "missing"
        status = str(_row_get(row, "status") or "missing")
        marker = _queue_handoff_confirmation_marker(row)
        if marker is not False or status not in {"pending", "queued"}:
            return status
        if attempt < QUEUE_HANDOFF_CONFIRM_RECHECKS:
            await asyncio.sleep(QUEUE_HANDOFF_CONFIRM_RECHECK_SECONDS)

    async with db_pool.acquire() as conn:
        failed = await conn.fetchrow(
            """
            UPDATE scans
            SET status='failed', progress=100, current_phase='queue_failed',
                error_message='Queue handoff confirmation was not persisted before the worker deadline; active work was not started.',
                completed_at=NOW()
            WHERE id=$1 AND status IN ('pending','queued')
              AND options->>'queue_handoff_confirmed'='false'
            RETURNING status, campaign_id
            """,
            scan_uuid,
        )
        if failed:
            campaign_id = _row_get(failed, "campaign_id")
            if campaign_id:
                await conn.execute(
                    """
                    UPDATE scan_campaigns campaign
                    SET status='failed', completed_at=COALESCE(completed_at, NOW()), updated_at=NOW()
                    WHERE campaign.id=$1 AND campaign.status='active'
                      AND EXISTS (
                          SELECT 1 FROM scans owner
                          WHERE owner.id=$2 AND owner.campaign_id=campaign.id
                            AND owner.status='failed'
                      )
                      AND NOT EXISTS (
                          SELECT 1 FROM scans other
                          WHERE other.campaign_id=campaign.id AND other.id<>$2
                      )
                    """,
                    campaign_id,
                    scan_uuid,
                )
            return "failed"
        latest = await conn.fetchval("SELECT status FROM scans WHERE id=$1", scan_uuid)
        return str(latest or "missing")


async def _load_broker_result(job_data: dict[str, Any], scan_id: str) -> dict[str, Any]:
    """Claim an immutable HTTPS-broker result for normal control-plane ingestion."""
    try:
        result_id = uuid.UUID(str(job_data.get("_broker_result_id") or ""))
        lease_id = uuid.UUID(str(job_data.get("_broker_lease_id") or ""))
        expected_scan_id = uuid.UUID(str(scan_id))
    except ValueError as exc:
        raise RuntimeError("invalid broker result identity") from exc
    async with db_pool.acquire() as conn:
        async with conn.transaction():
            row = await conn.fetchrow(
                """
                SELECT r.result, r.result_sha256, l.scan_id, l.status
                FROM broker_job_results r
                JOIN broker_job_leases l ON l.id = r.lease_id
                WHERE r.id=$1 AND l.id=$2
                FOR UPDATE OF l
                """,
                result_id,
                lease_id,
            )
            if not row or row["scan_id"] != expected_scan_id:
                raise RuntimeError("broker result is not bound to this scan")
            if str(row["status"]) not in {"submitted", "ingesting", "completed", "failed"}:
                raise RuntimeError(f"broker result lease is {row['status']}")
            raw_result = row["result"]
            result = json.loads(raw_result) if isinstance(raw_result, str) else dict(raw_result or {})
            encoded = json.dumps(result, sort_keys=True, separators=(",", ":")).encode("utf-8")
            if hashlib.sha256(encoded).hexdigest() != str(row["result_sha256"]):
                raise RuntimeError("broker result hash verification failed")
            await conn.execute(
                "UPDATE broker_job_leases SET status='ingesting' WHERE id=$1 AND status='submitted'",
                lease_id,
            )
    return result


async def _finish_broker_result_ingest(job_data: dict[str, Any]) -> None:
    raw_lease_id = str(job_data.get("_broker_lease_id") or "").strip()
    raw_result_id = str(job_data.get("_broker_result_id") or "").strip()
    if not raw_lease_id or not raw_result_id:
        return
    try:
        lease_id = uuid.UUID(raw_lease_id)
        result_id = uuid.UUID(raw_result_id)
    except ValueError:
        return
    async with db_pool.acquire() as conn:
        scan_status = await conn.fetchval(
            "SELECT status FROM scans WHERE id=(SELECT scan_id FROM broker_job_leases WHERE id=$1)",
            lease_id,
        )
        terminal = "failed" if str(scan_status) == "failed" else "cancelled" if str(scan_status) == "cancelled" else "completed"
        await conn.execute(
            """
            UPDATE broker_job_leases
            SET status=$2, completed_at=NOW()
            WHERE id=$1 AND status IN ('submitted','ingesting')
            """,
            lease_id,
            terminal,
        )
        await conn.execute(
            "UPDATE broker_job_results SET ingested_at=NOW() WHERE id=$1",
            result_id,
        )


def _device_score_with_web_findings(result: dict[str, Any]) -> None:
    findings = result.get("findings") if isinstance(result.get("findings"), list) else []
    posture = result.get("device_posture") if isinstance(result.get("device_posture"), dict) else {}
    reachability = posture.get("reachability") if isinstance(posture.get("reachability"), dict) else {}
    completeness = posture.get("completeness") if isinstance(posture.get("completeness"), dict) else {}
    children = posture.get("web_dast_children") if isinstance(posture.get("web_dast_children"), dict) else {}
    # Older stored results predate the reachability receipt. Preserve their
    # existing post-processing semantics, but fail closed whenever a current
    # scan explicitly records that online status was not proven.
    if reachability and reachability.get("status") != "online":
        result.setdefault("result", {})["score"] = None
        result["result"]["grade"] = None
        decision = posture.get("decision") if isinstance(posture.get("decision"), dict) else {}
        decision["decision"] = "needs_review"
        decision["rationale"] = str(
            reachability.get("reason")
            or "Device reachability was not positively confirmed; no posture score was issued."
        )
        posture["decision"] = decision
        result["device_posture"] = posture
        return
    weights = {"critical": 30, "high": 18, "medium": 8, "low": 3, "info": 0}
    score = max(0, 100 - sum(weights.get(str(item.get("severity") or "info").lower(), 0) for item in findings if isinstance(item, dict)))
    execution_incomplete = not bool(completeness.get("execution_complete", completeness.get("complete", False)))
    incomplete = (
        not bool(completeness.get("complete", False))
        or bool(completeness.get("web_probe_truncated", False))
        or int(children.get("failed") or 0) > 0
        or int(children.get("truncated") or 0) > 0
    )
    if execution_incomplete:
        score = min(score, 69)
    # Device posture keeps its product-specific severity weights, but letters still come
    # from the shared band table.
    grade = scan_scoring.grade_for(score)
    result.setdefault("result", {})["score"] = score
    result["result"]["grade"] = grade
    blocking = []
    review = []
    for item in findings:
        if not isinstance(item, dict):
            continue
        evidence = item.get("evidence") if isinstance(item.get("evidence"), dict) else {}
        disposition = str(evidence.get("disposition") or "").lower()
        severity = str(item.get("severity") or "info").lower()
        if device_finding_blocks(item):
            blocking.append(item)
        elif severity != "info" or disposition == "review":
            review.append(item)
    decision = posture.get("decision") if isinstance(posture.get("decision"), dict) else {}
    if blocking:
        decision["decision"] = "block"
        decision["rationale"] = f"{len(blocking)} blocking connected-device finding(s) require remediation."
    elif incomplete:
        decision["decision"] = "needs_review"
        decision["rationale"] = "One or more required device or web-origin checks were incomplete."
    elif review:
        decision["decision"] = "needs_review"
        decision["rationale"] = f"{len(review)} confirmed connected-device finding(s) require review."
    else:
        decision["decision"] = "allow"
        decision["rationale"] = "Device services and discovered web origins conform to policy."
    posture["decision"] = decision
    result["device_posture"] = posture


async def run_device_web_children(
    *,
    parent_scan_id: str,
    device_target_id: str,
    parent_job_id: str,
    parent_options: dict[str, Any],
    result: dict[str, Any],
) -> dict[str, Any]:
    """Run bounded device-owned web and imported-request checks without creating Web targets."""
    posture = result.get("device_posture") if isinstance(result.get("device_posture"), dict) else {}
    origins = posture.get("web_origins") if isinstance(posture.get("web_origins"), list) else []
    limit = max(0, min(int(parent_options.get("max_web_origins") or 0), 32))
    enabled = bool(parent_options.get("include_web_dast")) and limit > 0
    selected = [origin for origin in origins if isinstance(origin, dict) and origin.get("origin")][:limit] if enabled else []
    request_collections = [
        dict(item) for item in parent_options.get("_resolved_device_request_collections", [])
        if isinstance(item, dict)
    ][:8]
    child_summary = {
        "enabled": enabled,
        "requested": len(selected),
        "completed": 0,
        "failed": 0,
        "truncated": max(0, len(origins) - len(selected)) if enabled else 0,
        "scan_type": str(parent_options.get("web_scan_type") or "standard"),
        "children": [],
    }
    if not selected:
        posture["web_dast_children"] = child_summary
        posture["imported_request_assessment"] = {
            "collections": [
                {
                    "collection_id": str(item.get("collection_id") or ""),
                    "name": str(item.get("name") or "Imported requests"),
                    "document_sha256": str(item.get("document_sha256") or ""),
                }
                for item in request_collections
            ],
            "executed": 0,
            "skipped": 0,
            "findings_count": 0,
            "reason": "no_discovered_web_origin" if request_collections else None,
            "allow_state_changing_requests": bool(parent_options.get("allow_state_changing_requests")),
            "allow_untrusted_tls_credentials": bool(parent_options.get("allow_untrusted_tls_credentials")),
        }
        result["device_posture"] = posture
        _device_score_with_web_findings(result)
        return result

    web_scan_type = str(parent_options.get("web_scan_type") or "standard").lower()
    if web_scan_type not in {"quick", "standard", "deep"}:
        web_scan_type = "standard"
    await update_scan_progress(parent_scan_id, "device_web_dast", 92, job_id=parent_job_id)
    _append_device_activity(
        parent_scan_id,
        kind="web",
        phase="device_web_dast",
        progress=92,
        message=f"Testing {len(selected)} discovered web interface(s)",
        details={"web_origins": len(selected), "collection_count": len(request_collections)},
    )
    merged_findings = result.get("findings") if isinstance(result.get("findings"), list) else []
    web_credentials = [
        dict(item) for item in parent_options.get("_resolved_device_credentials", [])
        if isinstance(item, dict) and item.get("role") == "web"
    ]

    for index, origin_info in enumerate(selected, start=1):
        if action_interrupted() or _scan_cancel_requested(parent_scan_id):
            child_summary["cancelled"] = True
            child_summary["truncated"] += len(selected) - index + 1
            break
        origin = str(origin_info["origin"])
        _append_device_activity(
            parent_scan_id,
            kind="web_origin",
            phase="device_web_dast",
            progress=min(98, 92 + int((index - 1) / max(1, len(selected)) * 6)),
            message="Running bounded web and imported-request checks",
            details={"origin": origin},
        )
        origin_port = int(origin_info.get("port") or urllib.parse.urlsplit(origin).port or 0)
        web_credential = next((
            item for item in web_credentials
            if item.get("port") is None or int(item.get("port")) == origin_port
        ), None)
        child_scan_id, child_job_id = str(uuid.uuid4()), str(uuid.uuid4())
        child_options = {
            "scan_type": web_scan_type,
            "run_kind": "device_web_dast",
            "active": False,
            "xss": False,
            "sqli": False,
            "subfinder": False,
            "enhanced_dns": False,
            "device_parent_scan_id": parent_scan_id,
            "device_target_id": device_target_id,
            "device_origin": origin_info,
            "device_credential_profile_ref": (
                {
                    "profile_id": str(web_credential.get("profile_id") or ""),
                    "auth_kind": str(web_credential.get("auth_kind") or ""),
                }
                if web_credential else None
            ),
            "device_request_collection_refs": [
                {
                    "collection_id": str(item.get("collection_id") or ""),
                    "name": str(item.get("name") or "Imported requests"),
                    "document_sha256": str(item.get("document_sha256") or ""),
                }
                for item in request_collections
            ],
            "allow_state_changing_requests": bool(parent_options.get("allow_state_changing_requests")),
            "request_budget_mode": "enforce",
            "custom_budget": {
                "max_duration_minutes": 20 if web_scan_type == "deep" else 10,
                "max_urls": 250,
                # Deep child scans may replay up to 2000 imported requests
                # (IMPORTED_REQUEST_LIMITS["deep"]); the budget must not silently
                # cap the scanner-side limit below it.
                "request_max": 3000 if web_scan_type == "deep" else 750,
                "active_max_endpoints": 0,
            },
        }
        for guard_key in (
            "runtime_scope_guard",
            "scope_receipt_id",
            "approval_receipt_id",
            "risk_tier",
            "operation_plan_id",
        ):
            if parent_options.get(guard_key) is not None:
                child_options[guard_key] = copy.deepcopy(parent_options[guard_key])
        async with db_pool.acquire() as conn:
            await conn.execute(
                """
                INSERT INTO scans (
                    id, target_id, ai_target_id, device_target_id, target_url, job_id,
                    status, started_at, options, scan_type, run_kind, subject_ref,
                    parent_scan_id, scan_role, progress, current_phase
                ) VALUES ($1,NULL,NULL,$2,$3,$4,'running',NOW(),$5,$6,'device_web_dast',$7,$8,'device_web_origin',5,'starting')
                """,
                uuid.UUID(child_scan_id), uuid.UUID(device_target_id), origin, child_job_id,
                json.dumps(child_options), web_scan_type,
                f"device_target:{device_target_id}:web_origin:{hashlib.sha256(origin.encode()).hexdigest()[:20]}",
                uuid.UUID(parent_scan_id),
            )
        child_job_key = f"job:{child_job_id}"
        child_heartbeat_stop = threading.Event()
        get_redis().hset(child_job_key, mapping={
            "status": "running",
            "scan_id": child_scan_id,
            "target": origin,
            "started_at": utc_now_iso(),
            "heartbeat": utc_now_iso(),
        })
        child_heartbeat_thread = threading.Thread(
            target=send_heartbeats,
            args=(child_job_id, child_heartbeat_stop),
            daemon=True,
        )
        child_heartbeat_thread.start()
        started = utc_now()
        try:
            child_result = await run_pinned_device_web_scan(
                origin_info,
                profile=web_scan_type,
                credential=web_credential,
                request_collections=request_collections,
                allow_state_changing_requests=bool(parent_options.get("allow_state_changing_requests")),
                allow_untrusted_tls_credentials=bool(parent_options.get("allow_untrusted_tls_credentials")),
                default_origin=index == 1,
                cancel_check=lambda: asyncio.to_thread(lambda: action_interrupted() or _scan_cancel_requested(parent_scan_id)),
                request_budget=int(child_options["custom_budget"]["request_max"]),
            )
            child_result = _apply_runtime_scope_guard_to_result(child_result, child_options)
            child_error = child_result.get("error") if isinstance(child_result, dict) else "invalid child result"
        except Exception as exc:
            child_result = _unexpected_scan_exception_result(origin, exc)
            child_error = str(child_result.get("error") or exc)
        finally:
            child_heartbeat_stop.set()
            child_heartbeat_thread.join(timeout=2)
        completed = utc_now()
        duration = int((completed - started).total_seconds())
        child_findings = child_result.get("findings") if isinstance(child_result.get("findings"), list) else []
        child_http = child_result.get("http") if isinstance(child_result.get("http"), dict) else {}
        child_runtime_destination = {
            "label": f"device_web_child_{index}",
            "url": str(child_http.get("request_url") or origin),
            "final_url": str(child_http.get("final_url") or origin),
            "redirect_chain": list(child_http.get("redirect_chain") or []),
            "remote_ip": child_http.get("remote_ip") or origin_info.get("connect_address"),
            "resolved_host": urllib.parse.urlsplit(origin).hostname,
            "source": "device_web_dast",
        }
        child_score = (child_result.get("result") or {}).get("score") if isinstance(child_result.get("result"), dict) else None
        child_grade = (child_result.get("result") or {}).get("grade") if isinstance(child_result.get("result"), dict) else None
        # The child's stored result is written before its artifact: scrub it first.
        await scrub_report_secrets(db_pool, scan_id=child_scan_id, result=child_result)
        async with db_pool.acquire() as conn:
            child_updated = await conn.fetchval(
                """UPDATE scans SET status=$1, result=$2, score=$3, grade=$4,
                       findings_count=$5, error_message=$6, completed_at=$7,
                       duration_seconds=$8, progress=100, current_phase=$1
                   WHERE id=$9 AND status NOT IN ('cancelled','failed')
                   RETURNING id""",
                "failed" if child_error else "completed", json.dumps(child_result), child_score,
                child_grade, len(child_findings), str(child_error)[:2000] if child_error else None,
                completed, duration, uuid.UUID(child_scan_id),
            )
        if not child_updated:
            child_error = "Cancelled by user"
            child_findings = []
            child_score = None
            child_grade = None
        await persist_result_artifact(child_result, child_job_id, child_scan_id)
        child_entry = {
            "scan_id": child_scan_id,
            "origin": origin,
            "status": "cancelled" if not child_updated else "failed" if child_error else "completed",
            "score": child_score,
            "grade": child_grade,
            "findings_count": len(child_findings),
            "error": str(child_error)[:500] if child_error else None,
            "credential_profile_id": str(web_credential.get("profile_id") or "") if web_credential else None,
            "credentials_attempted": bool((child_result.get("device_web") or {}).get("credentials_attempted")),
            "authenticated": bool((child_result.get("device_web") or {}).get("authentication_succeeded")),
            "tls_assessment": {
                key: value
                for key, value in (((child_result.get("device_web") or {}).get("tls_assessment") or {}).items())
                if key in {"trusted", "verification_error", "verification_code", "protocol", "cipher"}
            },
            "imported_requests": {
                key: value
                for key, value in (((child_result.get("device_web") or {}).get("imported_requests") or {}).items())
                if key in {"executed", "skipped", "skipped_actionable", "routed_elsewhere", "findings_count", "cancelled", "profile", "request_limit"}
            },
            "runtime_destination": child_runtime_destination,
        }
        child_summary["children"].append(child_entry)
        get_redis().hset(child_job_key, mapping={
            "status": child_entry["status"],
            "progress": "100",
            "current_phase": child_entry["status"],
            "completed_at": completed.isoformat(),
        })
        get_redis().expire(child_job_key, 86400)
        if not child_updated:
            child_summary["cancelled"] = True
            child_summary["truncated"] += len(selected) - index
            break
        if child_error:
            child_summary["failed"] += 1
            _append_device_activity(
                parent_scan_id,
                kind="warning",
                phase="device_web_dast",
                message="A discovered web interface check failed",
                details={"origin": origin, "status": child_entry["status"], "error_type": child_entry.get("error")},
            )
        else:
            child_summary["completed"] += 1
            imported_activity = child_entry.get("imported_requests") or {}
            _append_device_activity(
                parent_scan_id,
                kind="web_result",
                phase="device_web_dast",
                message="Completed web and API checks for a discovered interface",
                details={
                    "origin": origin,
                    "status": child_entry["status"],
                    "executed_requests": int(imported_activity.get("executed") or 0),
                    "skipped_requests": int(imported_activity.get("skipped") or 0),
                    "findings_count": len(child_findings),
                },
            )
            for finding in child_findings:
                if not isinstance(finding, dict):
                    continue
                merged = dict(finding)
                original_fingerprint = str(merged.get("fingerprint") or generate_finding_fingerprint(merged))
                merged["fingerprint"] = hashlib.sha256(f"device-web|{origin}|{original_fingerprint}".encode()).hexdigest()
                merged["source"] = "device"
                merged["tool"] = str(merged.get("tool") or "web_dast")
                evidence = merged.get("evidence") if isinstance(merged.get("evidence"), dict) else {"original": merged.get("evidence")}
                evidence["device_web_dast"] = {
                    "parent_scan_id": parent_scan_id,
                    "child_scan_id": child_scan_id,
                    "origin": origin,
                    "connect_address": origin_info.get("connect_address"),
                    "host_header": origin_info.get("host_header"),
                    "sni": origin_info.get("sni"),
                }
                merged["evidence"] = evidence
                merged_findings.append(merged)
        await update_scan_progress(
            parent_scan_id,
            "device_web_dast",
            min(98, 92 + int(index / max(1, len(selected)) * 6)),
            job_id=parent_job_id,
        )

    result["findings"] = merged_findings
    posture["runtime_destinations"] = [
        item for item in posture.get("runtime_destinations") or []
        if isinstance(item, dict)
    ] + [
        child.get("runtime_destination")
        for child in child_summary.get("children") or []
        if isinstance(child, dict) and isinstance(child.get("runtime_destination"), dict)
    ]
    posture["web_dast_children"] = child_summary
    posture["imported_request_assessment"] = {
        "collections": [
            {
                "collection_id": str(item.get("collection_id") or ""),
                "name": str(item.get("name") or "Imported requests"),
                "document_sha256": str(item.get("document_sha256") or ""),
            }
            for item in request_collections
        ],
        "executed": sum(int((child.get("imported_requests") or {}).get("executed") or 0) for child in child_summary.get("children") or []),
        "skipped": sum(int((child.get("imported_requests") or {}).get("skipped_actionable") or 0) for child in child_summary.get("children") or []),
        "routed_elsewhere": sum(int((child.get("imported_requests") or {}).get("routed_elsewhere") or 0) for child in child_summary.get("children") or []),
        "findings_count": sum(int((child.get("imported_requests") or {}).get("findings_count") or 0) for child in child_summary.get("children") or []),
        "allow_state_changing_requests": bool(parent_options.get("allow_state_changing_requests")),
    }
    metadata = result.setdefault("scan_metadata", {})
    metadata["credentials_attempted"] = bool(metadata.get("credentials_attempted")) or any(
        bool(child.get("credentials_attempted"))
        for child in child_summary.get("children") or []
        if isinstance(child, dict)
    )
    if parent_options.get("allow_state_changing_requests"):
        metadata["active_testing"] = True
        metadata["state_changing_requests_authorized"] = True
    result["device_posture"] = posture
    _device_score_with_web_findings(result)
    return result


def _scan_replay_receipt_reference(receipt: Mapping[str, Any]) -> dict[str, Any]:
    """Keep Scan results bounded while the complete receipt remains durable."""
    return {
        "receipt_id": receipt.get("receipt_id"),
        "receipt_hash": receipt.get("receipt_hash"),
        "status": receipt.get("status"),
        "partial": bool(receipt.get("partial")),
        "timed_out": bool(receipt.get("timed_out")),
        "input_digest": receipt.get("input_digest"),
        "budget_reservation_id": receipt.get("budget_reservation_id"),
        "budget_reservation_state": receipt.get("budget_reservation_state"),
        "budget_reserved": dict(receipt.get("budget_reserved") or {}),
        "budget_consumed": dict(receipt.get("budget_consumed") or {}),
        "observation_count": len(receipt.get("observations") or []),
        "errors": list(receipt.get("errors") or [])[:50],
    }


async def _load_scan_continuation_request_manifests(
    *,
    scan_id: str,
    target_binding_digest: str,
    options: Mapping[str, Any],
) -> tuple[ScanWorkManifest, ...]:
    return await load_continuation_request_manifests(
        db_pool=db_pool,
        scan_id=scan_id,
        target_binding_digest=target_binding_digest,
        options=options,
        on_missing=lambda: record_operational_event(get_redis(), "manifest_download_failure"),
        manifest_store_factory=lambda: PostgresScanManifestStore(),
    )


def _local_continuation_runtime(dispatcher: Any, execution_plan: Any) -> ContinuationRuntime:
    return ContinuationRuntime(
        db_pool=db_pool, dispatcher=dispatcher, execution_plan=execution_plan,
        load_request_manifests=_load_scan_continuation_request_manifests,
        record_event=lambda name: record_operational_event(get_redis(), name),
        manifest_store_factory=lambda: PostgresScanManifestStore(),
        action_store_factory=lambda: PostgresScanActionStore(),
    )


async def _materialize_local_scan_continuation(
    *,
    parent_plan: ScanActionPlan,
    allocation: ScanContinuationAllocation,
    parent_results: Mapping[str, CapabilityResultReference],
    dispatcher: DatabaseNeutralScanActionDispatcher,
    execution_plan: Any,
    revision_number: int = 1,
    include_finalizer: bool = True,
    finalize_only: bool = False,
) -> tuple[ScanActionPlan, ScanPlanRevision] | None:
    """Compile and persist one continuation revision (see scan.continuation_rounds)."""
    return await materialize_local_scan_continuation(
        _local_continuation_runtime(dispatcher, execution_plan),
        parent_plan=parent_plan,
        allocation=allocation,
        parent_results=parent_results,
        revision_number=revision_number,
        include_finalizer=include_finalizer,
        finalize_only=finalize_only,
    )


async def _execute_reserved_deterministic_scan(
    target: str,
    options: Mapping[str, Any],
    *,
    scan_id: str,
    job_id: str,
    runtime_request_grant: int | None = None,
) -> dict[str, Any]:
    """Execute the persisted immutable Scan action graph on the local backend."""
    normalized, admission = prepare_worker_dispatch(options)
    if not admission.canonical or admission.plan is None:
        raise ScanCapabilityContractError(
            "digest-less deterministic Scan execution has been removed; "
            "submit a canonical scan-job/v2"
        )
    action_store = PostgresScanActionStore()
    async with db_pool.acquire() as conn:
        plan = await action_store.load_plan(conn, scan_id=scan_id)
        plan_revision = await action_store.load_plan_revision(
            conn, scan_id=scan_id,
        )
    if plan is None:
        raise ScanCapabilityContractError(
            "canonical Scan has no persisted immutable action plan"
        )
    execution = build_native_scan_execution(admission.plan, normalized)
    if (
        plan.execution_plan_digest != execution.execution_plan.digest
        or plan.target_binding_digest != execution.target_binding.digest
    ):
        raise ScanCapabilityContractError(
            "persisted Scan action plan conflicts with runtime authority"
        )
    worker_id = _worker_runtime_identity() or f"worker:{job_id[:8]}"
    backend = PostgresScanExecutionBackend(
        pool=db_pool,
        plan=plan,
        worker_id=worker_id,
        backend_name="local",
        aggregate_owner_id=(
            str(normalized.get("_v2_worker_authority", {}).get("parent_scan_id") or "")
            or None
        ),
    )

    async def load_private_replay_plan(
        action: ScanAction, runtime_options: Mapping[str, Any],
    ) -> Any | None:
        raw_reference = action.capability_args.get("request_manifest_ref")
        if not isinstance(raw_reference, Mapping):
            raise ScanCapabilityContractError(
                f"Scan action {action.action_id} has no request manifest"
            )
        try:
            reference = ScanWorkManifestReference.from_dict(raw_reference)
        except ScanWorkManifestError as exc:
            raise ScanCapabilityContractError(
                f"Scan action {action.action_id} has an invalid request manifest"
            ) from exc
        if reference.kind is not ScanWorkManifestKind.REQUEST:
            raise ScanCapabilityContractError(
                f"Scan action {action.action_id} has the wrong request manifest kind"
            )
        manifest = await backend.load_work_manifest(action.action_id, reference)
        loaded: dict[str, Any] = {}
        summary = await _execute_scan_request_collections(
            runtime_options,
            scan_id,
            job_id=job_id,
            runtime_request_grant=runtime_request_grant,
            trusted_primary_headers=resolve_scan_http_principal(
                runtime_options, lane="primary",
                capability_name=action.capability_name,
            ).headers(),
            canonical_action=action,
            canonical_request_manifest=manifest,
            private_replay_plan_holder=loaded,
            restore_only=True,
        )
        if summary.get("status") not in {"success", "restored"}:
            return None
        return loaded.get(action.action_id)

    from authenticated_assurance.scan_health import build_scan_health_adapter
    dispatcher = DatabaseNeutralScanActionDispatcher(
        target_url=target,
        options=normalized,
        target=execution.target_binding,
        policy=admission.plan.policy,
        scan_id=scan_id,
        job_id=job_id,
        worker_id=worker_id,
        plan=plan,
        plan_revision=plan_revision,
        backend=backend,
        process_runner=_execute_agent_scanner_process,
        cancelled=lambda: _scan_cancel_requested(scan_id),
        private_replay_plan_loader=load_private_replay_plan,
        browser_login_adapter_factory=lambda action, dispatcher: build_scan_browser_login_adapter(db_pool, action=action, dispatcher=dispatcher),
        authentication_health_adapter_factory=lambda action, dispatcher: build_scan_health_adapter(db_pool, action=action, dispatcher=dispatcher),
    )
    # Every action re-checks the target's authorization before and while it runs, as Hunt
    # and broker actions do; one guard spans every continuation round of this Scan.
    authority = ScanAuthorityGuard.for_scan(db_pool, target_binding=execution.target_binding,
        policy=admission.plan.policy, record_event=lambda name: record_operational_event(get_redis(), name))
    # The Scan's own time limit, kept here rather than left to the stale-scan sweep: work
    # stops at the limit and the report keeps what was confirmed before it.
    deadline = await load_scan_deadline(
        db_pool, scan_id=scan_id, options=normalized,
        max_duration_seconds=admission.plan.budget.max_duration_seconds,
        own_max_duration_seconds=(
            ScanShardAuthority.from_payload(options["canonical_shard_authority"]).sub_budget.max_duration_seconds
            if options.get("canonical_shard_authority") is not None else None
        ),
    )
    def local_executor() -> ReceiptScanActionExecutor:
        return ReceiptScanActionExecutor(scan_id=scan_id, target_id=execution.target_binding.target_id,
            worker_id=worker_id, dispatcher=dispatcher, scope_receipt_id=execution.target_binding.scope_receipt_id,
            approval_receipt_id=admission.plan.policy.approval_receipt_id, authority=authority,
            credential_check=build_scan_credential_check(db_pool, options=normalized, target=execution.target_binding,
                scan_id=scan_id, session_check=dispatcher.authentication_health_status),
            user_cancelled=lambda: _scan_cancel_requested(scan_id), deadline=deadline,
            traffic_attribution=scan_traffic_attribution(options))

    async def cancelled_report() -> dict[str, Any]:
        async def load_allocation() -> Any:
            async with db_pool.acquire() as conn:
                return await action_store.load_continuation_allocation(conn, scan_id=scan_id)
        return await cancelled_scan_report(
            dispatcher, scan_id=scan_id, load_allocation=load_allocation,
            runtime=_local_continuation_runtime(dispatcher, execution.execution_plan))
    executor = local_executor()
    # The Scan budget's worker ceiling (one for force_single_worker and for every
    # shard) bounds how many ready actions run at once.
    wave_max_workers = scan_wave_worker_ceiling(
        options, budget_max_workers=admission.plan.budget.max_workers,
    )
    initial_has_finalizer = any(
        action.action_id == "finalize.report" for action in plan.actions
    )
    # Parallel waves until the target pushes back (a 429, a WAF ban, a pacing slowdown, a
    # service that stopped serving), then one action at a time per target lane for the rest
    # of this Scan: every continuation round shares this instance.
    # While the target holds the Scan off (a 429's Retry-After, a WAF ban) no action of it
    # starts; its running tools are paused by _execute_agent_scanner_process.
    target_hosts = target_friction.binding_hosts(execution.target_binding)
    target_lanes = TargetLanes(
        target_friction.scan_probe(target_hosts), hold=target_friction.scan_hold(target_hosts),
        time_limit=deadline,
    )
    orchestration = await ScanOrchestrator(
        backend=backend,
        executor=executor,
        max_workers=wave_max_workers,
        target_lanes=target_lanes,
        event_callback=_local_scan_action_activity_callback(
            plan=plan,
            scan_id=scan_id,
            job_id=job_id,
            progress_start=5,
            progress_end=95 if initial_has_finalizer else 40,
            backend=backend,
        ),
    ).run(plan)
    if not initial_has_finalizer:
        if any(
            result.status.value == "cancelled"
            for result in orchestration.action_results.values()
        ):
            return await cancelled_report()
        async with db_pool.acquire() as conn:
            continuation_allocation = (
                await action_store.load_continuation_allocation(
                    conn, scan_id=scan_id,
                )
            )
        if continuation_allocation is None:
            raise ScanCapabilityContractError(
                "active Scan has no upfront continuation allocation"
            )
        async def run_amended_plan(
            amended_plan: ScanActionPlan,
            amended_revision: ScanPlanRevision,
            *,
            progress_start: int,
            progress_end: int,
        ) -> Any:
            nonlocal backend
            backend = PostgresScanExecutionBackend(
                pool=db_pool,
                plan=amended_plan,
                worker_id=worker_id,
                backend_name="local",
                aggregate_owner_id=(
                    str(normalized.get("_v2_worker_authority", {}).get("parent_scan_id") or "")
                    or None
                ),
            )
            dispatcher.plan = amended_plan
            dispatcher.plan_revision = amended_revision
            dispatcher.backend = backend
            return await ScanOrchestrator(
                backend=backend,
                executor=local_executor(),
                max_workers=wave_max_workers,
                target_lanes=target_lanes,
                event_callback=_local_scan_action_activity_callback(
                    plan=amended_plan,
                    scan_id=scan_id,
                    job_id=job_id,
                    progress_start=progress_start,
                    progress_end=progress_end,
                    backend=backend,
                ),
            ).run(amended_plan)

        async def materialize_round(**kwargs: Any) -> tuple[ScanActionPlan, ScanPlanRevision] | None:
            if authority.withdrawn and not kwargs.get("finalize_only"):
                return None  # no further work rounds once authorization is withdrawn
            if deadline is not None and not kwargs.get("finalize_only") and deadline.reached():
                deadline.record_refused_round()  # reported as a time-limit stop
                return None  # nor once the Scan has reached its time limit
            return await _materialize_local_scan_continuation(
                allocation=continuation_allocation,
                dispatcher=dispatcher,
                execution_plan=execution.execution_plan,
                **kwargs,
            )

        try:
            plan, plan_revision, orchestration = await run_continuation_rounds(
                plan=plan,
                plan_revision=plan_revision,
                initial_results=orchestration.action_results,
                materialize=materialize_round,
                run_round=run_amended_plan,
            )
        except ScanContinuationError as exc:
            record_operational_event(get_redis(), "continuation_rejected")
            raise ScanCapabilityContractError(str(exc)) from exc
        except ValueError as exc:
            if str(exc) != "Cancelled by user":
                raise
            return await cancelled_report()
    final_result = orchestration.action_results.get("finalize.report")
    if final_result is not None and final_result.status.value == "cancelled":
        return await cancelled_report()
    if final_result is None or final_result.observation_manifest_ref is None:
        raise ScanCapabilityContractError(
            "canonical Scan finalization produced no report manifest"
        )
    report = await authority.annotate(await load_recorded_scan_report(
        db_pool, PostgresObservationManifestStore(), final_result, scan_id=scan_id,
        root_domains=execution.target_binding.allowed_root_domains,
        invalid_error=ScanCapabilityContractError,
    ), scan_id=scan_id)
    return deadline.annotate(report) if deadline is not None else report


def _attach_scan_network_summary(
    result: dict[str, Any], summary: Mapping[str, Any] | None,
) -> dict[str, Any]:
    if not isinstance(summary, Mapping):
        return result
    public_summary = dict(summary)
    result["network_discovery"] = public_summary
    metadata = result.setdefault("scan_metadata", {})
    if isinstance(metadata, dict):
        metadata["network_discovery"] = {
            "status": public_summary.get("status"),
            "observation_count": int(
                public_summary.get("observation_count") or 0
            ),
            "partial": bool(public_summary.get("partial")),
            "timed_out": bool(public_summary.get("timed_out")),
            "budget_consumed": dict(
                public_summary.get("budget_consumed") or {}
            ),
            "durable_budget_settled": bool(
                public_summary.get("durable_budget_settled")
            ),
        }
    status = str(public_summary.get("status") or "").strip().lower()
    if status in {"blocked", "failed", "partial"}:
        coverage = (
            dict(result.get("coverage") or {})
            if isinstance(result.get("coverage"), Mapping) else {}
        )
        if str(coverage.get("status") or "") not in {"failed", "cancelled"}:
            coverage["status"] = "partial"
        reasons = [str(item) for item in coverage.get("reasons") or []]
        reason = f"network_discovery_{status}"
        if reason not in reasons:
            reasons.append(reason)
        coverage["reasons"] = reasons
        result["coverage"] = coverage
    return result


def _attach_scan_subdomain_summary(
    result: dict[str, Any], summary: Mapping[str, Any] | None,
) -> dict[str, Any]:
    if not isinstance(summary, Mapping):
        return result
    public_summary = dict(summary)
    result["subdomain_discovery"] = public_summary
    metadata = result.setdefault("scan_metadata", {})
    if isinstance(metadata, dict):
        metadata["subdomain_discovery"] = {
            "status": public_summary.get("status"),
            "observation_count": int(
                public_summary.get("observation_count") or 0
            ),
            "partial": bool(public_summary.get("partial")),
            "timed_out": bool(public_summary.get("timed_out")),
            "budget_consumed": dict(
                public_summary.get("budget_consumed") or {}
            ),
            "durable_budget_settled": bool(
                public_summary.get("durable_budget_settled")
            ),
        }
    status = str(public_summary.get("status") or "").strip().lower()
    if status in {"blocked", "failed", "partial"}:
        coverage = (
            dict(result.get("coverage") or {})
            if isinstance(result.get("coverage"), Mapping) else {}
        )
        if str(coverage.get("status") or "") not in {"failed", "cancelled"}:
            coverage["status"] = "partial"
        reasons = [str(item) for item in coverage.get("reasons") or []]
        reason = f"subdomain_discovery_{status}"
        if reason not in reasons:
            reasons.append(reason)
        coverage["reasons"] = reasons
        result["coverage"] = coverage
    return result


def _empty_scan_request_collection_replay_summary() -> dict[str, Any]:
    return {
        "schema_version": "scan-request-collection-replay/v1",
        "attached_collections": 0,
        "executable_collections": 0,
        "discovery_only_collections": 0,
        "collections": [],
        "replayed": 0,
        "observation_count": 0,
        "status": "skipped",
        "cancelled": False,
        "observations": [],
        "budget_consumed": {},
        "partial": False,
        "secret_values_visible": False,
        "durable_budget_settled": True,
        "network_binding": "runtime_target_binding",
    }


async def _bind_scan_replay_primary_credential(
    conn: Any,
    *,
    plan: Any,
    target: TargetBinding,
    scan_id: str,
    options: Mapping[str, Any],
    capability_name: str,
    trusted_primary_headers: Mapping[str, str] | None = None,
) -> tuple[Any, dict[str, Any] | None]:
    """Independently resolve the Scan primary identity into one exact replay plan.

    A primary profile that does not allow this replay leaves the plan unbound, as with no profile."""
    primary = next((dict(item) for item in options.get("credential_profile_refs") or []
        if isinstance(item, Mapping) and str(item.get("scan_lane") or "") == "primary"), None)
    resolution_capability = primary and scan_replay_resolution_capability(
        primary.get("allowed_capabilities") or (), capability_name)
    if not resolution_capability:
        return plan, None
    try:
        expected_version = int(primary.get("profile_version") or 0)
        profile_id = str(uuid.UUID(str(primary.get("profile_id") or "")))
    except (TypeError, ValueError, AttributeError) as exc:
        raise ReplayExecutionError(
            "Scan replay credential reference is invalid"
        ) from exc
    if expected_version < 1:
        raise ReplayExecutionError("Scan replay credential version is invalid")
    action_name = str(options.get("credential_action_name") or "").strip()
    authority = await validate_worker_credential_authority(
        conn,
        owner_kind="scan",
        owner_id=scan_id,
        target=target,
        approval_receipt_id=options.get("approval_receipt_id"),
        scope_receipt_id=options.get("scope_receipt_id"),
        action_name=action_name,
    )
    async with WorkerCredentialResolver().resolve(
        conn,
        profile_id=profile_id,
        target=target,
        capability=resolution_capability,
        authority=authority,
    ) as resolved:
        if (
            resolved.profile.current_version != expected_version
            or resolved.profile.auth_kind != str(primary.get("auth_kind") or "")
            or resolved.profile.principal_slot
            != str(primary.get("principal_slot") or "")
            or not target_kinds_share_asset(resolved.profile.target_kind, target.target_kind)
        ):
            raise ReplayExecutionError(
                "Scan replay credential changed after admission"
            )
        try:
            headers = resolved.http_headers().as_dict()
        except CredentialResolutionError as exc:
            if (
                resolved.profile.auth_kind not in {
                    "form_login", "oauth_client_credentials", "oauth_password", "json_login",
                }
                or not trusted_primary_headers
            ):
                raise ReplayExecutionError(
                    "exact collection replay requires an established primary session"
                ) from exc
            headers = dict(trusted_primary_headers)
        bound = bind_replay_credential_headers(
            plan, headers, auth_kind=resolved.profile.auth_kind,
        )
        receipt_context = {
            "principal_profile_ref": resolved.profile.profile_id,
            "principal_profile_version": resolved.profile.current_version,
            "principal_slot": resolved.profile.principal_slot,
            "principal_binding_digest": hashlib.sha256(json.dumps({
                "schema_version": "request-replay-principal-binding/v1",
                "profile_id": resolved.profile.profile_id,
                "profile_version": resolved.profile.current_version,
                "principal_slot": resolved.profile.principal_slot,
                "auth_kind": resolved.profile.auth_kind,
                "target_binding_digest": target.digest,
            }, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
        }
    return bound, receipt_context


async def _execute_scan_request_collections(
    options: Mapping[str, Any], scan_id: str, *, job_id: str,
    runtime_request_grant: int | None = None,
    trusted_primary_headers: Mapping[str, str] | None = None,
    canonical_action: Any | None = None,
    canonical_request_manifest: ScanWorkManifest | None = None,
    private_request_holder: dict[str, Any] | None = None,
    private_replay_plan_holder: dict[str, Any] | None = None,
    restore_only: bool = False,
) -> dict[str, Any]:
    """Execute saved Scan selections through the canonical exact replay executor."""
    try:
        scan_uuid = uuid.UUID(str(scan_id))
    except (TypeError, ValueError, AttributeError) as exc:
        raise ScanCollectionReplayContractError("Scan replay owner ID is invalid") from exc

    async with db_pool.acquire() as conn:
        row = await conn.fetchrow(
            """SELECT s.id, s.target_id, s.target_url, s.status, s.options,
                      s.policy_json, s.budget_json, s.budget_used_json,
                      t.root_domain
               FROM scans s JOIN targets t ON t.id=s.target_id
               WHERE s.id=$1""",
            scan_uuid,
        )
    if not row:
        raise ScanCollectionReplayContractError("Scan replay owner is unavailable")
    persisted_options = _worker_json_object(row["options"])
    refs = [
        dict(item)
        for item in persisted_options.get("request_collections") or []
        if isinstance(item, Mapping)
    ]
    if canonical_action is not None:
        if str(canonical_action.capability_name) not in {
            "collections.replay_safe", "collections.replay_active",
        }:
            raise ScanCollectionReplayContractError(
                "canonical collection action has the wrong capability"
            )
        bound_ref = canonical_action.capability_args.get(
            "request_collection_ref"
        )
        if not isinstance(bound_ref, Mapping):
            raise ScanCollectionReplayContractError(
                "canonical collection action has no selection reference"
            )
        bound_selection_id = str(bound_ref.get("selection_id") or "")
        bound_selection_digest = str(
            bound_ref.get("selection_digest") or ""
        ).lower()
        refs = [
            item for item in refs
            if str(item.get("selection_id") or "") == bound_selection_id
            and str(item.get("selection_digest") or "").lower()
            == bound_selection_digest
        ]
        if len(refs) != 1:
            raise ScanCollectionReplayContractError(
                "canonical collection selection changed after plan admission"
            )
        if (
            canonical_request_manifest is None
            or canonical_request_manifest.kind is not ScanWorkManifestKind.REQUEST
            or canonical_request_manifest.scan_id != str(scan_uuid)
            or canonical_action.action_id
            not in canonical_request_manifest.source_action_ids
        ):
            raise ScanCollectionReplayContractError(
                "canonical collection action has no exact request manifest"
            )
    executable = [
        item
        for item in refs
        if str(item.get("replay_policy") or "").strip().lower()
        in EXECUTABLE_REPLAY_POLICIES
    ]
    summary = _empty_scan_request_collection_replay_summary()
    summary.update({
        "attached_collections": len(refs),
        "executable_collections": len(executable),
        "discovery_only_collections": len(refs) - len(executable),
    })
    if not executable:
        return summary
    summary["status"] = "success"
    if str(row["status"] or "") != "running":
        raise ScanCollectionReplayContractError("Scan is no longer executable")

    scan_policy = _worker_json_object(row["policy_json"])
    if not scan_policy:
        scan_policy = _worker_json_object(persisted_options.get("scan_policy"))
    budget = _worker_json_object(row["budget_json"])
    limits = scan_replay_ledger_limits(budget)
    runtime_budget_options = dict(persisted_options)
    if runtime_request_grant is not None:
        runtime_budget_options["request_budget_mode"] = "enforce"
        runtime_budget_options["request_budget_reserved"] = runtime_request_grant
    runtime_http_ceiling = scan_replay_runtime_http_ceiling(
        runtime_budget_options, budget,
    )
    guard = _worker_json_object(persisted_options.get("runtime_scope_guard"))
    target_id = str(row["target_id"] or "")
    parsed_target = urllib.parse.urlsplit(str(row["target_url"] or ""))
    canonical_host = str(parsed_target.hostname or "").strip().lower().rstrip(".")
    target_kind = str(guard.get("target_kind") or executable[0].get("target_kind") or "")
    if (
        str(guard.get("target_id") or "") != target_id
        or str(guard.get("canonical_host") or "").lower().rstrip(".") != canonical_host
        or target_kind not in {"web", "api", "network"}
    ):
        raise ScanCollectionReplayContractError(
            "Scan replay runtime target binding is incomplete"
        )
    allowed_addresses = tuple(
        str(item) for item in guard.get("allowed_addresses") or () if str(item)
    )
    guard_origins = tuple(
        str(item) for item in guard.get("allowed_origins") or () if str(item)
    )
    if not allowed_addresses or not guard_origins:
        raise ScanCollectionReplayContractError(
            "Scan replay requires frozen origins and target addresses"
        )
    roots = binding_roots(guard.get("allowed_root_domains"), row["root_domain"], canonical_host)
    store = PostgresBudgetReservationStore()
    worker_id = _worker_runtime_identity() or f"worker:{job_id[:8]}"

    for ref in executable:
        try:
            collection_id = str(uuid.UUID(str(ref.get("collection_id") or "")))
            binding_id = str(uuid.UUID(str(ref.get("binding_id") or "")))
            selection_id = str(uuid.UUID(str(ref.get("selection_id") or "")))
        except (TypeError, ValueError, AttributeError) as exc:
            raise ScanCollectionReplayContractError(
                "Scan replay requires a saved collection selection"
            ) from exc
        replay_policy = str(ref.get("replay_policy") or "").strip().lower()
        replay_capability_name = (
            "collections.replay_active"
            if replay_policy == "confirmed_active"
            else "collections.replay_safe"
        )
        if (
            canonical_action is not None
            and replay_capability_name != canonical_action.capability_name
        ):
            raise ScanCollectionReplayContractError(
                "canonical collection policy differs from its capability"
            )
        expected_payload_sha256 = str(ref.get("payload_sha256") or "").lower()
        expected_selection_digest = str(ref.get("selection_digest") or "").lower()
        if not re.fullmatch(r"[0-9a-f]{64}", expected_payload_sha256):
            raise ScanCollectionReplayContractError(
                "Scan replay collection digest is invalid"
            )
        if not re.fullmatch(r"[0-9a-f]{64}", expected_selection_digest):
            raise ScanCollectionReplayContractError(
                "Scan replay selection digest is invalid"
            )
        expected_environment_id = str(ref.get("environment_id") or "").strip() or None
        if expected_environment_id:
            expected_environment_id = str(uuid.UUID(expected_environment_id))
        expected_environment_sha256 = str(
            ref.get("environment_sha256") or ""
        ).lower() or None
        if expected_environment_sha256 and not re.fullmatch(
            r"[0-9a-f]{64}", expected_environment_sha256
        ):
            raise ScanCollectionReplayContractError(
                "Scan replay environment digest is invalid"
            )
        queued_origins = tuple(
            str(item) for item in ref.get("allowed_origins") or () if str(item)
        )
        if (
            str(ref.get("target_id") or "") != target_id
            or str(ref.get("target_kind") or "") != target_kind
            or not queued_origins
            or any(origin not in guard_origins for origin in queued_origins)
        ):
            raise ScanCollectionReplayContractError(
                "Scan replay selection exceeds the frozen target binding"
            )

        async with db_pool.acquire() as conn:
            async with conn.transaction():
                collection = await conn.fetchrow(
                    """SELECT c.id, c.encrypted_payload, c.payload_sha256,
                              b.id AS binding_id, b.allowed_origins, b.environment_id,
                              e.encrypted_payload AS encrypted_environment,
                              e.payload_sha256 AS environment_sha256,
                              s.id AS selection_id, s.replay_policy, s.selector_json,
                              s.selection_digest
                       FROM request_collections c
                       JOIN request_collection_bindings b
                         ON b.id=$2 AND b.collection_id=c.id AND b.is_active=true
                       JOIN request_collection_selections s
                         ON s.id=$3 AND s.collection_id=c.id
                        AND s.binding_id=b.id AND s.revoked_at IS NULL
                       LEFT JOIN request_collection_environments e
                         ON e.id=b.environment_id AND e.collection_id=c.id
                        AND e.is_active=true
                       WHERE c.id=$1 AND target_collection_visible(c.id,$4) AND c.is_active=true
                         AND b.target_id=$4 AND (b.target_kind=$5 OR
                           (b.target_kind IN ('web','api','network','device') AND $5 IN ('web','api','network','device')))
                       FOR UPDATE OF c, b, s""",
                    uuid.UUID(collection_id), uuid.UUID(binding_id),
                    uuid.UUID(selection_id), row["target_id"], target_kind,
                )
        if not collection:
            raise ScanCollectionReplayContractError(
                "Scan request collection selection is unavailable or target-mismatched"
            )
        stored_origins = tuple(
            str(item) for item in _worker_json_array(collection["allowed_origins"])
            if str(item)
        )
        stored_environment_id = (
            str(collection["environment_id"])
            if collection["environment_id"] else None
        )
        stored_environment_sha256 = (
            str(collection["environment_sha256"] or "").lower() or None
        )
        if str(collection["payload_sha256"] or "").lower() != expected_payload_sha256:
            raise ScanCollectionReplayContractError(
                "Scan request collection payload changed after admission"
            )
        if stored_origins != queued_origins:
            raise ScanCollectionReplayContractError(
                "Scan request collection origin binding changed after admission"
            )
        if stored_environment_id != expected_environment_id:
            raise ScanCollectionReplayContractError(
                "Scan request collection environment binding changed after admission"
            )
        if stored_environment_sha256 != expected_environment_sha256:
            raise ScanCollectionReplayContractError(
                "Scan request collection environment changed after admission"
            )
        if str(collection["replay_policy"] or "") != replay_policy:
            raise ScanCollectionReplayContractError(
                "Scan request collection replay policy changed after admission"
            )
        stored_selection = RequestCollectionSelection.from_mapping(
            _worker_json_object(collection["selector_json"])
        )
        recomputed_selection_digest = request_collection_selection_digest(
            collection_id=collection_id,
            payload_sha256=expected_payload_sha256,
            binding_id=binding_id,
            allowed_origins=stored_origins,
            selector=stored_selection,
            replay_policy=replay_policy,
            environment_sha256=stored_environment_sha256,
        )
        if (
            str(collection["selection_digest"] or "").lower()
            != expected_selection_digest
            or recomputed_selection_digest != expected_selection_digest
        ):
            raise ScanCollectionReplayContractError(
                "Scan request collection selection changed after admission"
            )

        raw_payload = str(decrypt_secret(collection["encrypted_payload"]) or "")
        if not raw_payload or raw_payload.startswith("enc:fernet:"):
            raise ScanCollectionReplayContractError(
                "Scan request collection could not be decrypted on the worker"
            )
        try:
            payload = json.loads(raw_payload)
        except json.JSONDecodeError as exc:
            raise ScanCollectionReplayContractError(
                "Scan request collection payload is invalid"
            ) from exc
        if not isinstance(payload, Mapping):
            raise ScanCollectionReplayContractError(
                "Scan request collection payload is not an object"
            )
        payload_digest = hashlib.sha256(json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode("utf-8")).hexdigest()
        if payload_digest != expected_payload_sha256:
            raise ScanCollectionReplayContractError(
                "Scan request collection failed its worker integrity check"
            )
        if expected_environment_id:
            raw_environment = str(
                decrypt_secret(collection["encrypted_environment"]) or ""
            )
            if not raw_environment or raw_environment.startswith("enc:fernet:"):
                raise ScanCollectionReplayContractError(
                    "Scan request collection environment could not be decrypted on the worker"
                )
            try:
                environment = json.loads(raw_environment)
            except json.JSONDecodeError as exc:
                raise ScanCollectionReplayContractError(
                    "Scan request collection environment payload is invalid"
                ) from exc
            if not isinstance(environment, Mapping):
                raise ScanCollectionReplayContractError(
                    "Scan request collection environment payload is not an object"
                )
            environment_digest = hashlib.sha256(json.dumps(
                environment, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
            ).encode("utf-8")).hexdigest()
            if environment_digest != expected_environment_sha256:
                raise ScanCollectionReplayContractError(
                    "Scan request collection environment failed its integrity check"
                )
            payload = {**dict(payload), "environment": dict(environment)}

        if restore_only:
            if canonical_action is None:
                raise ScanCollectionReplayContractError(
                    "private request restoration requires canonical action authority"
                )
            wall_reservation = int(
                canonical_action.requested_budget.get("tool_wall_seconds") or 0
            )
            runtime_limit = int(
                canonical_action.requested_budget.get("http_requests") or 0
            )
        else:
            async with db_pool.acquire() as conn:
                current_used = _worker_json_object(await conn.fetchval(
                    "SELECT budget_used_json FROM scans WHERE id=$1", scan_uuid,
                ))
            consumed = {key: int(current_used.get(key) or 0) for key in limits}
            capacity = remaining_scan_replay_capacity(
                limits=limits,
                consumed=consumed,
                runtime_http_ceiling=runtime_http_ceiling,
            )
            if capacity.http_requests < 1 or capacity.tool_wall_seconds < 1:
                raise ScanCollectionReplayContractError(
                    "Scan budget leaves no capacity for exact collection replay"
                )
            wall_reservation = min(300, capacity.tool_wall_seconds)
            runtime_limit = min(capacity.http_requests, wall_reservation * 10)
            if canonical_action is not None:
                wall_reservation = int(
                    canonical_action.requested_budget.get(
                        "tool_wall_seconds"
                    ) or 0
                )
                runtime_limit = int(
                    canonical_action.requested_budget.get("http_requests") or 0
                )
        if wall_reservation < 1 or runtime_limit < 1:
            raise ScanCollectionReplayContractError(
                "canonical collection action has no executable budget"
            )
        runtime_selector = scan_replay_selector(
            stored_selection,
            replay_policy,
            runtime_limit=(
                stored_selection.max_requests
                if canonical_request_manifest is not None
                else runtime_limit
            ),
        )
        selected = select_requests(payload, runtime_selector)
        if not selected:
            summary["collections"].append({
                "collection_id": collection_id,
                "selection_id": selection_id,
                "capability_name": replay_capability_name,
                "replay_policy": replay_policy,
                "status": "skipped",
                "reason": "saved_selection_resolved_to_no_requests",
                "secret_values_visible": False,
            })
            continue
        target_binding = TargetBinding(
            target_id=target_id,
            target_kind=target_kind,
            canonical_host=canonical_host,
            allowed_origins=stored_origins,
            allowed_addresses=allowed_addresses,
            allowed_root_domains=roots,
            environment=str(guard.get("environment") or "unknown"),
            scope_receipt_id=str(persisted_options.get("scope_receipt_id") or "") or None,
        )
        authorization = scan_replay_authorization(
            replay_policy,
            scan_policy,
            approval_receipt_id=persisted_options.get("approval_receipt_id"),
        )
        plan = build_selected_replay_plan(
            payload,
            runtime_selector,
            allowed_origins=target_binding.allowed_origins,
            default_origin=(
                target_binding.allowed_origins[0]
                if target_binding.allowed_origins else None
            ),
            authorization=authorization,
        )
        if canonical_request_manifest is not None:
            plan = narrow_replay_plan_to_request_manifest(
                plan, canonical_request_manifest, payload=payload,
            )
        receipt_context: dict[str, Any] = {
            "collection_id": collection_id,
            "selection_id": selection_id,
            "selection_digest": expected_selection_digest,
            "collection_payload_digest": expected_payload_sha256,
            "target_binding_digest": target_binding.digest,
        }
        if expected_environment_sha256:
            receipt_context["environment_digest"] = expected_environment_sha256
        if canonical_request_manifest is not None:
            receipt_context["request_manifest_digest"] = (
                canonical_request_manifest.manifest_digest
            )
        async with db_pool.acquire() as conn:
            plan, principal_receipt_context = await _bind_scan_replay_primary_credential(
                conn,
                plan=plan,
                target=target_binding,
                scan_id=scan_id,
                options=persisted_options,
                capability_name=replay_capability_name,
                trusted_primary_headers=trusted_primary_headers,
            )
        if principal_receipt_context:
            receipt_context.update(principal_receipt_context)
        if private_replay_plan_holder is not None:
            if canonical_action is None:
                raise ScanCollectionReplayContractError(
                    "private replay plan loading requires canonical action authority"
                )
            previous_plan = private_replay_plan_holder.get(
                canonical_action.action_id
            )
            if (
                previous_plan is not None
                and previous_plan.input_digest != plan.input_digest
            ):
                raise ScanCollectionReplayContractError(
                    "private replay plan changed during canonical loading"
                )
            private_replay_plan_holder[canonical_action.action_id] = plan
        if private_request_holder is not None:
            for private_request in plan.requests:
                existing = private_request_holder.get(private_request.request_id)
                if (
                    existing is not None
                    and existing.digest_dict() != private_request.digest_dict()
                ):
                    raise ScanCollectionReplayContractError(
                        "duplicate private request reference changed during execution"
                    )
                private_request_holder[private_request.request_id] = private_request

        if restore_only:
            summary["collections"].append({
                "collection_id": collection_id,
                "selection_id": selection_id,
                "capability_name": replay_capability_name,
                "replay_policy": replay_policy,
                "status": "restored",
                "restored_request_count": len(plan.requests),
                "target_traffic": False,
                "secret_values_visible": False,
            })
            continue

        additional_budget = {"tool_wall_seconds": wall_reservation}
        requested_budget = (
            dict(canonical_action.requested_budget)
            if canonical_action is not None
            else replay_reservation_budget(plan, additional_budget)
        )
        reservation_id = str(uuid.uuid4())
        action_id = (
            canonical_action.action_id
            if canonical_action is not None
            else f"collection_replay:{selection_id}"
        )
        action_digest = (
            canonical_action.action_digest
            if canonical_action is not None else plan.input_digest
        )
        reservation_capability_name = (
            canonical_action.capability_name
            if canonical_action is not None else "collections.replay"
        )
        requested = DurableBudgetReservation.request(
            owner_kind="scan",
            owner_id=scan_id,
            capability_name=reservation_capability_name,
            amounts=requested_budget,
            reservation_id=reservation_id,
        )
        persisted = None
        held_ledger: dict[str, int] = {}
        async with db_pool.acquire() as conn:
            async with conn.transaction():
                locked = await conn.fetchrow(
                    "SELECT status, budget_json, budget_used_json FROM scans "
                    "WHERE id=$1 FOR UPDATE",
                    scan_uuid,
                )
                if not locked or str(locked["status"] or "") != "running":
                    raise ReplayExecutionError(
                        "Scan stopped before collection replay admission"
                    )
                stored = await store.create_requested(
                    conn,
                    action_id=action_id,
                    action_digest=action_digest,
                    record=requested,
                )
                if stored.record.terminal:
                    if stored.record.status != "committed" or not stored.receipt:
                        raise ReplayExecutionError(
                            "previous Scan collection replay is terminal without success"
                        )
                    public_receipt = dict(stored.receipt)
                    observations = list(public_receipt.get("observations") or [])
                    summary["collections"].append({
                        "collection_id": collection_id,
                        "selection_id": selection_id,
                        "capability_name": replay_capability_name,
                        "replay_policy": replay_policy,
                        "status": "succeeded",
                        "replayed": int(stored.record.actual.get("http_requests") or 0),
                        "idempotent_redelivery": True,
                        "receipt": _scan_replay_receipt_reference(public_receipt),
                        "secret_values_visible": False,
                    })
                    summary["replayed"] += int(
                        stored.record.actual.get("http_requests") or 0
                    )
                    summary["observation_count"] += len(observations)
                    remaining_observation_slots = max(
                        0, 500 - len(summary["observations"])
                    )
                    summary["observations"].extend(
                        observations[:remaining_observation_slots]
                    )
                    summary["budget_consumed"] = merge_scan_budget_usage(
                        summary["budget_consumed"], stored.record.actual,
                    )
                    continue
                if stored.record.status != "requested":
                    raise ReservationConflict(
                        "Scan collection replay already has an active durable reservation"
                    )
                current_used = _worker_json_object(locked["budget_used_json"])
                current_consumed = {
                    key: int(current_used.get(key) or 0) for key in limits
                }
                try:
                    reserved, held_ledger = stored.record.reserve_against(
                        limits=limits,
                        consumed=current_consumed,
                        lease_seconds=max(90, wall_reservation + 10),
                    )
                except BudgetExceeded as exc:
                    released = stored.record.release(
                        proof_not_started=True,
                        reason="budget_exhausted_before_execution",
                    )
                    await store.persist_terminal(
                        conn,
                        previous=stored,
                        terminal=released,
                        ledger_after_settlement=current_consumed,
                        receipt=None,
                    )
                    dimension = next(iter(exc.shortages), "unknown")
                    raise ScanCollectionReplayContractError(
                        f"Scan collection replay budget exhausted: {dimension}"
                    ) from exc
                persisted = await store.persist_transition(
                    conn,
                    previous=stored,
                    current=reserved,
                    ledger_after_hold=held_ledger,
                )
                current_used.update(held_ledger)
                await conn.execute(
                    "UPDATE scans SET budget_used_json=$2 WHERE id=$1",
                    scan_uuid, json.dumps(current_used),
                )

        settled_ledger = dict(held_ledger)

        async def persist_runtime_transition(
            current: DurableBudgetReservation, _ledger: Mapping[str, int],
        ) -> None:
            nonlocal persisted
            if persisted is None:
                raise ReservationStoreError(
                    "Scan replay reservation persistence was not initialized"
                )
            async with db_pool.acquire() as conn:
                async with conn.transaction():
                    owner = await conn.fetchrow(
                        "SELECT status FROM scans WHERE id=$1 FOR UPDATE", scan_uuid,
                    )
                    if not owner or str(owner["status"] or "") != "running":
                        raise ReplayExecutionError(
                            "Scan stopped before the next collection replay request"
                        )
                    latest = await store.load(
                        conn, persisted.record.reservation_id, for_update=True,
                    )
                    if (
                        latest is None
                        or latest.record.state_digest != persisted.record.state_digest
                    ):
                        raise ReservationConflict(
                            "Scan replay reservation changed before worker transition"
                        )
                    persisted = await store.persist_transition(
                        conn, previous=latest, current=current,
                    )

        async def persist_runtime_settlement(
            terminal: DurableBudgetReservation,
            receipt: Any,
            _ledger: Mapping[str, int],
        ) -> None:
            nonlocal persisted, settled_ledger
            if persisted is None:
                raise ReservationStoreError(
                    "Scan replay reservation persistence was not initialized"
                )
            async with db_pool.acquire() as conn:
                async with conn.transaction():
                    locked = await conn.fetchrow(
                        "SELECT budget_json, budget_used_json FROM scans "
                        "WHERE id=$1 FOR UPDATE",
                        scan_uuid,
                    )
                    if not locked:
                        raise ReservationStoreError(
                            "Scan disappeared during collection replay settlement"
                        )
                    latest = await store.load(
                        conn, persisted.record.reservation_id, for_update=True,
                    )
                    if (
                        latest is None
                        or latest.record.state_digest != persisted.record.state_digest
                    ):
                        raise ReservationConflict(
                            "Scan replay reservation changed before settlement"
                        )
                    current_used = _worker_json_object(locked["budget_used_json"])
                    current_ledger = {
                        key: int(current_used.get(key) or 0) for key in limits
                    }
                    settled_ledger = terminal.reconcile_consumed(current_ledger)
                    persisted = await store.persist_terminal(
                        conn,
                        previous=latest,
                        terminal=terminal,
                        ledger_after_settlement=settled_ledger,
                        receipt=receipt,
                    )
                    current_used.update(settled_ledger)
                    await conn.execute(
                        "UPDATE scans SET budget_used_json=$2 WHERE id=$1",
                        scan_uuid, json.dumps(current_used),
                    )

        replay_spec = agent_tools.CAPABILITY_REGISTRY.require(
            replay_capability_name
        )
        replay_adapter = ReplayExecutionAdapter(
            specification=replay_spec,
            execution_kwargs={
                "plan": plan,
                "target": target_binding,
                "owner_kind": "scan",
                "owner_id": scan_id,
                "worker_id": worker_id,
                "limits": limits,
                "consumed": held_ledger,
                "transport": PinnedAiohttpReplayTransport(),
                "timeout_seconds": max(
                    0.1,
                    min(
                        30.0,
                        float(wall_reservation) / len(plan.requests),
                    ),
                ),
                "reservation_id": persisted.record.reservation_id,
                "lease_seconds": max(90, wall_reservation + 10),
                "on_reservation": persist_runtime_transition,
                "on_settlement": persist_runtime_settlement,
                "require_durable_persistence": True,
                "additional_budget": additional_budget,
                "initial_reservation": persisted.record,
                "receipt_context": receipt_context,
                "authorized_budget": requested_budget,
                "receipt_capability_name": reservation_capability_name,
                "receipt_adapter_name": (
                    str(canonical_action.placement["adapter_name"])
                    if canonical_action is not None
                    else "pinned_http_replay"
                ),
                "receipt_adapter_version": (
                    str(canonical_action.placement["adapter_version"])
                    if canonical_action is not None else "1"
                ),
                "receipt_input_digest": action_digest,
            },
        )
        execution = await CapabilityExecutor().execute(
            CapabilityExecutionContext(
                specification=replay_spec,
                target=target_binding,
                requested_budget=persisted.record.requested,
                adapter_managed_cancellation=True,
            ),
            replay_adapter,
            heartbeat=lambda: asyncio.sleep(0),
            cancelled=lambda: _scan_cancel_requested(scan_id),
        )
        outcome = replay_adapter.outcome
        if outcome is None:
            raise ReplayExecutionError(
                execution.errors[0]
                if execution.errors
                else "replay capability failed before durable settlement"
            )
        public_receipt = outcome.receipt.public_dict()
        observations = list(public_receipt.get("observations") or [])
        item_status = (
            "succeeded" if outcome.reservation.status == "committed"
            and outcome.status == "succeeded" else outcome.status
        )
        summary["collections"].append({
            "collection_id": collection_id,
            "selection_id": selection_id,
            "capability_name": replay_capability_name,
            "replay_policy": replay_policy,
            "status": item_status,
            "partial": bool(outcome.receipt.partial),
            "replayed": int(outcome.reservation.actual.get("http_requests") or 0),
            "safe_methods_only": runtime_selector.safe_methods_only,
            "runtime_limit": runtime_selector.limit,
            "selection_truncated_by_budget": (
                runtime_selector.limit < stored_selection.max_requests
            ),
            "receipt": _scan_replay_receipt_reference(public_receipt),
            "secret_values_visible": False,
        })
        summary["partial"] = bool(
            summary["partial"] or outcome.receipt.partial
        )
        summary["replayed"] += int(
            outcome.reservation.actual.get("http_requests") or 0
        )
        summary["observation_count"] += len(observations)
        remaining_observation_slots = max(0, 500 - len(summary["observations"]))
        summary["observations"].extend(
            observations[:remaining_observation_slots]
        )
        summary["budget_consumed"] = merge_scan_budget_usage(
            summary["budget_consumed"], outcome.reservation.actual,
        )
        if outcome.status == "cancelled":
            summary["status"] = "cancelled"
            summary["cancelled"] = True
            return summary
        if outcome.reservation.status != "committed":
            raise ScanCollectionReplayContractError(
                "Scan collection replay failed before producing a trusted terminal result: "
                f"{outcome.reservation.failure_reason or 'executor_failed'}"
            )

    summary["observations_truncated"] = (
        summary["observation_count"] > len(summary["observations"])
    )
    if summary["partial"]:
        summary["status"] = "partial"
    return summary


def _apply_scan_collection_replay_remaining_budget(
    options: Mapping[str, Any], summary: Mapping[str, Any],
) -> dict[str, Any]:
    """Prevent the compatibility scanner from reusing exact replay request budget."""
    adjusted = dict(options or {})
    consumed = _worker_json_object(summary.get("budget_consumed"))
    http_used = max(0, int(consumed.get("http_requests") or 0))
    writes_used = max(0, int(consumed.get("state_changing_requests") or 0))
    custom = dict(adjusted.get("custom_budget") or {})
    try:
        current_request_max = int(custom.get("request_max") or 0)
    except (TypeError, ValueError):
        current_request_max = 0
    if current_request_max > 0 and http_used:
        custom["request_max"] = max(1, current_request_max - http_used)
    try:
        current_active_max = int(custom.get("active_max_endpoints") or 0)
    except (TypeError, ValueError):
        current_active_max = 0
    if current_active_max > 0 and writes_used:
        custom["active_max_endpoints"] = max(1, current_active_max - writes_used)
    adjusted["custom_budget"] = custom
    adjusted["request_collection_replay_consumed"] = {
        "http_requests": http_used,
        "state_changing_requests": writes_used,
        "secret_values_visible": False,
    }
    return adjusted


async def _admit_scan_on_domain_rate(
    r, job_data: dict[str, Any], *, job_id: str, scan_id: str, target_id: str,
    options: dict[str, Any], reserve_amount: int,
) -> dict[str, Any] | None:
    """Admit a Scan's planned endpoints on its root domain's hourly ledger.

    Returns the options to execute with, or ``None`` after parking background work for later.
    The immutable plan cannot be lowered at runtime, so admission is whole or wait; operator
    Scans are always admitted (see ``domain_rate``).
    """
    work = domain_rate.work_class(options)
    try:
        async with db_pool.acquire() as conn:
            rate = await _reserve_target_domain_endpoint_budget(
                conn, r, target_id=target_id, amount=reserve_amount,
                all_or_nothing=True, entry_id=str(scan_id), work=work,
            )
    except Exception as exc:
        # Background work fails closed; an operator Scan is never held back by the quota.
        operator = work == domain_rate.WORK_OPERATOR
        rate = {"granted": reserve_amount if operator else 0, "limited": not operator,
                "requested": reserve_amount, "reason": str(exc), "work_class": work}
    granted = max(0, int(rate.get("granted") or 0))
    if rate.get("unadmittable"):
        await domain_rate.fail_oversized_scan(db_pool, r, job_id=job_id, scan_id=scan_id, decision=rate)
        return None
    if granted <= 0 and rate.get("limited"):
        async with db_pool.acquire() as conn:
            await domain_rate.record_wait(
                conn, r, job_data, job_id=job_id, scan_id=scan_id, rate=rate,
                status="queued", from_statuses=("pending", "queued", "running"),
            )
        await _requeue_for_domain_rate(
            r, job_data, job_id=job_id, scan_id=scan_id, log_prefix=job_id[:8], rate=rate,
        )
        return None
    if rate.get("root_domain"):
        async with db_pool.acquire() as conn:
            await conn.execute(
                "UPDATE scans SET domain_rate_json=$2::jsonb WHERE id=$1",
                uuid.UUID(scan_id), json.dumps(domain_rate.admitted_record(rate)),
            )
    return options


async def process_scan_job(job_data: dict):
    """Process a scan job."""
    job_id = job_data.get('job_id', 'unknown')
    scan_id = job_data.get('scan_id')
    target = job_data.get('target')
    options = job_data.get('options', {})
    if job_data.get("asm_recon"):
        options = dict(options or {})
        options.setdefault("run_kind", "asm_recon")
    campaign_id = job_data.get('campaign_id')

    print(f"[{job_id[:8]}] Starting scan: {target}", flush=True)
    print(f"[{job_id[:8]}] Options keys: {list(options.keys())}", flush=True)
    print(f"[{job_id[:8]}] auth_header present: {bool(options.get('auth_header'))}", flush=True)
    print(f"[{job_id[:8]}] custom_endpoints: {len(options.get('custom_endpoints') or [])} endpoints", flush=True)

    r = get_redis()
    now = utc_now()
    if job_data.get("_broker_lease_id"):
        try:
            async with db_pool.acquire() as conn:
                leased_at = await conn.fetchval(
                    "SELECT created_at FROM broker_job_leases WHERE id=$1",
                    uuid.UUID(str(job_data["_broker_lease_id"])),
                )
            normalized_lease_time = _naive_utc_timestamp(leased_at)
            if normalized_lease_time:
                now = normalized_lease_time
        except (ValueError, TypeError):
            pass

    current_status = await _confirmed_scan_handoff_status(scan_id)
    broker_ingest = bool(job_data.get("_broker_result_id"))
    if current_status == 'running' and not broker_ingest:
        delivery = _decode_redis_hash(r.hgetall(f"job:{job_id}"))
        try:
            delivery_attempts = int(delivery.get("queue_delivery_attempts") or 0)
        except (TypeError, ValueError):
            delivery_attempts = 0
        reclaimed = (
            str(delivery.get("queue_reclaimed") or "").strip().lower() == "true"
            or delivery_attempts >= 2
        )
        if reclaimed:
            message = (
                "The worker queue lease was reclaimed after the original execution stopped "
                "acknowledging it. Automatic replay was withheld because the earlier worker "
                "may already have issued requests; re-run the scan to start a new bounded execution."
            )
            async with db_pool.acquire() as conn:
                await conn.execute(
                    """
                    UPDATE scans
                    SET status='failed', current_phase='execution_lease_lost',
                        error_message=$2, completed_at=NOW()
                    WHERE id=$1 AND status='running'
                    """,
                    uuid.UUID(scan_id),
                    message,
                )
            r.hset(f"job:{job_id}", mapping={
                'status': 'failed',
                'current_phase': 'execution_lease_lost',
                'error': message,
                'delivery_attempts': str(delivery_attempts),
            })
            r.expire(f"job:{job_id}", 86400)
            print(
                f"[{job_id[:8]}] reclaimed delivery terminalized without replay "
                f"(attempt {delivery_attempts})",
                flush=True,
            )
            return
    if current_status not in ({'pending', 'queued', 'running'} if broker_ingest else {'pending', 'queued'}):
        print(f"[{job_id[:8]}] Scan is {current_status}; queued worker job skipped", flush=True)
        r.hset(
            f"job:{job_id}",
            mapping={
                'status': current_status,
                'progress': '100' if current_status in {'completed', 'cancelled', 'failed'} else '0',
                'current_phase': current_status,
            },
        )
        r.expire(f"job:{job_id}", 86400)
        return

    if job_data.pop("_deferred_execution_attribution", False):
        await _attribute_job_execution(job_data)

    # Update Redis status
    r.hset(f"job:{job_id}", mapping={
        'status': 'running',
        'scan_id': scan_id,
        'started_at': now.isoformat(),
        'heartbeat': now.isoformat()
    })
    r.delete(f"scan:{scan_id}:logs")
    r.delete(f"scan:{scan_id}:device_activity")

    # Update database
    canonical_target_id = None
    target_id = None
    ai_target_id = None
    device_target_id = None
    async with db_pool.acquire() as conn:
        update_result = await conn.execute("""
            UPDATE scans SET status = 'running', started_at = $1
            WHERE id = $2
              AND (status IN ('pending', 'queued') OR ($3::boolean AND status='running'))
        """, now, uuid.UUID(scan_id), broker_ingest)
        if update_result.endswith("0"):
            latest_status = await conn.fetchval(
                "SELECT status FROM scans WHERE id=$1",
                uuid.UUID(scan_id),
            )
            latest_status = str(latest_status or 'not_claimable')
            print(f"[{job_id[:8]}] Scan became {latest_status} before worker claim; skipping", flush=True)
            r.hset(
                f"job:{job_id}",
                mapping={
                    'status': latest_status,
                    'progress': '100' if latest_status in {'completed', 'cancelled', 'failed'} else '0',
                    'current_phase': latest_status,
                },
            )
            r.expire(f"job:{job_id}", 86400)
            return

        # Get target references
        row = await conn.fetchrow("SELECT target_id, ai_target_id, device_target_id FROM scans WHERE id = $1", uuid.UUID(scan_id))
        if row:
            from targets.asset_execution import execution_target_refs
            references = execution_target_refs(row)
            # target_id below is the application-only persistence path. Device scans
            # retain their canonical target_id in the database and execution receipts.
            canonical_target_id = references.canonical_target_id
            target_id = references.web_target_id
            ai_target_id = references.ai_target_id
            device_target_id = references.device_target_id

    # A broker ingest job carries immutable output from execution that already
    # happened on the remote node. It must not reserve execution budget again:
    # doing so can strand a submitted result behind its own still-live broker
    # reservation and can requeue trusted ingestion as executable work. Its lease-time
    # hold is settled with the submitted result instead.
    reserve_amount = 0 if broker_ingest else _standalone_scan_rate_reservation_amount(options)
    if broker_ingest and (options or {}).get("request_budget_domain"):
        domain_rate.track(str(options["request_budget_domain"]), str(scan_id), executing=True)
    if reserve_amount > 0 and target_id:
        options = await _admit_scan_on_domain_rate(
            r, job_data, job_id=job_id, scan_id=scan_id, target_id=target_id,
            options=options, reserve_amount=reserve_amount,
        )
        if options is None:
            return

    # Initial progress
    await update_scan_progress(scan_id, "starting", 5, job_id=job_id)

    # Keep heartbeat alive for the entire job lifecycle, including post-scan persistence.
    stop_heartbeat = threading.Event()
    heartbeat_thread = threading.Thread(
        target=send_heartbeats,
        args=(job_id, stop_heartbeat),
        name=f"heartbeat-{job_id[:8]}",
        daemon=True,
    )
    heartbeat_thread.start()

    # Scanner tools run in this process, so their calls are collected here and archived
    # when the scan finishes. A broker result came from another node with its own record.
    capture_started = http_archive.start_scan_capture(scanner_http_capture, job_data.get("_broker_result_id"))
    domain_rate.mark_executing(str(scan_id))
    # What an AI target scan's finished probes found, kept if its run is stopped hard.
    ai_checkpoint: dict[str, Any] = {}

    try:
        try:
            if job_data.get("_broker_result_id"):
                result = await _load_broker_result(job_data, scan_id)
                await record_ingested_report_subdomains(db_pool, result, scan_id=scan_id, options=options)
            else:
                if device_target_id:
                    from devices.network_authorization import revalidate_network_authorization
                    async with db_pool.acquire() as conn:
                        await revalidate_network_authorization(conn, device_target_id, options or {})
                options = await _hydrate_generic_scan_credentials(options, scan_id)
                options = await _hydrate_managed_scan_credentials(options, scan_id)
                options = _hydrate_scan_private_state_key(options)
                if device_target_id and (options or {}).get("run_kind") == "device_posture":
                    options = await _hydrate_device_scan_credentials(options, scan_id)
                    options = await _hydrate_device_request_collections(options, scan_id)
                if is_deterministic_dast(options):
                    result = await _execute_reserved_deterministic_scan(
                        target,
                        options,
                        scan_id=scan_id,
                        job_id=job_id,
                    )
                # Device and AI runs re-check the target's authorization before and while they run.
                run_authority = await running_scan_authority(db_pool, options=options, device_target_id=device_target_id,
                    ai_target_id=ai_target_id, record_event=lambda name: record_operational_event(get_redis(), name))
                async with run_authority:
                    if not is_deterministic_dast(options):
                        checkpoint_token = AI_SCAN_CHECKPOINT.set(ai_checkpoint)
                        try:
                            result = await run_scan(
                                target, options, scan_id=scan_id, job_id=job_id,
                            )
                        finally:
                            AI_SCAN_CHECKPOINT.reset(checkpoint_token)
                    if device_target_id and (options or {}).get("run_kind") == "device_posture":
                        posture_result = result.get("device_posture") if isinstance(result, dict) and isinstance(result.get("device_posture"), dict) else {}
                        _append_device_activity(
                            scan_id,
                            kind="inventory",
                            phase="device_inventory_complete",
                            message="Device inventory completed; preparing web and API checks",
                            progress=91,
                            details={
                                "confirmed_services": len(posture_result.get("services") or []),
                                "web_origins": len(posture_result.get("web_origins") or []),
                            },
                        )
                        result = await run_device_web_children(
                            parent_scan_id=scan_id,
                            device_target_id=device_target_id,
                            parent_job_id=job_id,
                            parent_options=options,
                            result=result,
                        )
                        if (options or {}).get("candidate_id"):
                            try:
                                await prepare_device_candidate_posture_result(
                                    result=result,
                                    options=options,
                                    device_target_id=device_target_id,
                                    target=str(target or ""),
                                )
                            except Exception as candidate_error:
                                result["candidate_verification"] = {
                                    "candidate_id": str((options or {}).get("candidate_id") or "") or None,
                                    "status": "inconclusive",
                                    "error": f"candidate_verifier_fault:{type(candidate_error).__name__}",
                                }
                        try:
                            await correlate_device_advisory_lifecycle(
                                result=result,
                                device_target_id=device_target_id,
                            )
                        except Exception as advisory_error:
                            posture_result = result.get("device_posture") if isinstance(result.get("device_posture"), dict) else {}
                            posture_result["advisory_correlation"] = {
                                "status": "error",
                                "error": f"advisory_correlation_fault:{type(advisory_error).__name__}",
                                "runtime_egress": False,
                            }
                            result["device_posture"] = posture_result
                result = await run_authority.annotate(result, scan_id=scan_id)
        except ScanAuthorityStopped as e:  # the report names the authorization stop
            result = authority_stopped_result(e, target, ai_checkpoint)
        except ValueError as e:
            # Validation errors (e.g., incompatible options like public+smart)
            result = {
                'target': target,
                'error': str(e),
                'result': {'score': None, 'grade': None},
                'findings': []
            }
            print(f"[{job_id[:8]}] Validation error: {e}", flush=True)
        except Exception as e:
            result = _unexpected_scan_exception_result(str(target or ""), e)
            print(f"[{job_id[:8]}] Unexpected scan failure: {result['error']}", flush=True)

        # Drain before any result post-processing can fail, and archive independently of
        # the scan's terminal status. Failed and cancelled work is often the traffic an
        # operator most needs to inspect. Draining here also prevents a ContextVar capture
        # from leaking into the next job handled by this worker process.
        if capture_started:
            capture_started = False
            await http_archive.drain_and_archive_scan_capture(db_pool, scanner_http_capture, scan_id=scan_id, target_id=target_id, results_dir=RESULTS_DIR)

        result['job_id'] = job_id
        result['scan_id'] = scan_id
        result = _apply_runtime_scope_guard_to_result(result, options)
        if device_target_id and (options or {}).get("run_kind") == "device_posture":
            await _persist_device_credential_attempts(result, scan_id)
        if device_target_id and (options or {}).get("run_kind") == "device_probe" and not result.get("error"):
            try:
                await prepare_device_candidate_probe_result(
                    result=result,
                    options=options,
                    device_target_id=device_target_id,
                    target=str(target or ""),
                )
            except Exception as candidate_error:
                result["candidate_verification"] = {
                    "candidate_id": str((options or {}).get("candidate_id") or "") or None,
                    "status": "inconclusive",
                    "error": f"candidate_verifier_fault:{type(candidate_error).__name__}",
                }

        # A cancellation seen only after the report was finalized keeps its findings too.
        if finalized_canonical_report(result) and not device_target_id:
            async with db_pool.acquire() as conn:
                result = keep_report_finalized_before_cancellation(result, await conn.fetchval(
                    "SELECT status FROM scans WHERE id=$1", uuid.UUID(scan_id),
                ))

        # Extract results (run_scan already strips NUL bytes from the whole result so
        # the scans.result write and findings rows can't crash on \x00; save_findings
        # strips again as a defense-in-depth guard for findings from other sources.)
        score = result.get('result', {}).get('score')
        grade = result.get('result', {}).get('grade')
        findings = result.get('findings', [])
        error = result.get('error')
        result_coverage = result.get("coverage") if isinstance(result.get("coverage"), dict) else {}
        if not result_coverage:
            smart_coverage = result.get("smart_coverage") if isinstance(result.get("smart_coverage"), dict) else {}
            quality_metrics = result.get("quality_metrics") if isinstance(result.get("quality_metrics"), dict) else {}
            coverage_status = str(
                options.get("coverage_status") or smart_coverage.get("status")
                or quality_metrics.get("coverage_status") or ("failed" if error else "complete")
            )
            result_coverage = {
                "status": coverage_status,
                "reasons": list(options.get("coverage_reasons") or []),
            }
        coverage_status = str(result_coverage.get("status") or ("failed" if error else "complete"))
        scan_metadata = result.get("scan_metadata") if isinstance(result.get("scan_metadata"), dict) else {}
        scanner_budget_used = (
            scan_metadata.get("budget_used")
            if isinstance(scan_metadata.get("budget_used"), dict) else {}
        )
        # Durable replay settlement is authoritative even when a later collection
        # contract fails before the helper can return its summary.  Reload it so the
        # legacy terminal Scan update can never erase a held or settled reservation.
        async with db_pool.acquire() as conn:
            replay_budget_used = _worker_json_object(await conn.fetchval(
                "SELECT budget_used_json FROM scans WHERE id=$1", uuid.UUID(scan_id),
            ))
            # The canonical action receipts are the coverage authority: a required action
            # that ended partial, timed out, failed or blocked must not leave the scan
            # claiming complete coverage (a killed crawler did exactly that).
            try:
                action_rows = await conn.fetch(
                    "SELECT action_id, capability_name, status, required, reason_code "
                    "FROM scan_capability_actions WHERE scan_id=$1",
                    uuid.UUID(scan_id),
                )
            except Exception:  # legacy schema or a scan without canonical actions
                action_rows = []
        result_coverage = coverage_rollup.apply_action_coverage(
            result_coverage, [dict(row) for row in action_rows],
        )
        domain_rate.measure(str(scan_id), domain_rate.tested_endpoints(result))
        coverage_status = str(result_coverage.get("status") or ("failed" if error else "complete"))
        budget_used = merge_scan_budget_usage(
            replay_budget_used, scanner_budget_used,
        )
        if budget_used:
            scan_metadata["budget_used"] = budget_used
            result["scan_metadata"] = scan_metadata

        # Save an early artifact before DB finalization so runtime failures still
        # leave diagnostics. A later write refreshes it with receipt ids.
        filepath = await persist_result_artifact(result, job_id, scan_id)

        # Calculate duration
        completed_at = utc_now()
        duration = int((completed_at - now).total_seconds())

        # A cancelled canonical Scan keeps what its settled actions confirmed (still cancelled).
        if is_kept_cancelled_report(result) and await persist_kept_cancelled_scan(
            db_pool, scan_id=scan_id, result=result, completed_at=completed_at,
            duration=duration, coverage=result_coverage, budget_used=budget_used,
        ):
            try:
                saved_count = await save_findings(scan_id, target_id, findings) if target_id and findings else 0
                print(f"[{job_id[:8]}] Scan cancelled; kept {saved_count} confirmed finding(s)", flush=True)
            except Exception as e:
                print(f"[{job_id[:8]}] save_findings error: {e}", flush=True)
            r.hset(f"job:{job_id}", mapping={'status': 'cancelled', 'result_path': filepath,
                   'completed_at': completed_at.isoformat(), 'progress': '100', 'current_phase': 'cancelled'})
            r.expire(f"job:{job_id}", 86400)
            return

        # Update database - but check if scan was already marked terminal by
        # stale cleanup or user cancellation.
        async with db_pool.acquire() as conn:
            # Check current status - don't overwrite if already terminal.
            current = await conn.fetchrow(
                "SELECT status FROM scans WHERE id = $1",
                uuid.UUID(scan_id)
            )
            if current and current['status'] in ('failed', 'cancelled', 'cancelling'):
                terminal_status = 'cancelled' if current['status'] == 'cancelling' else current['status']
                if current['status'] == 'cancelling':
                    await conn.execute(
                        """UPDATE scans SET status='cancelled', completed_at=$2, progress=100,
                                  current_phase='cancelled', error_message='Cancelled by user',
                                  assurance_score=COALESCE(assurance_score, 0)
                           WHERE id=$1 AND status='cancelling'""",
                        uuid.UUID(scan_id), completed_at,
                    )
                print(f"[{job_id[:8]}] Scan already marked {terminal_status}, not overwriting scan row", flush=True)
                # Don't save findings - stale checker already saved partial findings from checkpoint.
                # Saving late-completing findings would cause inconsistency between scan report and /findings.
                # Update Redis to mark job as done so it doesn't stay "running"
                # Don't set result_path - the late-completing output doesn't match the official partial results
                job_key = f"job:{job_id}"
                r.hset(job_key, mapping={
                    'status': terminal_status,
                    'score': str(score) if score else 'N/A',
                    'grade': str(grade) if grade else 'N/A',
                    'completed_at': completed_at.isoformat(),
                    'progress': '100',
                    'current_phase': 'terminated' if terminal_status == 'failed' else 'cancelled'
                })
                r.expire(job_key, 86400)
                if device_target_id and (options or {}).get("run_kind") == "device_posture":
                    _append_device_activity(
                        scan_id,
                        kind="error" if terminal_status == "failed" else "cancelled",
                        phase=terminal_status,
                        message=(
                            "Device scan failed before its late result could be accepted"
                            if terminal_status == "failed"
                            else "Device scan cancelled"
                        ),
                        progress=100,
                        details={"status": terminal_status},
                    )
                return

            await _record_internal_executor_tool_receipt(
                conn,
                scan_id=scan_id,
                job_id=job_id,
                target=target,
                target_id=canonical_target_id,
                ai_target_id=ai_target_id,
                options=options,
                result=result,
                started_at=now,
                completed_at=completed_at,
                duration_seconds=duration,
                error=error,
            )
            if target_id:
                await _record_external_dast_tool_receipts(
                    conn,
                    scan_id=scan_id,
                    job_id=job_id,
                    target=target,
                    target_id=target_id,
                    options=options,
                    result=result,
                    started_at=now,
                    completed_at=completed_at,
                    duration_seconds=duration,
                )

            if error:
                # A no-output (exit-0, no JSON) failure must not be a bare 'failed'
                # row with nothing to debug. Surface the structured failure
                # diagnostics (masked command, stdout/stderr sizes, scanner version)
                # both in error_message and persisted result so the shard is
                # diagnosable after the runtime is gone.
                diag = result.get('failure_diagnostics') if isinstance(result, dict) else None
                error_detail = str(error)
                if isinstance(diag, dict):
                    error_detail = (
                        f"{error} | scanner_version={diag.get('scanner_version')} "
                        f"stdout_len={diag.get('stdout_len')} stderr_len={diag.get('stderr_len')}"
                    )
                metadata = result.get("scan_metadata") if isinstance(result.get("scan_metadata"), dict) else {}
                runtime_check = metadata.get("runtime_scope_check") if isinstance(metadata, dict) else None
                if metadata.get("runtime_scope_blocked") and isinstance(runtime_check, dict):
                    command_result_id = await _record_runtime_scope_block_command_result(
                        conn,
                        scan_id=scan_id,
                        campaign_id=campaign_id,
                        target=target,
                        options=options,
                        runtime_scope_check=runtime_check,
                    )
                    if command_result_id:
                        metadata["runtime_scope_command_result_id"] = command_result_id
                        result["scan_metadata"] = metadata
                failure_result = _failure_result_for_scan_error(result, error, diag)
                failure_assurance = scan_scoring.stamp_terminal_assurance(
                    failure_result, status="failed",
                )
                await conn.execute("""
                    UPDATE scans SET
                        status = 'failed',
                        error_message = $1,
                        result = $2,
                        completed_at = $3,
                        duration_seconds = $4,
                        progress = 100,
                        current_phase = 'failed', score=NULL, grade=NULL,
                        coverage_status=$5, coverage_json=$6,
                        budget_used_json=$7, assurance_score=$9
                    WHERE id = $8
                """, error_detail[:2000], json.dumps(failure_result), completed_at, duration,
                     coverage_status, json.dumps(result_coverage), json.dumps(budget_used),
                     uuid.UUID(scan_id), failure_assurance)
                candidate_id = str((options or {}).get("candidate_id") or "")
                if candidate_id:
                    try:
                        await persist_device_candidate_settlement(
                            conn,
                            scan_id=scan_id,
                            device_target_id=device_target_id,
                            settlement={
                                "candidate_id": candidate_id,
                                "status": "inconclusive",
                                "proof_contract_id": str((options or {}).get("proof_contract_id") or "device.unknown"),
                                "error": "probe_failed",
                            },
                        )
                    except (ValueError, asyncpg.PostgresError) as candidate_error:
                        print(
                            f"[{job_id[:8]}] device candidate settlement failed: "
                            f"{type(candidate_error).__name__}: {candidate_error}",
                            flush=True,
                        )
                await asm_inventory.finish_campaign(conn, campaign_id, status='failed')
            else:
                metadata = result.get("scan_metadata") if isinstance(result.get("scan_metadata"), dict) else {}
                runtime_check = metadata.get("runtime_scope_check") if isinstance(metadata, dict) else None
                if metadata.get("runtime_scope_degraded") and isinstance(runtime_check, dict):
                    command_result_id = await _record_runtime_scope_command_result(
                        conn,
                        scan_id=scan_id,
                        campaign_id=campaign_id,
                        target=target,
                        options=options,
                        runtime_scope_check=runtime_check,
                    )
                    if command_result_id:
                        metadata["runtime_scope_command_result_id"] = command_result_id
                        result["scan_metadata"] = metadata
                # Stored beside the score so a list view can show that a clean grade came
                # from a shallow scan without opening the report.
                assurance_score = (result.get("result") or {}).get("assurance_score")
                await conn.execute("""
                    UPDATE scans SET
                        status = 'completed',
                        result = $1,
                        score = $2,
                        grade = $3,
                        findings_count = $4,
                        completed_at = $5,
                        duration_seconds = $6,
                        progress = 100,
                        current_phase = 'completed',
                        coverage_status = $7, coverage_json = $8, budget_used_json = $9,
                        assurance_score = $11
                    WHERE id = $10
                """, json.dumps(result), score, grade, len(findings),
                     completed_at, duration, coverage_status, json.dumps(result_coverage),
                     json.dumps(budget_used), uuid.UUID(scan_id),
                     int(assurance_score) if isinstance(assurance_score, int) else None)
                candidate_settlement = result.get("candidate_verification") if isinstance(result.get("candidate_verification"), dict) else {}
                candidate_id = str(candidate_settlement.get("candidate_id") or "")
                if candidate_id:
                    try:
                        await persist_device_candidate_settlement(
                            conn,
                            scan_id=scan_id,
                            device_target_id=device_target_id,
                            settlement=candidate_settlement,
                        )
                    except (ValueError, asyncpg.PostgresError) as candidate_error:
                        print(
                            f"[{job_id[:8]}] device candidate settlement failed: "
                            f"{type(candidate_error).__name__}: {candidate_error}",
                            flush=True,
                        )
                await asm_inventory.finish_campaign(conn, campaign_id, status='completed')
                if ai_target_id:
                    await conn.execute("""
                        UPDATE ai_targets SET
                            last_scan_id = $1,
                            last_scanned_at = $2,
                            updated_at = NOW()
                        WHERE id = $3
                    """, uuid.UUID(scan_id), completed_at, uuid.UUID(ai_target_id))
                if device_target_id and (options or {}).get("run_kind") == "device_posture":
                    await conn.execute("""
                        UPDATE device_targets SET
                            last_scan_id=$1, last_scanned_at=$2, last_score=$3,
                            last_grade=$4, updated_at=NOW()
                        WHERE id=$5
                    """, uuid.UUID(scan_id), completed_at, score, grade, uuid.UUID(device_target_id))

        # Save to file after best-effort receipt emission so the file mirrors
        # the persisted scan result's receipt ids.
        filepath = await persist_result_artifact(result, job_id, scan_id)

        # Save findings (pure DB persistence)
        saved_count, web_findings = 0, without_superseded_duplicates(result, findings) if target_id else []
        if target_id and web_findings:
            try:
                saved_count = await save_findings(scan_id, target_id, web_findings)
            except Exception as e:
                saved_count = None
                print(f"[{job_id[:8]}] save_findings error: {e}", flush=True)
        if target_id and not error and saved_count is not None:
            # Open passive findings this Scan re-checked and no longer saw (scan/rescan_verification.py).
            await verify_fixed_after_scan(db_pool, scan_id=scan_id, target_id=target_id, report=result, label=job_id[:8])
        elif ai_target_id and findings:
            try:
                saved_count = await save_ai_findings(scan_id, ai_target_id, findings)
            except Exception as e:
                print(f"[{job_id[:8]}] save_ai_findings error: {e}", flush=True)
        elif device_target_id and (options or {}).get("run_kind") in {"device_posture", "device_probe"} and findings:
            try:
                resolve_posture_missing, resolve_web_missing = device_missing_resolution(result, options)
                saved_count = await save_device_findings(
                    scan_id,
                    device_target_id,
                    findings,
                    resolve_posture_missing=resolve_posture_missing,
                    resolve_web_missing=resolve_web_missing,
                )
            except Exception as e:
                print(f"[{job_id[:8]}] save_device_findings error: {e}", flush=True)

        if target_id and not error:
            await retire_after_scan(db_pool, scan_id=scan_id, target_id=target_id, report=result, findings=web_findings,
                                    saved_count=saved_count, coverage_status=coverage_status,
                                    refresh_active_count=_refresh_target_active_finding_count, log_prefix=f"[{job_id[:8]}] ")

        if device_target_id and not error and (options or {}).get("run_kind") == "device_posture":
            try:
                await persist_device_inventory(scan_id, device_target_id, result)
                await refresh_device_finding_badges(device_target_id)
            except Exception as e:
                print(f"[{job_id[:8]}] persist_device_inventory error: {e}", flush=True)

        if not error and (ai_target_id or target_id):
            try:
                n = await persist_product_signal_hypotheses(
                    scan_id,
                    target_id,
                    ai_target_id,
                    target,
                    result,
                    options,
                )
                if n:
                    print(f"[{job_id[:8]}] product hypotheses: upserted {n} signal leads", flush=True)
            except Exception as e:
                print(f"[{job_id[:8]}] product hypotheses error: {e}", flush=True)

        # Continuous ASM: persist this scan's discovered endpoint worklist into
        # the per-target inventory (docs §16). Best-effort; never fails the scan.
        if target_id and not error:
            try:
                n, _inventory_source = await record_scan_inventory(
                    db_pool, asm_inventory, result, scan_id=scan_id, target_id=target_id,
                    target_url=str(target or ""), options=options)
                if n:
                    print(f"[{job_id[:8]}] ASM inventory: upserted {n} endpoints", flush=True)

                # Focused BOLA/auth preflights can intentionally skip discovery and
                # therefore have no active_worklist.  Persist their versioned,
                # response-backed endpoint attempts under each principal actually
                # observed so campaign readiness and later ASM work can reuse them.
                telemetry_worklists = _authenticated_endpoint_worklists_from_report(result)
                if telemetry_worklists:
                    counts: dict[str, int] = {}
                    async with db_pool.acquire() as conn:
                        for auth_state, endpoints in telemetry_worklists.items():
                            counts[auth_state] = await asm_inventory.upsert_endpoints(
                                conn,
                                target_id,
                                endpoints,
                                source='scan_telemetry',
                                auth_state=auth_state,
                                scan_id=scan_id,
                            )
                    print(
                        f"[{job_id[:8]}] ASM authenticated telemetry inventory: "
                        + ", ".join(f"{state}={count}" for state, count in sorted(counts.items())),
                        flush=True,
                    )
            except Exception as e:
                print(f"[{job_id[:8]}] ASM inventory error: {e}", flush=True)

        # Persist the first-class application graph (routes, objects, producer/
        # consumer links, auth boundaries, sensitive fields). Best-effort.
        if target_id and not error:
            try:
                g = await persist_application_graph(target_id, scan_id, result)
                if g:
                    print(f"[{job_id[:8]}] application graph: {g.get('nodes', 0)} nodes, "
                          f"{g.get('edges', 0)} edges", flush=True)
            except Exception as e:
                print(f"[{job_id[:8]}] application graph error: {e}", flush=True)

        # Incremental reachability GC: re-probe a bounded slice of the existing
        # inventory (least-recently-swept first) and retire phantom/dead endpoints
        # to 'gone' so they stop consuming test budget. Best-effort, bounded so it
        # adds little to scan time; successive scans rotate through the inventory.
        if target_id and not error:
            try:
                try:
                    _sweep_max = int(os.environ.get("ASM_SCAN_SWEEP_MAX") or 400)
                except (TypeError, ValueError):
                    _sweep_max = 400
                if _sweep_max > 0 and post_scan_probes_allowed(options):
                    async with db_pool.acquire() as conn:
                        _sw = await asm_inventory.sweep_endpoint_reachability(
                            conn, target, target_id, options, max_probe=_sweep_max
                        )
                    if _sw.get("probed"):
                        print(
                            f"[{job_id[:8]}] ASM reachability sweep: probed {_sw.get('probed', 0)}, "
                            f"reachable {_sw.get('reachable', 0)}, unreachable {_sw.get('unreachable', 0)}, "
                            f"retired {_sw.get('retired', 0)} to 'gone'",
                            flush=True,
                        )
            except Exception as e:
                print(f"[{job_id[:8]}] ASM reachability sweep error: {e}", flush=True)

        try:
            await finalize_ai_finding_retest(
                options=options,
                result=result,
                scan_id=scan_id,
                completed_at=completed_at,
                error=error,
            )
        except Exception as e:
            print(f"[{job_id[:8]}] finalize_ai_finding_retest error: {e}", flush=True)

        # Auto-retest severity-gated findings (separate from persistence)
        auto_retests = {"queued": 0, "skipped": 0}
        if target_id and findings and not error:
            try:
                auto_retests = await queue_auto_retests_for_scan(scan_id, target_id, target)
            except Exception as e:
                print(f"[{job_id[:8]}] auto-retest error: {e}", flush=True)

        # Update Redis
        status = 'failed' if error else 'completed'
        job_key = f"job:{job_id}"
        r.hset(job_key, mapping={
            'status': status,
            'result_path': filepath,
            'score': str(score) if score else 'N/A',
            'grade': str(grade) if grade else 'N/A',
            'completed_at': completed_at.isoformat(),
            'progress': '100',
            'current_phase': status,
            'auto_retests_queued': str(auto_retests.get("queued", 0)),
        })
        r.expire(job_key, 86400)

        if device_target_id and (options or {}).get("run_kind") == "device_posture":
            final_posture = result.get("device_posture") if isinstance(result.get("device_posture"), dict) else {}
            imported = final_posture.get("imported_request_assessment") if isinstance(final_posture.get("imported_request_assessment"), dict) else {}
            _append_device_activity(
                scan_id,
                kind="error" if error else "complete",
                phase=status,
                message="Device scan failed" if error else "Device scan completed",
                progress=100,
                details={
                    "status": status,
                    "confirmed_services": len(final_posture.get("services") or []),
                    "web_origins": len(final_posture.get("web_origins") or []),
                    "executed_requests": int(imported.get("executed") or 0),
                    "skipped_requests": int(imported.get("skipped") or 0),
                    "findings_count": len(findings),
                    "error_type": str(error)[:100] if error else None,
                },
            )

        print(
            f"[{job_id[:8]}] Completed: {target} | Score: {score} | Grade: {grade} | "
            f"Findings: {len(findings)} (saved: {saved_count}) | AutoRetests: {auto_retests.get('queued', 0)}",
            flush=True,
        )
    finally:
        # Cancellation can interrupt before the normal drain. Reset the process-local
        # capture even when no database work is safe during cancellation.
        http_archive.reset_scan_capture(scanner_http_capture, capture_started)
        stop_heartbeat.set()
        heartbeat_thread.join(timeout=max(1.0, HEARTBEAT_INTERVAL_SECONDS / 2))


async def process_discovery_job(job_data: dict):
    """Process a discovery job."""
    job_id = job_data.get('job_id', 'unknown')
    discovery_id = job_data.get('discovery_id')
    root_domain = job_data.get('root_domain')

    print(f"[{job_id[:8]}] Starting discovery: {root_domain}", flush=True)

    r = get_redis()
    now = utc_now()

    # Update status
    r.hset(f"job:{job_id}", mapping={'status': 'running', 'started_at': now.isoformat()})

    async with db_pool.acquire() as conn:
        await conn.execute("""
            UPDATE discovery_runs SET status = 'running', started_at = $1
            WHERE id = $2
        """, now, uuid.UUID(discovery_id))

    # Run discovery with bounded DNS planning and guaranteed terminal state on error
    result, dns_plan, error = await _run_bounded_discovery(
        run_discovery, target_resolution, root_domain, deadline_seconds=120.0,
    )

    completed_at = utc_now()
    error = await _persist_discovery_result(
        db_pool,
        target_resolution,
        discovery_id=str(discovery_id),
        root_domain=root_domain,
        result=result,
        dns_plan=dns_plan,
        error=error,
        completed_at=completed_at,
    )

    job_key = f"job:{job_id}"
    r.hset(job_key, mapping={
        'status': 'failed' if error else 'completed',
        'completed_at': completed_at.isoformat()
    })
    # Expire completed/failed job keys after 24 hours
    r.expire(job_key, 86400)

    print(f"[{job_id[:8]}] Discovery {'failed' if error else 'completed'}: {root_domain} | Found: {result.get('total', 0)} subdomains", flush=True)


# ===========================================================================
# Parallel scan orchestration: plan -> shards -> merge (scatter-gather).
# See docs/dast-asm-architecture.md and api/parallel_scan.py.
# ===========================================================================

def _as_report_dict(value) -> dict | None:
    """Decode a scans.result column (asyncpg may return JSONB as str or dict)."""
    if value is None:
        return None
    if isinstance(value, dict):
        return value
    if isinstance(value, (bytes, bytearray)):
        value = value.decode()
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (ValueError, TypeError):
            return None
    return None


def _asm_scan_options_for_auth_state(
    options: dict[str, Any],
    auth_state: Any,
    *,
    check_family: str | None = None,
) -> dict[str, Any] | None:
    """Scope scan options to the auth identity claimed from ASM inventory.

    Returning None means the endpoint was discovered under an auth state that
    the current target options can no longer reproduce; testing it anonymously
    would corrupt coverage and BOLA/IDOR results.
    """
    state = asm_inventory.normalize_auth_state(auth_state)
    base = dict(options or {})
    if asm_inventory.normalize_auth_state(base.get("auth_state")) == state:
        if state == "anonymous":
            return parallel_scan._apply_auth_state(base, state)
        if (
            any(base.get(k) for k in parallel_scan._PRIMARY_AUTH_KEYS)
            or parallel_scan._managed_auth_refs(base, "user1")
        ):
            return base
    if state not in parallel_scan.available_auth_states(base):
        return None
    if state == "user1" and asm_inventory.normalize_check_family(check_family) == "bola":
        # BOLA is a cross-principal check. A user1-scoped inventory batch still
        # needs the secondary identity so the scanner can compare user1 vs user2.
        scoped = dict(base)
        scoped["auth_state"] = state
        return scoped
    return parallel_scan._apply_auth_state(base, state)


def _active_endpoint_attempts_from_report(report: dict | None) -> list[dict[str, Any]]:
    active = (report or {}).get('active_checks') if isinstance(report, dict) else None
    schema_version = endpoint_attempt_schema_from_report(report)
    attempts = active.get('endpoint_attempts') if isinstance(active, dict) else None
    if not isinstance(attempts, list):
        return []
    out: list[dict[str, Any]] = []
    for attempt in attempts:
        normalized = normalize_endpoint_attempt(attempt, schema_version=schema_version)
        if normalized:
            out.append(normalized)
    return out


def _authenticated_endpoint_worklists_from_report(
    report: dict | None,
) -> dict[str, list[str]]:
    """Return response-backed endpoint worklists for explicitly observed principals.

    This is deliberately conservative: only declared endpoint-attempt telemetry,
    distinct source/attacker principals, and a successful response for that exact
    principal are accepted.  A completed 404/405 guess must never become durable
    authenticated coverage.
    """
    grouped: dict[str, list[str]] = {}
    seen: dict[str, set[str]] = {}

    def add(state_value: Any, status_value: Any, endpoint: str) -> None:
        state = asm_inventory.normalize_auth_state(state_value)
        if state == "anonymous":
            return
        try:
            status_code = int(status_value or 0)
        except (TypeError, ValueError):
            return
        if not 200 <= status_code < 400:
            return
        state_seen = seen.setdefault(state, set())
        if endpoint in state_seen:
            return
        state_seen.add(endpoint)
        grouped.setdefault(state, []).append(endpoint)

    for attempt in _active_endpoint_attempts_from_report(report):
        if str(attempt.get("status") or "").lower() not in {"completed", "partial"}:
            continue
        endpoint = str(attempt.get("custom_endpoint") or "").strip()
        source_principal = str(attempt.get("source_principal") or "").strip()
        attacker_principal = str(attempt.get("attacker_principal") or "").strip()
        if (
            not endpoint
            or not source_principal
            or not attacker_principal
            or source_principal == attacker_principal
        ):
            continue
        add(source_principal, attempt.get("owner_status"), endpoint)
        add(
            attacker_principal,
            attempt.get("attacker_status")
            if attempt.get("attacker_status") is not None
            else attempt.get("attacker_listing_status"),
            endpoint,
        )
    return grouped


def _active_endpoint_telemetry_present(report: dict | None) -> bool:
    active = (report or {}).get('active_checks') if isinstance(report, dict) else None
    if not isinstance(active, dict):
        return False
    if endpoint_attempt_schema_from_report(report) is None:
        return False
    return bool(active.get('per_endpoint_telemetry')) or isinstance(active.get('endpoint_attempts'), list)


try:
    from scan.asm_batch_helpers import (
        canonical_v2_asm_batch_completed as _canonical_v2_asm_batch_completed,
        handle_rate_deferral_leases as _handle_rate_deferral_leases,
        harvest_asm_batch_worklist as _harvest_asm_batch_worklist,
        mark_inventory_gap as _mark_inventory_gap,
        maybe_fail_unadmittable_canonical_batch as _maybe_fail_unadmittable_canonical_batch,
        persist_discovery_result as _persist_discovery_result,
        record_canonical_v2_asm_evidence as _record_canonical_v2_asm_evidence,
        release_canonical_lease_best_effort as _release_canonical_lease_best_effort,
        resolve_worker_authz_routes as _resolve_worker_authz_routes,
        run_bounded_discovery as _run_bounded_discovery,
    )
except ModuleNotFoundError:
    from api.scan.asm_batch_helpers import (
        canonical_v2_asm_batch_completed as _canonical_v2_asm_batch_completed,
        handle_rate_deferral_leases as _handle_rate_deferral_leases,
        harvest_asm_batch_worklist as _harvest_asm_batch_worklist,
        mark_inventory_gap as _mark_inventory_gap,
        maybe_fail_unadmittable_canonical_batch as _maybe_fail_unadmittable_canonical_batch,
        persist_discovery_result as _persist_discovery_result,
        record_canonical_v2_asm_evidence as _record_canonical_v2_asm_evidence,
        release_canonical_lease_best_effort as _release_canonical_lease_best_effort,
        resolve_worker_authz_routes as _resolve_worker_authz_routes,
        run_bounded_discovery as _run_bounded_discovery,
    )


def _ledger_status_from_endpoint_attempt(attempt: dict[str, Any]) -> tuple[str, str | None]:
    status = str(attempt.get('status') or '').strip().lower()
    reason = attempt.get('budget_exhausted_reason') or attempt.get('skip_reason')
    if status == 'completed':
        return 'completed', None
    if reason in {'time_budget', 'time_budget_exhausted'}:
        return 'timeout', str(reason)
    if reason in {'auth_missing', 'auth_failed'}:
        return str(reason), str(reason)
    if reason == 'rate_limited':
        return 'rate_limited', 'rate_limited'
    if status == 'cancelled' or reason == 'cancelled' or attempt.get('cancelled'):
        return 'partial', 'cancelled'
    if status == 'failed':
        return 'error', str(attempt.get('error_summary') or reason or 'failed')
    if status == 'blocked':
        return 'partial', str(reason or 'blocked')
    if status == 'skipped':
        return 'partial', str(reason or 'skipped')
    if status in {'partial', 'started'}:
        return 'partial', str(reason or 'partial')
    return 'partial', str(reason or status or 'partial')


def _apply_campaign_coverage_rollup(
    merged: dict[str, Any],
    campaign_coverage: dict[str, Any],
    worklist_meta: dict[str, Any] | None = None,
) -> bool:
    """Overlay parent smart coverage with campaign attempt-ledger facts."""
    if not isinstance(campaign_coverage, dict) or int(campaign_coverage.get('attempted') or 0) <= 0:
        return False
    agg_cov = dict(merged.get('smart_coverage') or {})
    assignment_rollup = agg_cov.get('endpoints')
    if assignment_rollup:
        agg_cov['endpoint_assignment_rollup'] = assignment_rollup
    agg_cov['endpoints'] = campaign_coverage
    agg_cov['coverage_basis'] = 'attempt_ledger'
    # Carry the worklist-truncation facts so a capped worklist is not presented as
    # full coverage (endpoints beyond the cap were discovered but never tested).
    if isinstance(worklist_meta, dict) and worklist_meta.get('truncated'):
        agg_cov['worklist_truncated'] = True
        agg_cov['worklist_raw_discovered'] = worklist_meta.get('raw_discovered')
        agg_cov['worklist_tested_cap'] = worklist_meta.get('cap')
    merged['smart_coverage'] = agg_cov
    return True


def _merge_finding_matches_family(finding: dict[str, Any], family: str | None) -> bool:
    rules = FOCUSED_MERGE_FAMILY_RULES.get(str(family or ""))
    if not rules or not isinstance(finding, dict):
        return False
    tool = str(finding.get("tool") or "").lower()
    cwe = str(finding.get("cwe") or "").upper()
    title = str(finding.get("title") or "").lower()
    type_name = str(finding.get("type") or "").lower()
    return (
        tool in rules["tools"]
        or cwe in rules["cwes"]
        or any(marker in title for marker in rules["title_markers"])
        or any(marker in type_name for marker in rules["title_markers"])
    )


def _focused_family_from_parent_options(parent_options: dict[str, Any]) -> str | None:
    raw_families = parent_options.get("coverage_check_families")
    if isinstance(raw_families, list):
        families = [
            asm_inventory.normalize_check_family(f)
            for f in raw_families
            if asm_inventory.normalize_check_family(f) != "all"
        ]
        if len(set(families)) == 1:
            return families[0]
    for key in ("check_family", "asm_check_family", "coverage_attempt_family"):
        family = asm_inventory.normalize_check_family(parent_options.get(key))
        if family and family != "all":
            return family
    return None


def _recompute_focused_parent_result(
    merged: dict[str, Any],
    union_findings: list[dict[str, Any]],
    family: str | None,
) -> tuple[int | None, str | None]:
    """Rebuild focused-family parent grade from the merged finding set."""
    family = asm_inventory.normalize_check_family(family)
    if not family or family == "all":
        return None, None
    result = merged.setdefault("result", {})
    if not isinstance(result, dict):
        result = {}
        merged["result"] = result

    focused_findings = [
        f for f in union_findings
        if isinstance(f, dict) and _merge_finding_matches_family(f, family)
    ]
    # One scorer, one band table. This path used to carry a third weight table and its own
    # D>=55 bands, so the same findings rendered a different letter depending on whether a
    # focused-family parent or the canonical finalizer produced the row.
    focused_risk = scan_scoring.risk(focused_findings)
    score, grade = focused_risk["score"], focused_risk["grade"]

    notes = scan_scoring.severity_notes(focused_findings)

    result.update({
        "score": score,
        "grade": grade,
        "notes": notes,
        "summary": (
            f"Focused {family.upper()} Scan Grade: {grade} "
            f"({score}/100) - {len(focused_findings)} in-scope issue(s) found"
        ),
        "focused_active_scope": True,
        "focused_family": family,
        "focused_context_findings": max(0, len(union_findings) - len(focused_findings)),
        "score_reasons": focused_risk["reasons"],
        "risk_score": score,
        "risk_grade": grade,
        "score_policy": scan_scoring.SCORE_POLICY,
        # Previously hardcoded True, which overrode whatever reliability the underlying
        # merge had determined and made a partial focused scan look fully covered.
        "grade_reliable": bool(merged.get("result", {}).get("grade_reliable", True)),
    })
    for stale_key in ("grade_warning", "coverage_issues", "original_grade"):
        result.pop(stale_key, None)
    return score, grade


async def _record_endpoint_telemetry_attempts(
    conn,
    *,
    target_id: str,
    attempts: list[dict[str, Any]],
    scan_id: str | None = None,
    parent_scan_id: str | None = None,
    campaign_id: str | None = None,
    worker_id: str | None = None,
    auth_state: str = 'anonymous',
    check_family: str = 'all',
    started_at: datetime | None = None,
    completed_at: datetime | None = None,
    source: str,
    replace_existing: bool = False,
    owned_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Persist scanner-proven endpoint attempts and return resolved IDs by status."""
    completed_ids: list[Any] = []
    partial_ids: list[Any] = []
    error_ids: list[Any] = []
    written = 0
    for attempt in attempts:
        custom_endpoint = attempt.get('custom_endpoint')
        if not custom_endpoint:
            continue
        endpoint_ids = await asm_inventory.endpoint_ids_for_worklist(
            conn,
            target_id,
            [custom_endpoint],
            auth_state=auth_state,
        )
        if owned_ids is not None:
            endpoint_ids = [eid for eid in endpoint_ids if str(eid) in owned_ids]
        if not endpoint_ids:
            continue
        status, error_summary = _ledger_status_from_endpoint_attempt(attempt)
        attempted_count = int(attempt.get('attempted_params_count') or 0)
        completed_count = int(attempt.get('completed_params_count') or 0)
        written += await asm_inventory.record_endpoint_attempts(
            conn,
            endpoint_ids,
            scan_id=scan_id,
            parent_scan_id=parent_scan_id,
            campaign_id=campaign_id,
            worker_id=worker_id,
            auth_state=auth_state,
            check_family=check_family,
            started_at=started_at,
            completed_at=completed_at,
            status=status,
            attempted_params_count=attempted_count,
            completed_params_count=completed_count,
            error_summary=error_summary,
            scanner_telemetry_json={
                'source': source,
                'per_endpoint_telemetry': True,
                'endpoint_attempt': attempt,
            },
            replace_existing=replace_existing,
        )
        if status == 'completed':
            completed_ids.extend(endpoint_ids)
        elif status == 'error':
            error_ids.extend(endpoint_ids)
        else:
            partial_ids.extend(endpoint_ids)
    return {
        'written': written,
        'completed_ids': completed_ids,
        'partial_ids': partial_ids,
        'error_ids': error_ids,
    }


def _canonical_parent_scan_job(value: Any) -> CanonicalScanJob | None:
    if not isinstance(value, Mapping):
        return None
    try:
        return (
            CanonicalScanJob.from_queue_payload(value)
            if any(key in value for key in ("type", "placement", "attempt", "plan_version"))
            else CanonicalScanJob.from_payload(value)
        )
    except CanonicalScanJobError as exc:
        raise ExecutionScopeError(
            f"parallel orchestration lost canonical Scan authority: {exc}"
        ) from exc


def _canonicalize_shard_options(
    parent_job: CanonicalScanJob, options: Mapping[str, Any],
) -> dict[str, Any]:
    """Keep planner specialization while restoring immutable parent authority fields."""
    child_options = dict(options)
    for key in ("scan_type", "quick", "thorough"):
        child_options.pop(key, None)
    child_options.update(parent_job.execution_plan.option_metadata())
    active = parent_job.execution_plan.policy.active_testing
    child_options.update({
        "active": active,
        "network_discovery": parent_job.execution_plan.policy.network_discovery,
        "subfinder": parent_job.execution_plan.policy.subdomain_discovery,
    })
    return child_options


_PARALLEL_PRIVATE_AUTH_KEYS = frozenset({
    "auth_header", "auth_cookies", "auth_headers_json", "login_username",
    "login_password", "login_url", "login_extra_fields", "auto_auth",
    "auth_scenario_json", "user2_header", "user2_cookies",
})
_PARALLEL_LEGACY_BEHAVIOR_KEYS = frozenset({
    "auth_state_shards", "coverage_allocation", "dynamic_coverage_allocation",
    "coverage_dynamic_batch_size", "coverage_dynamic_max_batches",
    "coverage_dynamic_worker", "coverage_dynamic_campaign_only",
    "coverage_max_shards", "coverage_per_shard_cap", "coverage_family_aware",
    "thorough_params", "sqli", "xss",
})


def _canonical_parallel_principal_lanes(
    options: Mapping[str, Any],
    *,
    scheduling_hint: str,
    parent_action_plan: ScanActionPlan,
) -> tuple[ParallelPrincipalLane, ...]:
    """Translate admitted opaque profile refs once at the compatibility edge."""
    refs = [
        dict(item) for item in options.get("credential_profile_refs") or ()
        if isinstance(item, Mapping)
    ]
    by_lane = {
        str(item.get("scan_lane") or "").strip().lower(): str(
            item.get("profile_id") or ""
        ).strip()
        for item in refs
        if str(item.get("scan_lane") or "").strip().lower()
        in {"primary", "secondary"}
        and str(item.get("profile_id") or "").strip()
    }
    comparison = ParallelPrincipalLane(
        "comparison", tuple(by_lane[name] for name in ("primary", "secondary") if name in by_lane),
    ) if by_lane else ParallelPrincipalLane("anonymous")
    split_states = bool(options.get("auth_state_shards"))
    if scheduling_hint == "auth_split":
        return (
            ParallelPrincipalLane("anonymous"),
            comparison,
        ) if comparison.name == "comparison" else (comparison,)
    if not split_states:
        return (comparison,)
    lanes: list[ParallelPrincipalLane] = [ParallelPrincipalLane("anonymous")]
    for name in ("primary", "secondary"):
        if name in by_lane:
            lanes.append(ParallelPrincipalLane(name, (by_lane[name],)))
    needs_comparison = any(
        action.capability_name.startswith("authz.")
        for action in parent_action_plan.actions
    )
    if needs_comparison and comparison.name == "comparison":
        lanes.append(comparison)
    return tuple(lanes)


def _canonical_parallel_placements(
    options: Mapping[str, Any], *, worker_count: int,
) -> tuple[ParallelPlacementCapacity, ...]:
    routing = (
        dict(options.get("placement"))
        if isinstance(options.get("placement"), Mapping) else {"node_scope": "local"}
    )
    node_scope = str(routing.get("node_scope") or "").strip().lower()
    name = "local" if node_scope in {"", "local"} else "broker"
    # Placement capacity is concurrent execution authority. Durable child
    # partitions may outnumber it and are then drained sequentially by the
    # per-parent leased shard semaphore.
    capacity = max(1, int(worker_count or 0) or 1)
    return (ParallelPlacementCapacity(name, capacity, routing),)


def _parallel_executor_projection(
    parent_options: Mapping[str, Any],
    *,
    child: Any,
    credential_refs_by_id: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any]:
    """Project a typed child into non-authoritative legacy executor switches."""
    projected = copy.deepcopy(dict(parent_options))
    partitioned_input_keys = {
        "endpoint_manifest_id", "endpoint_manifest_ref",
        "candidate_manifest_ref", "request_candidate_manifest_ref",
        "request_manifest_refs", "request_collections",
    }
    for key in tuple(projected):
        lowered = str(key).strip().lower()
        if (
            key in parallel_scan.PARALLEL_OPTION_KEYS
            or key in _PARALLEL_PRIVATE_AUTH_KEYS
            or lowered == "custom_budget"
            or lowered == "resolved_budget"
            or lowered == "exploit_depth"
            or lowered == "no_early_stop"
            or lowered == "exhaustive"
            or (
                lowered == "budget_profile"
                and str(projected.get(key) or "").strip().lower() == "exhaustive"
            )
            or lowered.startswith("smart_")
            or key in partitioned_input_keys
            or lowered in _PARALLEL_LEGACY_BEHAVIOR_KEYS
        ):
            projected.pop(key, None)
    profile_ids = set(child.principal_lane.credential_profile_ids)
    projected["credential_profile_refs"] = [
        dict(credential_refs_by_id[profile_id])
        for profile_id in child.principal_lane.credential_profile_ids
        if profile_id in credential_refs_by_id
    ]
    projected["parallel_principal_lane"] = child.principal_lane.name
    projected["auth_state"] = {
        "primary": "user1",
        "secondary": "user2",
        "comparison": "user1",
        "service": "user1",
    }.get(child.principal_lane.name, "anonymous")
    projected["parallel_placement_name"] = child.placement.name
    projected["placement"] = dict(child.placement.routing)
    projected["parallel_backbone"] = child.role == "global"
    projected["parallel_stage"] = (
        "global_backbone" if child.role == "global" else "endpoint_partition"
    )
    projected["skip_global_checks"] = child.role != "global"
    projected["focused_endpoints_only"] = child.role != "global"
    projected["zero_rediscovery"] = child.role != "global"
    if child.role == "endpoint":
        projected["custom_endpoints"] = list(child.endpoints)
    else:
        projected.pop("custom_endpoints", None)
    if len(child.family_scope) == 1:
        projected["coverage_attempt_family"] = child.family_scope[0]
    else:
        projected.pop("coverage_attempt_family", None)
    projected["parallel_family_scope"] = list(child.family_scope)
    if not profile_ids:
        projected.pop("credential_profile_refs", None)
    return projected


def _canonical_shard_job(
    parent_job: CanonicalScanJob,
    *,
    child_id: str,
    child_job_id: str,
    child_options: Mapping[str, Any],
    shard_label: str,
    shard_index: int,
    shard_count: int,
    parallel_discovery: bool = False,
    parallel_worker_count: int = 0,
) -> tuple[CanonicalScanJob, dict[str, Any], dict[str, Any]]:
    """Freeze one private child row and its secret-free canonical queue envelope."""
    options = _canonicalize_shard_options(parent_job, child_options)
    options["queue_handoff_confirmed"] = False
    authority = ScanShardAuthority(
        parent_scan_id=parent_job.scan_id,
        parent_execution_plan_digest=parent_job.execution_plan.digest,
        options_digest=scan_job_options_digest(options),
        shard_index=shard_index,
        shard_count=shard_count,
        shard_label=shard_label,
        parallel_discovery=parallel_discovery,
        sub_budget=derive_scan_shard_budget(options, parent_job.execution_plan.budget),
    )
    options["canonical_shard_authority"] = authority.payload()
    collections = options.get("request_collections")
    credentials = options.get("credential_profile_refs")
    child_job = CanonicalScanJob.create(
        job_id=child_job_id,
        scan_id=child_id,
        target=parent_job.target,
        execution_plan=parent_job.execution_plan,
        request_collections=admitted_request_collection_job_refs(
            [dict(item) for item in collections if isinstance(item, Mapping)]
            if isinstance(collections, list) else []
        ),
        credential_profile_ids=admitted_credential_profile_ids(
            [dict(item) for item in credentials if isinstance(item, Mapping)]
            if isinstance(credentials, list) else []
        ),
        endpoint_manifest_id=(
            str(options.get("endpoint_manifest_id") or "")
            or parent_job.endpoint_manifest_id
        ),
        shard=authority,
    )
    placement = options.get("placement")
    queue_payload = child_job.queue_payload(
        placement=placement if isinstance(placement, Mapping) else None,
    )
    queue_payload.update({
        "type": parallel_scan.SHARD_JOB_TYPE,
        "attempt": 1,
        "plan_version": parallel_scan.PLAN_VERSION,
    })
    if parallel_worker_count:
        queue_payload["parallel_worker_count"] = min(
            max(1, int(parallel_worker_count)),
            parent_job.execution_plan.budget.max_workers,
        )
    CanonicalScanJob.from_queue_payload(queue_payload)
    return child_job, options, queue_payload


def _compile_parallel_child_action_plan(
    child_job: CanonicalScanJob,
    child_options: Mapping[str, Any],
) -> ScanActionPlan:
    """Compile one shard-owned action graph against its immutable sub-budget."""
    if child_job.shard is None:
        raise ExecutionScopeError(
            "parallel child action planning requires shard authority"
        )
    if child_job.shard.parallel_discovery:
        action_scope = "discovery"
    else:
        # The partition is the single authority for a child's compiled scope.
        # Deriving it a second time here is what let the backbone drift out of
        # the ownership set the compiler asserts.
        action_scope = str(
            child_options.get("parallel_action_partition_scope") or ""
        ).strip().lower()
        if not action_scope:
            action_scope = (
                "full"
                if child_options.get("parallel_action_partition_role") == "global"
                else "endpoint"
            )
    credential_refs = [
        dict(item)
        for item in child_options.get("credential_profile_refs") or ()
        if isinstance(item, Mapping)
    ]
    collection_refs = [
        dict(item)
        for item in child_options.get("request_collections") or ()
        if isinstance(item, Mapping)
    ]
    endpoint_ref = child_options.get("endpoint_manifest_ref")
    candidate_ref = child_options.get("candidate_manifest_ref")
    request_candidate_ref = child_options.get("request_candidate_manifest_ref")
    template_ref = child_options.get("template_manifest_ref")
    request_manifest_refs = child_options.get("request_manifest_refs")
    raw_family_scope = child_options.get("parallel_family_scope")
    if isinstance(raw_family_scope, list):
        family_scope = tuple(
            str(item).strip().lower() for item in raw_family_scope
            if str(item).strip() and str(item).strip().lower() != "all"
        )
    else:
        raw_family = str(
            child_options.get("coverage_attempt_family") or "all"
        ).lower()
        family_scope = () if raw_family in {"", "all"} else (raw_family,)
    raw_plan = ScanActionPlanCompiler().compile(
        scan_id=child_job.scan_id,
        execution_plan=child_job.execution_plan,
        # A child queue payload carries the PARENT execution plan with a shard
        # block bolted on, so batch shapes were sized to the parent ceiling and
        # allocation then rejected the result against the shard's own ledger:
        # "required Scan action verify.xss exceeds the plan budget:
        # {'http_requests': 483, 'tool_wall_seconds': 145}". Size the plan
        # against the ledger that will actually reserve it.
        ledger_limits=child_job.shard.sub_budget.ledger_limits(),
        target_binding=child_job.target,
        credential_profile_refs=credential_profile_action_refs(credential_refs),
        request_collection_refs=request_collection_action_refs(collection_refs),
        request_manifest_refs=(
            {
                str(key): dict(value)
                for key, value in request_manifest_refs.items()
                if isinstance(value, Mapping)
            }
            if isinstance(request_manifest_refs, Mapping) else None
        ),
        endpoint_manifest_ref=(
            dict(endpoint_ref) if isinstance(endpoint_ref, Mapping) else None
        ),
        candidate_manifest_ref=(
            dict(candidate_ref) if isinstance(candidate_ref, Mapping) else None
        ),
        request_candidate_manifest_ref=(
            dict(request_candidate_ref)
            if isinstance(request_candidate_ref, Mapping) else None
        ),
        template_manifest_ref=(
            dict(template_ref) if isinstance(template_ref, Mapping) else None
        ),
        shard_authority=child_job.shard.payload(),
        action_scope=action_scope,
        family_scope=family_scope,
        # A shard is an independently executed work unit. Freeze one offline,
        # report-only finalizer into its immutable plan so the merge stage gets
        # a durable shard report instead of an unterminated action graph.
        include_finalizer=True,
        action_budgets={},
    )
    try:
        return allocate_scan_action_plan(
            raw_plan,
            child_job.shard.sub_budget,
            assign_residual_to_finalizer=False,
            require_finalizer=True,
        ).plan
    except (ScanActionPlanError, ScanBudgetAllocationError) as exc:
        # A deterministic child-plan refusal is an execution-contract failure,
        # not a transient worker crash. Convert it at the compilation boundary
        # so process_job terminalizes the parent instead of leaving the Stream
        # lease pending for repeated delivery with a misleading UI state.
        raise ExecutionScopeError(
            f"canonical parallel child action plan rejected: {exc}"
        ) from exc


def _compile_parallel_child_work_manifests(
    *,
    child_scan_id: str,
    target_url: str,
    parent_job: CanonicalScanJob,
    child_options: Mapping[str, Any],
    selected_shard: int,
    endpoints: Sequence[Any],
    request_manifests_by_selection: Mapping[str, ScanWorkManifest] | None = None,
) -> tuple[dict[str, Any], tuple[ScanWorkManifest, ...]]:
    """Freeze exact value-free endpoint/candidate/request work for one shard."""
    manifest_options = dict(child_options)
    manifest_options["custom_endpoints"] = [str(item) for item in endpoints]
    sub_budget = derive_scan_shard_budget(
        manifest_options, parent_job.execution_plan.budget,
    )
    successful_empty = {"status": "success", "observations": []}
    surface = build_scan_surface_manifest(
        target_url=target_url,
        target=parent_job.target,
        options=manifest_options,
        collection_replay=successful_empty,
        subdomains=successful_empty,
        probe=successful_empty,
        crawl=successful_empty,
        content=successful_empty,
        max_endpoints=sub_budget.max_endpoints,
    )
    raw_auth_state = str(child_options.get("auth_state") or "anonymous").lower()
    auth_lane = (
        "primary" if raw_auth_state in {"primary", "user1", "authenticated"}
        else "secondary" if raw_auth_state in {"secondary", "user2"}
        else "anonymous"
    )
    endpoint_manifest = build_endpoint_manifest(
        scan_id=child_scan_id,
        target_binding_digest=parent_job.target.digest,
        surface_manifest=surface,
        source_action_ids=("parallel.plan",),
        auth_lane=auth_lane,
        selected_shard=selected_shard,
    )
    candidate_manifest = build_candidate_manifest(
        endpoint_manifest,
        source_action_ids=("parallel.plan",),
        allow_state_changing_http=bool(parent_job.execution_plan.policy.allow_state_changing_http),
        maximum=max(
            1,
            min(
                20_000,
                sub_budget.max_http_requests,
                sub_budget.max_endpoints * 64,
            ),
        ),
    )
    options = dict(child_options)
    options["endpoint_manifest_id"] = str(endpoint_manifest.manifest_id)
    options["endpoint_manifest_ref"] = endpoint_manifest.reference().canonical_dict()
    options["candidate_manifest_ref"] = candidate_manifest.reference().canonical_dict()
    manifests: list[ScanWorkManifest] = [endpoint_manifest, candidate_manifest]
    child_request_manifests = dict(request_manifests_by_selection or {})
    if child_request_manifests:
        original_refs = {
            str(item.get("selection_digest") or "").lower(): dict(item)
            for item in child_options.get("request_collections") or ()
            if isinstance(item, Mapping)
        }
        collection_refs: list[dict[str, Any]] = []
        request_refs: dict[str, dict[str, Any]] = {}
        projected_request_manifests: dict[str, ScanWorkManifest] = {}
        for selection_digest, request_manifest in sorted(
            child_request_manifests.items()
        ):
            original = original_refs.get(selection_digest)
            if original is None:
                raise ParallelScanInputError(
                    "parallel child request manifest lost its collection selection"
                )
            if request_manifest.kind is not ScanWorkManifestKind.REQUEST:
                raise ParallelScanInputError(
                    "parallel child request manifest has the wrong kind"
                )
            if request_manifest.target_binding_digest != parent_job.target.digest:
                raise ParallelScanInputError(
                    "parallel child request manifest escaped its target binding"
                )
            # Parent request manifests are the immutable selection authority, but
            # a child action may load only manifests owned by that exact child
            # scan. Project the value-free request references onto the child and
            # stamp the selected shard instead of reusing the parent reference.
            child_request_manifest = ScanWorkManifest(
                scan_id=child_scan_id,
                kind=ScanWorkManifestKind.REQUEST,
                target_binding_digest=request_manifest.target_binding_digest,
                source_action_ids=request_manifest.source_action_ids,
                entries=tuple({
                    **dict(entry),
                    "selected_shard": selected_shard,
                } for entry in request_manifest.entries),
                status=request_manifest.status,
                reason_code=request_manifest.reason_code,
            )
            projected_request_manifests[selection_digest] = (
                child_request_manifest
            )
            request_count = len(child_request_manifest.entries)
            if request_count < 1:
                raise ParallelScanInputError(
                    "parallel child request manifest is empty"
                )
            selector = dict(original.get("selector") or {})
            selector["max_requests"] = request_count
            if "limit" in selector:
                selector["limit"] = request_count
            original["selector"] = selector
            original["selected_requests"] = request_count
            original["selected_mutating_requests"] = sum(
                map(entry_is_mutating, child_request_manifest.entries)
            )
            collection_refs.append(original)
            request_refs[selection_digest] = (
                child_request_manifest.reference().canonical_dict()
            )
            manifests.append(child_request_manifest)
        options["request_collections"] = collection_refs
        options["request_manifest_refs"] = request_refs
        if sub_budget.max_state_changing_requests > 0:
            request_candidate_manifest = build_request_candidate_manifest(
                tuple(
                    projected_request_manifests[key]
                    for key in sorted(projected_request_manifests)
                ),
                source_action_ids=tuple(
                    action_id
                    for key in sorted(projected_request_manifests)
                    for action_id in projected_request_manifests[key].source_action_ids
                ),
                maximum=max(
                    1, min(2_000, sub_budget.max_state_changing_requests),
                ),
            )
            if request_candidate_manifest.entries:
                options["request_candidate_manifest_ref"] = (
                    request_candidate_manifest.reference().canonical_dict()
                )
                manifests.append(request_candidate_manifest)
            else:
                options.pop("request_candidate_manifest_ref", None)
        else:
            options.pop("request_candidate_manifest_ref", None)
    else:
        options["request_collections"] = []
        options.pop("request_manifest_refs", None)
        options.pop("request_candidate_manifest_ref", None)
    policy = parent_job.execution_plan.policy
    include = set(policy.include_families)
    exclude = set(policy.exclude_families)
    passive_selected = "nuclei_passive" in include and "nuclei_passive" not in exclude
    active_selected = "nuclei_active" in include and "nuclei_active" not in exclude
    if passive_selected or active_selected:
        template_manifest = build_canonical_scan_nuclei_template_manifest(
            scan_id=child_scan_id,
            target_binding_digest=parent_job.target.digest,
            include_active=policy.active_testing and active_selected,
            verify_template_ids=tuple(child_options.get("verify_templates") or ()),
        )
        options["template_manifest_ref"] = (
            template_manifest.reference().canonical_dict()
        )
        manifests.append(template_manifest)
    return options, tuple(manifests)


def _enqueue_parallel_discovery_continuation(
    redis_client,
    *,
    parent_id: str,
    discovery_scan_id: str,
    parallel_worker_count: int = 0,
    parent_queue_payload: Mapping[str, Any] | None = None,
) -> bool:
    """Wake the local planner exactly once after placed discovery is durable."""
    parent_job = _canonical_parent_scan_job(parent_queue_payload)
    if parent_job is None:
        raise CanonicalScanJobMaterializationError(
            "parallel continuation requires canonical parent Scan authority"
        )
    guard = parallel_scan.discovery_continue_guard_key(parent_id)
    payload = parent_job.payload()
    payload.update({
        'type': parallel_scan.PLAN_JOB_TYPE,
        'plan_stage': 'fanout',
        'discovery_scan_id': discovery_scan_id,
        'parallel_worker_count': min(
            max(0, int(parallel_worker_count or 0)),
            parent_job.execution_plan.budget.max_workers,
        ),
        'placement': {'node_scope': 'local'},
        'attempt': 1,
        'plan_version': parallel_scan.PLAN_VERSION,
    })
    CanonicalScanJob.from_queue_payload(payload)
    return parallel_scan.enqueue_continuation(redis_client, QUEUE_NAME, guard, payload, enqueue_job)


async def process_scan_plan_job(job_data: dict):
    """Plan stage: decompose a parent scan into shard jobs (or fall back to a
    standalone scan when there is nothing to parallelize)."""
    parent_id = job_data.get('scan_id')
    parent_job_id = job_data.get('job_id', 'unknown')
    target = job_data.get('target')
    options = job_data.get('options', {}) or {}
    canonical_parent_job = _canonical_parent_scan_job(
        job_data.get("_canonical_queue_payload")
    )
    if canonical_parent_job is None:
        raise CanonicalScanJobMaterializationError(
            "parallel planning requires a canonical Scan queue payload"
        )

    r = get_redis()
    now = utc_now()

    async with db_pool.acquire() as conn:
        row = await conn.fetchrow(
            "SELECT target_id, target_url, status, scan_role, options FROM scans WHERE id = $1",
            uuid.UUID(parent_id),
        )
    if not row:
        print(f"[{parent_id[:8]}] parent scan not found; plan job skipped", flush=True)
        return
    stage = (_as_report_dict(row.get('options')) or {}).get('parallel_stage')
    if row['status'] in ('completed', 'failed') or row.get('scan_role') == 'standalone' or stage in ('fanout', 'execution'):
        return
    if row['status'] == 'cancelled':
        print(f"[{parent_id[:8]}] parent scan already cancelled; plan job skipped", flush=True)
        r.hset(
            f"job:{parent_job_id}",
            mapping={'status': 'cancelled', 'progress': '100', 'current_phase': 'cancelled'},
        )
        r.expire(f"job:{parent_job_id}", 86400)
        return
    target_id = str(row['target_id']) if row and row['target_id'] else None
    target_url = (row['target_url'] if row else None) or target
    parent_action_plan: ScanActionPlan | None = None
    parent_authority_row: Mapping[str, Any] = row
    async with db_pool.acquire() as conn:
        authority_row = await conn.fetchrow(
            """
            SELECT budget_used_json, scan_action_plan_json,
                   scan_action_plan_digest,
                   scan_continuation_allocation_json,
                   scan_continuation_allocation_digest
            FROM scans WHERE id=$1
            """,
            uuid.UUID(parent_id),
        )
    if authority_row is None:
        raise ExecutionScopeError(
            "canonical parallel parent authority row is unavailable"
        )
    parent_authority_row = authority_row
    try:
        parent_action_plan = ScanActionPlan.from_dict(
            _as_report_dict(authority_row.get("scan_action_plan_json"))
        )
    except (ScanActionPlanError, TypeError, ValueError) as exc:
        raise ExecutionScopeError(
            "canonical parallel parent has no valid persisted action plan"
        ) from exc
    if (
        parent_action_plan.scan_id != parent_id
        or str(authority_row.get("scan_action_plan_digest") or "")
        != parent_action_plan.plan_digest
    ):
        raise ExecutionScopeError(
            "canonical parallel parent action-plan identity is inconsistent"
        )
    continuation_allocation: ScanContinuationAllocation | None = None
    raw_continuation = authority_row.get(
        "scan_continuation_allocation_json"
    )
    if raw_continuation is not None:
        try:
            continuation_allocation = ScanContinuationAllocation.from_dict(
                _as_report_dict(raw_continuation)
            )
        except (ScanContinuationError, TypeError, ValueError) as exc:
            raise ExecutionScopeError(
                "canonical parallel parent has an invalid continuation allocation"
            ) from exc
        if str(authority_row.get(
            "scan_continuation_allocation_digest"
        ) or "") != continuation_allocation.allocation_digest:
            raise ExecutionScopeError(
                "canonical parallel continuation allocation identity is inconsistent"
            )
    elif (
        canonical_parent_job.execution_plan.policy.active_testing
        and not any(
            action.action_id == "finalize.report"
            for action in parent_action_plan.actions
        )
    ):
        raise ExecutionScopeError(
            "canonical active parallel parent has no continuation allocation"
        )

    # Count the plan/discovery stage as a running job. This stage runs the discover-once
    # recon (coverage) and the fan-out planning before any shard exists; without marking
    # the job running here, queue "running" shows 0 during a parent's discovery phase and
    # only starts counting once shards spawn. Marked completed after fan-out (below), or
    # re-enqueued as a standalone scan in the not-worth-parallelizing branch.
    r.hset(
        f"job:{parent_job_id}",
        mapping={
            'status': 'running',
            'started_at': now.isoformat(),
            'heartbeat': now.isoformat(),
            'current_phase': 'planning',
        },
    )
    r.expire(f"job:{parent_job_id}", 86400)

    submitted_endpoints = tuple(sorted({
        str(item).strip()
        for item in options.get("custom_endpoints") or ()
        if isinstance(item, str) and str(item).strip()
    }))
    parallel_compiler = ParallelActionPlanCompiler()
    requested_strategy = parallel_compiler.resolve_strategy(
        canonical_parent_job.execution_plan,
        requested=options.get('shard_strategy') or 'auto',
        known_endpoint_count=len(submitted_endpoints),
    )
    plan_stage = str(job_data.get('plan_stage') or 'start')
    canonical_subdomain_discovery = bool(
        canonical_parent_job.execution_plan.policy.subdomain_discovery
    )
    canonical_network_discovery = bool(
        canonical_parent_job.execution_plan.policy.network_discovery
    )
    needs_placed_discovery = bool(
        (
            canonical_parent_job.execution_plan.policy.active_testing
            and not submitted_endpoints
        )
        or canonical_subdomain_discovery
        or canonical_network_discovery
    )

    # Discovery is executable target traffic, so it must honor the user's
    # placement. Create one ordinary shard job first; its durable result then
    # wakes a local-only continuation that performs pure planning and fan-out.
    # Canonical subdomain and network discovery use this stage even when endpoint
    # planning already has a custom worklist, preventing every endpoint shard
    # from repeating the same root-domain or address-bound capabilities.
    if (
        needs_placed_discovery
        and plan_stage == 'start'
    ):
        async with db_pool.acquire() as conn:
            existing_discovery = await conn.fetchrow(
                """
                SELECT id, job_id, status FROM scans
                WHERE parent_scan_id=$1 AND scan_role=$2
                ORDER BY created_at DESC LIMIT 1
                """,
                uuid.UUID(parent_id), parallel_scan.PARALLEL_DISCOVERY_ROLE,
            )
        if existing_discovery:
            existing_status = str(existing_discovery.get('status') or '')
            if existing_status in {'completed', 'failed'}:
                _enqueue_parallel_discovery_continuation(
                    r,
                    parent_id=parent_id,
                    discovery_scan_id=str(existing_discovery['id']),
                    parallel_worker_count=int(job_data.get('parallel_worker_count') or 0),
                    parent_queue_payload=job_data.get("_canonical_queue_payload"),
                )
            print(
                f"[{parent_id[:8]}] discovery stage already {existing_status or 'present'}; duplicate plan skipped",
                flush=True,
            )
            return
        discovery_id = str(uuid.uuid4())
        discovery_job_id = str(uuid.uuid4())
        discovery_opts = copy.deepcopy(dict(options))
        for key in tuple(discovery_opts):
            lowered = str(key).strip().lower()
            if (
                key in parallel_scan.PARALLEL_OPTION_KEYS
                or key in _PARALLEL_PRIVATE_AUTH_KEYS
                or lowered in {
                    "custom_budget", "resolved_budget", "exploit_depth",
                    "no_early_stop", "exhaustive",
                }
                or lowered.startswith("smart_")
            ):
                discovery_opts.pop(key, None)
        discovery_opts['parallel_discovery'] = True
        discovery_opts['parallel_stage'] = 'discovery'
        discovery_opts['skip_global_checks'] = True
        discovery_opts.pop('custom_endpoints', None)
        for key in (
            'check_family', 'asm_check_family', 'coverage_attempt_family',
            'coverage_family_aware', 'sqli', 'xss',
        ):
            discovery_opts.pop(key, None)
        discovery_opts["parallel_budget_partition"] = (
            parallel_compiler.discovery_budget(
                canonical_parent_job.execution_plan,
                include_network=canonical_network_discovery,
            ).payload()
        )
        discovery_job, discovery_opts, discovery_payload = _canonical_shard_job(
            canonical_parent_job,
            child_id=discovery_id,
            child_job_id=discovery_job_id,
            child_options=discovery_opts,
            shard_label='discovery',
            shard_index=-1,
            shard_count=0,
            parallel_discovery=True,
            parallel_worker_count=int(job_data.get('parallel_worker_count') or 0),
        )
        discovery_action_plan = _compile_parallel_child_action_plan(
            discovery_job, discovery_opts,
        )
        discovery_generation = 'v2'
        discovery_policy = canonical_parent_job.execution_plan.canonical_dict()['policy']
        discovery_budget = discovery_job.shard.sub_budget.payload()
        discovery_job_payload = discovery_job.payload()
        discovery_job_digest = discovery_job.payload_digest
        parent_options = dict(options)
        parent_options['parallel_strategy'] = requested_strategy
        parent_options['parallel_stage'] = 'discovery'
        parent_options[parallel_scan.PARALLEL_FANOUT_COMPLETE_KEY] = False
        parent_options[parallel_scan.PARALLEL_EXPECTED_SHARDS_KEY] = 0
        async with db_pool.acquire() as conn:
            async with conn.transaction():
                updated = await conn.execute(
                    """
                    UPDATE scans SET status='running', started_at=COALESCE(started_at, $1),
                        current_phase='parallel_discovery', progress=GREATEST(progress, 2),
                        options=$2
                    WHERE id=$3 AND scan_role='parent' AND status IN ('pending','queued','running')
                      AND COALESCE(options->>'parallel_stage','') NOT IN ('discovery','fanout','execution')
                    """,
                    now, json.dumps(parent_options), uuid.UUID(parent_id),
                )
                if updated.endswith('0'):
                    return
                await conn.execute(
                    """
                    INSERT INTO scans (
                        id, target_id, target_url, job_id, status, options, scan_type,
                        parent_scan_id, scan_role, shard_index, scan_generation,
                        policy_json, budget_json, scan_job_payload, scan_job_digest
                    ) VALUES ($1,$2,$3,$4,'pending',$5,$6,$7,$8,-1,$9,$10,$11,$12,$13)
                    """,
                    uuid.UUID(discovery_id),
                    uuid.UUID(target_id) if target_id else None,
                    target_url,
                    discovery_job_id,
                    json.dumps(discovery_opts),
                    "scan",
                    uuid.UUID(parent_id),
                    parallel_scan.PARALLEL_DISCOVERY_ROLE,
                    discovery_generation,
                    json.dumps(discovery_policy),
                    json.dumps(discovery_budget),
                    json.dumps(discovery_job_payload),
                    discovery_job_digest,
                )
                await PostgresScanActionStore().persist_plan(
                    conn, plan=discovery_action_plan,
                )
        # A lost Redis reply is not proof that the job was never published.
        # Recovery checks live queue membership before failing a pending row.
        enqueue_job(r, QUEUE_NAME, discovery_payload)
        async with db_pool.acquire() as conn:
            await conn.execute(
                """
                UPDATE scans SET status='queued',
                    options=jsonb_set(options, '{queue_handoff_confirmed}', 'true'::jsonb, true)
                WHERE id=$1 AND status='pending'
                """,
                uuid.UUID(discovery_id),
            )
        r.hset(
            f"job:{discovery_job_id}",
            mapping={'status': 'queued', 'target': target_url, 'current_phase': 'discovery'},
        )
        r.hset(
            f"job:{parent_job_id}",
            mapping={'status': 'running', 'progress': '2', 'current_phase': 'parallel_discovery'},
        )
        print(
            f"[{parent_id[:8]}] queued placed discovery stage {discovery_id[:8]}",
            flush=True,
        )
        return

    coverage_auth_states: list[str] = []
    coverage_allocation = 'static'
    harvested: list[str] = []
    harvest_meta: dict[str, Any] | None = None
    discovery_degraded_reason: str | None = None
    precreated_campaign_id: str | None = None
    discovery_scan_id = str(job_data.get('discovery_scan_id') or '').strip()
    discovery = None
    recon_result: dict[str, Any] = {}
    placed_subdomain_summary: dict[str, Any] | None = None
    placed_network_summary: dict[str, Any] | None = None
    harvested = list(submitted_endpoints)
    if discovery_scan_id:
        async with db_pool.acquire() as conn:
            discovery = await conn.fetchrow(
                """
                SELECT id, status, result, error_message, budget_used_json
                FROM scans
                WHERE id=$1 AND parent_scan_id=$2 AND scan_role=$3
                """,
                uuid.UUID(discovery_scan_id),
                uuid.UUID(parent_id),
                parallel_scan.PARALLEL_DISCOVERY_ROLE,
            )
        if not discovery or str(discovery.get('status') or '') not in {
            'completed', 'failed'
        }:
            print(
                f"[{parent_id[:8]}] discovery continuation arrived before terminal result",
                flush=True,
            )
            return
        recon_result = _as_report_dict(discovery.get('result')) or {}
        discovery_status = str(discovery.get('status') or '')
        async with db_pool.acquire() as conn:
            placed_subdomain, placed_network = await placed_discovery_stage_receipts(
                conn,
                scan_id=discovery_scan_id,
                root_domain=(
                    canonical_parent_job.target.allowed_root_domains[0]
                    if canonical_parent_job.target.allowed_root_domains else None
                ),
                addresses=canonical_parent_job.target.allowed_addresses,
                subdomain_enabled=canonical_subdomain_discovery,
                network_enabled=canonical_network_discovery,
                legacy_result=recon_result,
                error=discovery.get('error_message'),
            )
        placed_subdomain_summary = placed_subdomain or placed_subdomain_summary
        placed_network_summary = placed_network or placed_network_summary
        if discovery_status == 'failed':
            # A failed producer may still have durable, trustworthy partial output. Harvest it
            # and continue; coverage truth is reported separately from the parent run status.
            discovery_degraded_reason = str(
                discovery.get('error_message') or recon_result.get('error')
                or 'parallel discovery producer failed after partial output'
            )[:1000]
        max_worklist = canonical_parent_job.execution_plan.budget.max_endpoints
        # The placed discovery shard already executed target traffic. This
        # continuation only reads its durable result and plans self-contained
        # endpoint shards on the control plane.
        # Canonical first: the shard's own durable observations. The legacy report
        # harvest stays as the fallback for a producer that still emits V1 shape.
        async with db_pool.acquire() as conn:
            statuses, discovery_observations = await load_discovery_shard_receipts(
                conn, scan_id=discovery_scan_id,
            )
        # Authority is whether the shard recorded canonical discovery actions at
        # all -- not whether the render came back non-empty. The projection always
        # yields at least the bound origin, so keying the fallback off the result
        # would make the legacy path unreachable and hide a producer that emitted
        # the old shape behind a worklist of one.
        if statuses:
            discovered, harvest_meta = discovery_shard_endpoint_worklist(
                scan_id=discovery_scan_id,
                target=canonical_parent_job.target,
                target_url=target_url,
                options=options,
                action_statuses=statuses,
                observations=discovery_observations,
                max_endpoints=max_worklist,
            )
        else:
            discovered, harvest_meta = parallel_scan.harvest_endpoints_with_meta(
                recon_result, max_endpoints=max_worklist,
            )
        # Surface the worklist cap so "Full Coverage" never reports ~100% over a
        # silently truncated surface: endpoints beyond the cap were discovered but
        # will not be tested. (Recorded on parent_options where it is built below.)
        if harvest_meta['truncated']:
            print(f"[{parent_id[:8]}] coverage: WORKLIST TRUNCATED — discovered "
                  f"{harvest_meta['raw_discovered']} endpoints, testing only "
                  f"{harvest_meta['cap']} (cap). Raise custom_budget.active_worklist_max "
                  f"for full coverage.", flush=True)
        _raw_harvested = len(discovered)
        harvested = sorted({*harvested, *discovered})
        print(f"[{parent_id[:8]}] coverage: harvested {len(harvested)} endpoints from recon "
              f"({_raw_harvested} discovered)", flush=True)
    principal_lanes = _canonical_parallel_principal_lanes(
        options,
        scheduling_hint=requested_strategy,
        parent_action_plan=parent_action_plan,
    )
    coverage_auth_states = sorted({
        {
            "primary": "user1", "secondary": "user2",
            "comparison": "user1", "service": "user1",
        }.get(lane.name, "anonymous")
        for lane in principal_lanes
    })
    # Continuous ASM: the typed producer worklist is the richest endpoint
    # source. Persist it per explicit principal lane before scheduling.
    if target_id and harvested:
        try:
            async with db_pool.acquire() as conn:
                n = 0
                for auth_state in coverage_auth_states:
                    n += await asm_inventory.upsert_endpoints(
                        conn,
                        target_id,
                        harvested,
                        source='coverage_discovery',
                        auth_state=auth_state,
                        campaign_id=None,
                        scan_id=parent_id,
                    )
            print(
                f"[{parent_id[:8]}] ASM inventory: upserted {n} endpoint/auth rows from recon",
                flush=True,
            )
        except Exception as e:
            print(f"[{parent_id[:8]}] ASM inventory error: {e}", flush=True)

    default_request_lane = next(
        (
            lane.name for preferred in ("comparison", "primary", "service")
            for lane in principal_lanes if lane.name == preferred
        ),
        principal_lanes[0].name,
    )
    request_work = tuple(
        ParallelRequestWork(str(selection_digest), default_request_lane)
        for selection_digest in (
            options.get("request_manifest_refs") or {}
        )
        if isinstance(selection_digest, str)
    ) if isinstance(options.get("request_manifest_refs"), Mapping) else ()
    candidate_refs = tuple(
        dict(value)
        for key in (
            "candidate_manifest_ref", "request_candidate_manifest_ref",
        )
        for value in (options.get(key),)
        if isinstance(value, Mapping)
    )
    parent_parallel_plan = parallel_compiler.plan_parent(
        parent_execution_plan=canonical_parent_job.execution_plan,
        parent_action_plan=parent_action_plan,
        target_binding=canonical_parent_job.target,
        continuation_allocation=continuation_allocation,
        endpoint_manifest_entries=harvested,
        request_work=request_work,
        candidate_manifest_refs=candidate_refs,
        principal_lanes=principal_lanes,
        placements=_canonical_parallel_placements(
            options,
            worker_count=int(job_data.get('parallel_worker_count') or 0),
        ),
        scheduling_hint=requested_strategy,
        # Fan-out is only reached through the discovery continuation when a
        # placed discovery stage actually ran. Otherwise the backbone is still
        # the sole owner of discovery and must keep compiling it.
        discovery_owned_externally=(plan_stage == 'fanout'),
    )
    credential_refs_by_id = {
        str(item.get("profile_id") or ""): dict(item)
        for item in options.get("credential_profile_refs") or ()
        if isinstance(item, Mapping) and str(item.get("profile_id") or "")
    }
    plan = parallel_scan.ParallelPlan(
        strategy=parent_parallel_plan.scheduling_hint,
        shards=[
            parallel_scan.ShardSpec(
                index=child.index,
                label=child.label,
                options=_parallel_executor_projection(
                    options,
                    child=child,
                    credential_refs_by_id=credential_refs_by_id,
                ),
            )
            for child in parent_parallel_plan.children
        ],
        notes=list(parent_parallel_plan.notes),
    )
    for note in plan.notes:
        print(f"[{parent_id[:8]}] plan note: {note}", flush=True)

    # Not worth parallelizing -> run the parent as a normal standalone scan.
    force_parent = any(s.options.get('coverage_dynamic_worker') for s in plan.shards)
    if not plan.is_parallel and not force_parent:
        print(f"[{parent_id[:8]}] plan produced {plan.shard_count} shard; running standalone", flush=True)
        single_opts = (
            plan.shards[0].options if plan.shards
            else parallel_scan._base_child_options(options)
        )
        single_opts = _canonicalize_shard_options(
            canonical_parent_job, single_opts,
        )
        if discovery_degraded_reason:
            single_opts["coverage_status"] = "partial"
            single_opts["coverage_reasons"] = [discovery_degraded_reason]
            single_opts["coverage_discovery_scan_id"] = discovery_scan_id
        if placed_subdomain_summary is not None:
            single_opts['canonical_subdomain_discovery'] = (
                placed_subdomain_summary
            )
            single_opts['canonical_subdomain_discovery_source_scan_id'] = (
                discovery_scan_id
            )
        if placed_network_summary is not None:
            single_opts['canonical_network_discovery'] = placed_network_summary
            single_opts['canonical_network_discovery_source_scan_id'] = (
                discovery_scan_id
            )
        async with db_pool.acquire() as conn:
            changed = await conn.execute(
                """UPDATE scans SET scan_role = 'standalone', options = $1 WHERE id = $2
                   AND scan_role='parent' AND status IN ('pending','queued','running')
                   AND COALESCE(options->>'parallel_stage','') NOT IN ('fanout','execution')""",
                json.dumps(single_opts), uuid.UUID(parent_id),
            )
        if changed == "UPDATE 0":
            return
        canonical_source = job_data.get("_canonical_queue_payload")
        if not isinstance(canonical_source, Mapping):
            raise ExecutionScopeError(
                "parallel fallback lost canonical Scan authority"
            )
        try:
            parent_job = CanonicalScanJob.from_queue_payload(canonical_source)
            standalone_payload = parent_job.queue_payload(
                placement=(
                    single_opts.get("placement")
                    if isinstance(single_opts.get("placement"), Mapping) else None
                ),
            )
        except CanonicalScanJobError as exc:
            raise ExecutionScopeError(
                f"parallel fallback lost canonical Scan authority: {exc}"
            ) from exc
        enqueue_job(r, QUEUE_NAME, standalone_payload)
        return

    # Mark parent running and fan out child shard rows + jobs. Record the
    # resolved strategy on the parent options so the merge can report it.
    parent_options = dict(options)
    parent_options['parallel_strategy'] = plan.strategy
    if placed_subdomain_summary is not None:
        parent_options['canonical_subdomain_discovery'] = placed_subdomain_summary
        parent_options['canonical_subdomain_discovery_source_scan_id'] = (
            discovery_scan_id
        )
        if str(placed_subdomain_summary.get('status') or '') in {
            'blocked', 'failed', 'partial'
        }:
            parent_options['coverage_status'] = 'partial'
            coverage_reasons = [
                str(item) for item in parent_options.get('coverage_reasons') or []
            ]
            subdomain_reason = (
                "subdomain_discovery_"
                + str(placed_subdomain_summary.get('status') or 'failed')
            )
            if subdomain_reason not in coverage_reasons:
                coverage_reasons.append(subdomain_reason)
            parent_options['coverage_reasons'] = coverage_reasons
    if placed_network_summary is not None:
        parent_options['canonical_network_discovery'] = placed_network_summary
        parent_options['canonical_network_discovery_source_scan_id'] = (
            discovery_scan_id
        )
        if str(placed_network_summary.get('status') or '') in {
            'blocked', 'failed', 'partial'
        }:
            parent_options['coverage_status'] = 'partial'
            coverage_reasons = [
                str(item) for item in parent_options.get('coverage_reasons') or []
            ]
            network_reason = (
                "network_discovery_"
                + str(placed_network_summary.get('status') or 'failed')
            )
            if network_reason not in coverage_reasons:
                coverage_reasons.append(network_reason)
            parent_options['coverage_reasons'] = coverage_reasons
    if plan.strategy in {'coverage', 'coverage_family'}:
        parent_options['coverage_allocation'] = coverage_allocation
        if discovery_degraded_reason:
            parent_options['coverage_status'] = 'partial'
            coverage_reasons = [
                str(item) for item in parent_options.get('coverage_reasons') or []
            ]
            if discovery_degraded_reason not in coverage_reasons:
                coverage_reasons.append(discovery_degraded_reason)
            parent_options['coverage_reasons'] = coverage_reasons
        if harvest_meta is not None:
            # Surface the worklist cap so "Full Coverage" never reports ~100% over a
            # silently truncated surface (endpoints beyond the cap were discovered
            # but will not be tested).
            parent_options['coverage_worklist_raw_discovered'] = harvest_meta['raw_discovered']
            parent_options['coverage_worklist_cap'] = harvest_meta['cap']
            parent_options['coverage_worklist_truncated'] = harvest_meta['truncated']
        if harvested and coverage_auth_states:
            planned_families = {
                family
                for child in parent_parallel_plan.children
                if child.role == "endpoint"
                for family in (child.family_scope or ("all",))
            }
            parent_options['coverage_check_families'] = sorted(planned_families)
            family_multiplier = max(1, len(planned_families))
            parent_options['coverage_expected_attempts'] = len(harvested) * max(1, len(coverage_auth_states)) * family_multiplier
    campaign_id = None
    parent_options['parallel_stage'] = 'fanout'
    parent_options['parallel_fanout_started_at'] = utc_now_iso()
    parent_options[parallel_scan.PARALLEL_FANOUT_COMPLETE_KEY] = False
    parent_options[parallel_scan.PARALLEL_EXPECTED_SHARDS_KEY] = plan.shard_count
    planned_request_budget = 0
    backbone_request_budget = 0
    parent_options['parallel_planned_request_budget'] = planned_request_budget
    parent_options['parallel_backbone_request_budget'] = backbone_request_budget
    child_identities = tuple(
        (str(uuid.uuid4()), str(uuid.uuid4()), shard.index)
        for shard in plan.shards
    )
    if parent_action_plan is None:
        raise ExecutionScopeError(
            "canonical parallel planning lost parent action authority"
        )
    consumed_parent_budget = dict(
        _as_report_dict(parent_authority_row.get("budget_used_json")) or {}
    )
    if discovery is not None:
        for name, amount in dict(
            _as_report_dict(discovery.get("budget_used_json")) or {}
        ).items():
            try:
                consumed_parent_budget[name] = (
                    max(0, int(consumed_parent_budget.get(name) or 0))
                    + max(0, int(amount or 0))
                )
            except (TypeError, ValueError):
                continue
    try:
        parallel_action_partition = parallel_compiler.compile(
                parent_execution_plan=canonical_parent_job.execution_plan,
                parent_action_plan=parent_action_plan,
                target_binding=canonical_parent_job.target,
                child_specs=tuple(
                    child.compiler_spec(scan_id=child_id)
                    for child, (child_id, _job_id, _index) in zip(
                        parent_parallel_plan.children,
                        child_identities,
                        strict=True,
                    )
                ),
                consumed_budget=consumed_parent_budget,
                continuation_allocation=continuation_allocation,
                strategy=plan.strategy,
                available_worker_count=max(
                    len(parent_parallel_plan.children),
                    int(job_data.get('parallel_worker_count') or 0),
                ),
        )
    except ParallelActionPlanError as exc:
        raise ExecutionScopeError(
            f"canonical parallel action partition rejected: {exc}"
        ) from exc
    for shard, child_partition in zip(
        plan.shards, parallel_action_partition.children, strict=True,
    ):
        shard.options = dict(shard.options)
        shard.options.update({
                "parallel_action_partition_schema": (
                    parallel_action_partition.schema_version
                ),
                "parallel_action_partition_digest": (
                    parallel_action_partition.partition_digest
                ),
                "parallel_action_partition_role": child_partition.role,
                "parallel_action_partition_scope": child_partition.action_scope,
                "parallel_budget_partition": child_partition.budget.payload(),
                "skip_global_checks": child_partition.role != "global",
        })
    parent_options["parallel_parent_plan"] = parent_parallel_plan.canonical_dict()
    parent_options["parallel_parent_plan_digest"] = parent_parallel_plan.plan_digest
    parent_options["parallel_action_partition"] = (
        parallel_action_partition.canonical_dict()
    )
    parent_options["parallel_action_partition_digest"] = (
        parallel_action_partition.partition_digest
    )
    parent_options['parallel_planned_request_budget'] = sum(
        child.budget.max_http_requests
        for child in parallel_action_partition.children
    )
    parent_options['parallel_backbone_request_budget'] = next(
        child.budget.max_http_requests
        for child in parallel_action_partition.children
        if child.role == "global"
    )
    request_partitions: dict[int, Mapping[str, ScanWorkManifest]] = {}
    parent_request_manifests: tuple[ScanWorkManifest, ...] = ()
    if isinstance(
        parent_options.get("request_manifest_refs"), Mapping,
    ):
        parent_request_manifests = await _load_scan_continuation_request_manifests(
            scan_id=canonical_parent_job.scan_id,
            target_binding_digest=canonical_parent_job.target.digest,
            options=parent_options,
        )
        manifests_by_id = {
            str(manifest.manifest_id): manifest
            for manifest in parent_request_manifests
        }
        manifests_by_selection: dict[str, ScanWorkManifest] = {}
        for raw_digest, raw_ref in parent_options["request_manifest_refs"].items():
            if not isinstance(raw_ref, Mapping):
                raise ParallelScanInputError(
                    "parallel parent request manifest reference is invalid"
                )
            reference = ScanWorkManifestReference.from_dict(raw_ref)
            manifest = manifests_by_id.get(reference.manifest_id)
            if manifest is None or manifest.reference() != reference:
                raise ParallelScanInputError(
                    "parallel parent request manifest is unavailable"
                )
            manifests_by_selection[str(raw_digest).lower()] = manifest
        assigned_selections: set[str] = set()
        for child in parent_parallel_plan.children:
            if child.role != "endpoint":
                continue
            selected = {
                digest: manifests_by_selection[digest]
                for digest in child.request_selection_digests
                if digest in manifests_by_selection
            }
            if len(selected) != len(child.request_selection_digests):
                raise ParallelScanInputError(
                    "typed parallel request selection is unavailable"
                )
            if assigned_selections.intersection(selected):
                raise ParallelScanInputError(
                    "typed parallel request selection was assigned twice"
                )
            assigned_selections.update(selected)
            if selected:
                request_partitions[child.index] = selected
        if assigned_selections != set(manifests_by_selection):
            raise ParallelScanInputError(
                "typed parallel request work is incomplete"
            )

    child_jobs: list[
        tuple[
            str, str, dict[str, Any], dict[str, Any],
            CanonicalScanJob, ScanActionPlan,
            tuple[ScanWorkManifest, ...], int,
        ]
    ] = []
    child_work_assignments: dict[str, dict[str, Any]] = {}
    parent_allowed_family_scope = parallel_capability_family_scope(
        (
            *parallel_action_partition.allowed_parent_capabilities,
            *parallel_action_partition.allowed_continuation_capabilities,
        )
    )
    parent_collection_by_selection = {
        str(item.get("selection_digest") or "").lower(): dict(item)
        for item in options.get("request_collections") or ()
        if isinstance(item, Mapping)
        and str(item.get("selection_digest") or "").strip()
    }
    for shard, (child_id, child_job_id, identity_shard_index) in zip(
        plan.shards, child_identities, strict=True,
    ):
        if identity_shard_index != shard.index:
            raise ParallelScanInputError(
                "parallel child identity differs from its planned shard"
            )
        planned_child = parent_parallel_plan.children[shard.index]
        child_options = dict(shard.options)
        if planned_child.request_selection_digests:
            child_options["request_collections"] = [
                dict(parent_collection_by_selection[digest])
                for digest in planned_child.request_selection_digests
                if digest in parent_collection_by_selection
            ]
            if len(child_options["request_collections"]) != len(
                planned_child.request_selection_digests
            ):
                raise ParallelScanInputError(
                    "typed parallel child lost its collection reference"
                )
        assigned_endpoints = list(
            child_options.get("custom_endpoints") or ()
        )
        if child_options.get("parallel_backbone") is True:
            # The global child owns baseline and discovery only. Endpoint and
            # request work belongs exclusively to endpoint children.
            assigned_endpoints = []
        child_options, child_work_manifests = (
            _compile_parallel_child_work_manifests(
                child_scan_id=child_id,
                target_url=target_url,
                parent_job=canonical_parent_job,
                child_options=child_options,
                selected_shard=shard.index,
                endpoints=assigned_endpoints,
                request_manifests_by_selection=request_partitions.get(
                    shard.index,
                ),
            )
        )
        request_entries = [
            dict(entry)
            for manifest in child_work_manifests
            if manifest.kind is ScanWorkManifestKind.REQUEST
            for entry in manifest.entries
        ]
        child_work_assignment = build_parallel_work_assignment(
            endpoints=assigned_endpoints,
            request_entries=request_entries,
            work_manifest_refs=tuple(
                manifest.reference().canonical_dict()
                for manifest in child_work_manifests
            ) + tuple(
                dict(item) for item in planned_child.candidate_manifest_refs
            ),
            allowed_family_scope=parent_allowed_family_scope,
            work_scope={
                "principal_lane": planned_child.principal_lane.name,
                "family": "+".join(planned_child.family_scope) or "all",
            },
        )
        child_work_assignments[child_id] = child_work_assignment
        child_options["parallel_work_partition_digest"] = (
            child_work_assignment["work_partition_digest"]
        )
        child_job, child_options, payload = _canonical_shard_job(
            canonical_parent_job,
            child_id=child_id,
            child_job_id=child_job_id,
            child_options=child_options,
            shard_label=shard.label,
            shard_index=shard.index,
            shard_count=plan.shard_count,
            parallel_worker_count=int(job_data.get('parallel_worker_count') or 0),
        )
        child_action_plan = _compile_parallel_child_action_plan(
            child_job, child_options,
        )
        child_jobs.append((
            child_id, child_job_id, child_options, payload, child_job,
            child_action_plan, child_work_manifests, shard.index,
        ))

    if parallel_action_partition is not None:
        try:
            parent_work_assignment = merge_parallel_work_assignments(tuple(
                child_work_assignments.values()
            ))
            parent_options["parallel_action_partition_record"] = (
                parallel_action_partition.record({
                    child_id: child_action_plan
                    for (
                        child_id, _child_job_id, _child_options, _payload,
                        _child_job, child_action_plan, _child_work_manifests,
                        _shard_index,
                    ) in child_jobs
                },
                child_work_assignments=child_work_assignments,
                parent_work_assignment=parent_work_assignment,
                )
            )
        except ParallelActionPlanError as exc:
            raise ExecutionScopeError(
                f"canonical parallel child action plans rejected: {exc}"
            ) from exc

    # Publish barrier part 1: make the complete expected child set durable in one
    # transaction before any worker can observe a queue message.
    async with db_pool.acquire() as conn:
        async with conn.transaction():
            update_result = await conn.execute("""
                UPDATE scans SET status='running', started_at=COALESCE(started_at, $1),
                    current_phase=$2, progress=GREATEST(progress, 20), shard_count=$3,
                    options=$4
                WHERE id=$5 AND scan_role='parent' AND status IN ('pending','queued','running')
                  AND COALESCE(options->>'parallel_stage','') NOT IN ('fanout','execution')
            """, now, f'fanout:{plan.strategy}', plan.shard_count,
                 json.dumps(parent_options), uuid.UUID(parent_id))
            if update_result.endswith("0"):
                # Another planner already published this generation, or cancellation won.
                return
            for (
                child_id, child_job_id, child_options, payload, child_job,
                child_action_plan, child_work_manifests, shard_index,
            ) in child_jobs:
                child_plan = child_job.execution_plan.canonical_dict()
                await conn.execute("""
                    INSERT INTO scans (id, target_id, target_url, job_id, status, options,
                                       scan_type, parent_scan_id, scan_role, shard_index, shard_count,
                                       scan_generation, policy_json, budget_json,
                                       scan_job_payload, scan_job_digest)
                    VALUES ($1,$2,$3,$4,'pending',$5,$6,$7,'shard',$8,$9,$10,$11,$12,$13,$14)
                """, uuid.UUID(child_id),
                     uuid.UUID(target_id) if target_id else None,
                     target_url, child_job_id, json.dumps(child_options), 'scan',
                     uuid.UUID(parent_id), shard_index, plan.shard_count,
                     'v2',
                     json.dumps(child_plan['policy']),
                     json.dumps(
                         child_job.shard.sub_budget.payload()
                         if child_job.shard else {}
                     ),
                     json.dumps(child_job.payload()),
                     child_job.payload_digest)
                for child_manifest in child_work_manifests:
                    await PostgresScanManifestStore().persist(
                        conn, manifest=child_manifest,
                    )
                if child_action_plan is not None:
                    await PostgresScanActionStore().persist_plan(
                        conn, plan=child_action_plan,
                    )

    r.set(parallel_scan.shards_remaining_key(parent_id), plan.shard_count, ex=86400)
    enqueue_failures = 0
    for (
        child_id, child_job_id, child_options, payload, _child_job,
        _child_action_plan, _child_work_manifests, _shard_index,
    ) in child_jobs:
        try:
            enqueue_job(r, QUEUE_NAME, payload)
            async with db_pool.acquire() as conn:
                changed = await conn.execute(
                    """
                    UPDATE scans SET status='queued',
                        options=jsonb_set(options, '{queue_handoff_confirmed}', 'true'::jsonb, true)
                    WHERE id=$1 AND status='pending'
                    """,
                    uuid.UUID(child_id),
                )
            if changed != "UPDATE 0":
                r.hset(f"job:{child_job_id}", mapping={'status': 'queued', 'target': target_url})
        except Exception as exc:
            enqueue_failures += 1
            print(f"[{parent_id[:8]}] shard handoff uncertain ({type(exc).__name__})", flush=True)
    if enqueue_failures:
        # Keep the durable barrier closed for the recovery sweep. Never
        # republish an ambiguous child or fail one already delivered.
        return

    # Publish barrier part 2: only now may reconciliation observe a complete
    # fan-out. Fast children cannot merge a prefix of the planned set.
    parent_options['parallel_stage'] = 'execution'
    parent_options[parallel_scan.PARALLEL_FANOUT_COMPLETE_KEY] = True
    async with db_pool.acquire() as conn:
        changed = await conn.execute(
            """
            UPDATE scans SET current_phase=$2, progress=GREATEST(progress, 20), options=$3
            WHERE id=$1 AND status='running' AND options->>'parallel_stage'='fanout'
            """,
            uuid.UUID(parent_id), f'sharded:{plan.strategy}', json.dumps(parent_options),
        )
        if changed == "UPDATE 0":
            return
        await parallel_scan.reconcile_parallel_parent(conn, parent_id, r, QUEUE_NAME)

    print(
        f"[{parent_id[:8]}] fanned out {plan.shard_count} '{plan.strategy}' shards "
        f"(allocation=self-contained, queue_failures={enqueue_failures})",
        flush=True,
    )
    # Planning is done and the shards are enqueued: free the plan job so it no longer
    # counts as running while the shards (and later the merge job) do the work.
    r.hset(
        f"job:{parent_job_id}",
        mapping={'status': 'completed', 'progress': '100', 'current_phase': 'fanned_out'},
    )
    r.expire(f"job:{parent_job_id}", 86400)


_reclaimed_delivery: ContextVar[bool] = ContextVar("reclaimed_delivery", default=False)


async def _prepare_shard_retry(scan_id: str, current) -> bool:
    """Hand an abandoned claim back to ordinary delivery before publishing a fresh message."""
    if current["status"] != "running" or not _reclaimed_delivery.get():
        return True
    async with db_pool.acquire() as conn:
        changed = await conn.execute("""
            UPDATE scans SET status='queued', started_at=NULL
            WHERE id=$1 AND status='running' AND started_at IS NOT DISTINCT FROM $2
              AND EXISTS (SELECT 1 FROM scans p WHERE p.id=scans.parent_scan_id AND p.status='running')
        """, uuid.UUID(scan_id), current.get("started_at"))
    return changed == "UPDATE 1"


async def process_scan_shard_job(job_data: dict):
    """Run one child through its persisted canonical action graph.

    Findings are not saved to the findings table here; the merge stage persists
    the deduplicated union under the parent so the parent owns all findings.
    """
    job_id = job_data.get('job_id', 'unknown')
    scan_id = job_data.get('scan_id')            # child scan id
    parent_id = job_data.get('parent_scan_id')
    target_id = job_data.get('target_id')
    target = job_data.get('target')
    options = job_data.get('options', {}) or {}
    broker_ingest = bool(job_data.get("_broker_result_id"))
    parallel_discovery = bool(
        job_data.get('parallel_discovery') or options.get('parallel_discovery')
    )
    label = job_data.get('shard_label', 'shard')
    idx = job_data.get('shard_index')
    total = job_data.get('shard_count')

    r = get_redis()
    now = utc_now()
    if job_data.get("_broker_lease_id"):
        try:
            async with db_pool.acquire() as conn:
                leased_at = await conn.fetchval(
                    "SELECT created_at FROM broker_job_leases WHERE id=$1",
                    uuid.UUID(str(job_data["_broker_lease_id"])),
                )
            normalized_lease_time = _naive_utc_timestamp(leased_at)
            if normalized_lease_time:
                now = normalized_lease_time
        except (ValueError, TypeError):
            pass
    print(f"[{job_id[:8]}] Shard '{label}' ({idx}/{total}) start: {target}", flush=True)
    slot_acquired = False

    async with db_pool.acquire() as conn:
        current = await conn.fetchrow("""
            SELECT child.status, child.started_at, parent.status AS parent_status
            FROM scans child
            LEFT JOIN scans parent ON child.parent_scan_id = parent.id
            WHERE child.id = $1
        """, uuid.UUID(scan_id))
    if not current or current['status'] in ('failed', 'completed'):
        return
    if current['status'] == 'running' and current.get('started_at') and not (broker_ingest or _reclaimed_delivery.get()):
        return
    if current and (current['status'] == 'cancelled' or current['parent_status'] == 'cancelled'):
        print(f"[{job_id[:8]}] Shard '{label}' already cancelled; skipping", flush=True)
        if current['status'] != 'cancelled':
            async with db_pool.acquire() as conn:
                await conn.execute("""
                    UPDATE scans
                    SET status = 'cancelled',
                        error_message = 'Cancelled by parent scan',
                        completed_at = NOW(),
                        progress = 100,
                        current_phase = 'cancelled'
                    WHERE id = $1 AND status IN ('pending','queued','running')
                """, uuid.UUID(scan_id))
        r.hset(
            f"job:{job_id}",
            mapping={'status': 'cancelled', 'progress': '100', 'current_phase': 'cancelled'},
        )
        r.expire(f"job:{job_id}", 86400)
        if parent_id:
            try:
                async with db_pool.acquire() as conn:
                    await parallel_scan.reconcile_parallel_parent(conn, parent_id, r, QUEUE_NAME)
            except Exception as e:
                print(f"[{job_id[:8]}] merge reconcile error after cancelled shard skip: {e}", flush=True)
        return

    # Broker result ingestion is persistence/verification work on the control
    # plane, not a second shard execution. The remote execution already held the
    # broker admission slot and its request-budget reservation. Claiming either
    # a local shard slot or domain budget here can deadlock an already-submitted
    # result and incorrectly requeue it onto an executable queue.
    slot_id = _shard_attempt_id(job_id)
    if broker_ingest:
        slot_acquired = False
        shard_limit = _parallel_shard_concurrency_limit(r, options)
    else:
        slot_acquired, shard_limit = _try_acquire_parallel_shard_slot(
            r, parent_id, options, slot_id=slot_id
        )
    if not broker_ingest and not slot_acquired:
        if not await _prepare_shard_retry(scan_id, current):
            return
        canonical_queue = isinstance(job_data.get("_canonical_queue_payload"), Mapping)
        wait_cycles = int((
            _redis_scalar_text(r.hget(f"job:{job_id}", "shard_slot_wait_cycles"))
            if canonical_queue else job_data.get('shard_slot_wait_cycles') or 0
        ) or 0) + 1
        requeued = _safe_requeue_payload(job_data)
        if not canonical_queue:
            requeued['shard_slot_wait_cycles'] = wait_cycles
            requeued['last_shard_slot_wait_at'] = utc_now_iso()
        enqueue_job(r, QUEUE_NAME, requeued)
        r.hset(f"job:{job_id}", mapping={
            'status': 'queued',
            'scan_id': scan_id,
            'current_phase': 'waiting_for_shard_slot',
            'parallel_shard_concurrency': str(shard_limit),
            'shard_slot_wait_cycles': str(wait_cycles),
        })
        r.expire(f"job:{job_id}", 86400)
        if wait_cycles == 1 or wait_cycles % 15 == 0:
            print(
                f"[{job_id[:8]}] Shard '{label}' waiting for parent slot "
                f"({shard_limit} max active shards for {parent_id[:8]}; wait_cycle {wait_cycles})",
                flush=True,
            )
        await asyncio.sleep(PARALLEL_SHARD_REQUEUE_DELAY_SECONDS)
        return

    endpoint_count = 0 if broker_ingest else _known_endpoint_count(options)
    if broker_ingest and (options or {}).get("request_budget_domain"):
        domain_rate.track(str(options["request_budget_domain"]), str(scan_id), executing=True)
    if endpoint_count > 0:
        work = domain_rate.work_class(options)
        try:
            async with db_pool.acquire() as conn:
                rate = await _reserve_target_domain_endpoint_budget(
                    conn, r, target_id=target_id, amount=endpoint_count,
                    all_or_nothing=True, entry_id=str(scan_id), work=work,
                )
        except Exception as exc:
            operator = work == domain_rate.WORK_OPERATOR
            rate = {"granted": endpoint_count if operator else 0, "limited": not operator,
                    "requested": endpoint_count, "reason": str(exc), "work_class": work}
        if rate.get("unadmittable"):
            _release_parallel_shard_slot(r, parent_id, slot_id)
            await domain_rate.fail_oversized_scan(db_pool, r, job_id=job_id, scan_id=scan_id, decision=rate)
            await _reconcile_parallel_child_completion(parent_id, r, f"shard {job_id[:8]}")
            return
        if rate.get("limited"):
            _release_parallel_shard_slot(r, parent_id, slot_id)
            slot_acquired = False
            if not await _prepare_shard_retry(scan_id, current):
                return
            async with db_pool.acquire() as conn:
                await domain_rate.record_wait(
                    conn, r, job_data, job_id=job_id, scan_id=scan_id, rate=rate,
                    status="queued", from_statuses=("pending", "queued"),
                )
            await _requeue_for_domain_rate(
                r,
                job_data,
                job_id=job_id,
                scan_id=scan_id,
                parent_id=parent_id,
                log_prefix=job_id[:8],
                rate=rate,
            )
            return

    # asyncpg interprets naive timestamptz arguments in the process timezone.
    # Use one UTC instant for the claim and both completion predicates.
    claim_started_at = now.replace(tzinfo=timezone.utc)
    async with db_pool.acquire() as conn:
        update_result = await conn.execute(
            """
            UPDATE scans SET status = 'running', started_at = $1
            WHERE id = $2 AND (status IN ('pending','queued')
                OR (status='running' AND ($3::boolean OR started_at IS NULL) AND started_at IS NOT DISTINCT FROM $4))
              AND EXISTS (SELECT 1 FROM scans p WHERE p.id=scans.parent_scan_id AND p.status='running')
            """,
            claim_started_at, uuid.UUID(scan_id), broker_ingest or _reclaimed_delivery.get(), current.get("started_at"),
        )
    if update_result.endswith("0"):
        if slot_acquired:
            _release_parallel_shard_slot(r, parent_id, slot_id)
        return
    r.hset(f"job:{job_id}", mapping={
        'status': 'running', 'scan_id': scan_id,
        'started_at': now.isoformat(), 'heartbeat': now.isoformat(),
        'parallel_shard_concurrency': str(shard_limit),
    })
    r.delete(f"scan:{scan_id}:logs")
    await update_scan_progress(scan_id, f"shard:{label}", 5, job_id=job_id)

    stop_heartbeat = threading.Event()
    heartbeat_thread = threading.Thread(
        target=send_heartbeats, args=(job_id, stop_heartbeat, parent_id, slot_id),
        name=f"heartbeat-{job_id[:8]}", daemon=True,
    )
    heartbeat_thread.start()
    # Shards execute the same scanner adapters as standalone scans. Their traffic must
    # be captured against the child row so the visible parent export can aggregate it.
    # Broker ingestion already executed elsewhere and must never synthesize a local trace.
    capture_started = http_archive.start_scan_capture(
        scanner_http_capture, job_data.get("_broker_result_id"),
    )
    domain_rate.mark_executing(str(scan_id))
    try:
        try:
            if job_data.get("_broker_result_id"):
                result = await _load_broker_result(job_data, scan_id)
                await record_ingested_report_subdomains(db_pool, result, scan_id=scan_id, options=options)
            else:
                options = await _hydrate_generic_scan_credentials(options, scan_id)
                options = await _hydrate_managed_scan_credentials(options, scan_id)
                result = await _execute_reserved_deterministic_scan(
                    target,
                    options,
                    scan_id=scan_id,
                    job_id=job_id,
                )
        except Exception as e:
            result = {'target': target, 'error': str(e),
                      'result': {'score': None, 'grade': None}, 'findings': []}
            print(f"[{job_id[:8]}] Shard '{label}' run_scan error: {e}", flush=True)
        domain_rate.measure(str(scan_id), domain_rate.tested_endpoints(result))

        # Archive before result persistence: a later scoring or storage failure must not
        # erase the exact traffic that explains what this shard actually attempted.
        if capture_started:
            capture_started = False
            await http_archive.drain_and_archive_scan_capture(
                db_pool,
                scanner_http_capture,
                scan_id=scan_id,
                target_id=target_id,
                results_dir=RESULTS_DIR,
            )

        result['job_id'] = job_id
        result['scan_id'] = scan_id
        result['shard_label'] = label
        score = result.get('result', {}).get('score')
        grade = result.get('result', {}).get('grade')
        findings = result.get('findings', [])
        error = result.get('error')
        partial = bool(
            not error and not parallel_discovery and scan_scoring.parallel_result_is_partial(result)
        )
        shard_assurance = scan_scoring.stamp_terminal_assurance(
            result, status="failed" if error else "partial" if partial else "completed",
        )
        # Do not publish stale artifacts after a newer delivery has taken over.
        async with db_pool.acquire() as conn:
            owner = await conn.fetchrow("SELECT status, started_at FROM scans WHERE id=$1", uuid.UUID(scan_id))
        if not owner or owner['status'] not in ('running', 'cancelled') or not owner.get('started_at') or _naive_utc_timestamp(owner['started_at']) != now:
            return
        filepath = await persist_result_artifact(
            result,
            job_id,
            scan_id,
            parent_scan_id=parent_id,
            shard_index=idx,
        )
        completed_at = utc_now()
        duration = int((completed_at - now).total_seconds())

        kept_cancelled_shard = False
        async with db_pool.acquire() as conn:
            current = await conn.fetchrow("SELECT status FROM scans WHERE id = $1", uuid.UUID(scan_id))
            if not current or current['status'] == 'completed':
                return
            if current['status'] == 'cancelled':
                # A cancelled shard keeps what its settled actions confirmed: its row stays
                # cancelled and the merge (or the cancelled parent's fold) reads the report.
                kept = keep_report_finalized_before_cancellation(result, current['status'])
                kept_cancelled_shard = is_kept_cancelled_report(kept)
                if kept_cancelled_shard:
                    result = kept
                    findings = result.get('findings', []) or []
            if current and current['status'] in ('failed', 'cancelled'):
                # Stale cleanup or user cancellation already finalized this
                # shard. Do not overwrite it with late subprocess output.
                pass
            elif error:
                settled = await conn.execute("""
                    UPDATE scans SET status = 'failed', error_message = $1, result = $2,
                        score = $3, grade = $4, findings_count = $5, completed_at = $6,
                        duration_seconds = $7, progress = 100, current_phase = 'failed',
                        assurance_score = $9
                    WHERE id = $8 AND status='running' AND started_at=$10
                """, error, json.dumps(result), score, grade, len(findings),
                     completed_at, duration, uuid.UUID(scan_id), shard_assurance, claim_started_at)
            else:
                settled = await conn.execute("""
                    UPDATE scans SET status = 'completed', result = $1, score = $2,
                        grade = $3, findings_count = $4, completed_at = $5,
                        duration_seconds = $6, progress = 100, current_phase = $7,
                        assurance_score = $9
                    WHERE id = $8 AND status='running' AND started_at=$10
                """, json.dumps(result), score, grade, len(findings),
                     completed_at, duration, 'partial' if partial else 'completed',
                     uuid.UUID(scan_id), shard_assurance, claim_started_at)

            if current['status'] not in ('failed', 'cancelled') and settled == 'UPDATE 0':
                # A replacement delivery or cancellation won after our read.
                return

        if kept_cancelled_shard:
            coverage = result.get('coverage') if isinstance(result.get('coverage'), dict) else {}
            if await persist_kept_cancelled_scan(
                db_pool, scan_id=scan_id, result=result, completed_at=completed_at,
                duration=duration, coverage=coverage, budget_used=None,
            ):
                print(f"[{job_id[:8]}] Shard '{label}' cancelled; kept {len(findings)} confirmed finding(s)", flush=True)
        final_status = 'failed' if error else 'completed'
        final_phase = 'failed' if error else ('partial' if partial else 'completed')
        if current and current['status'] in ('failed', 'cancelled'):
            final_status = current['status']
            final_phase = current['status']
        r.hset(f"job:{job_id}", mapping={
            'status': final_status,
            'result_path': filepath,
            'completed_at': completed_at.isoformat(),
            'progress': '100',
            'current_phase': final_phase,
        })
        r.expire(f"job:{job_id}", 86400)
        print(f"[{job_id[:8]}] Shard '{label}' done | findings: {len(findings)} | error: {bool(error)}", flush=True)
    finally:
        http_archive.reset_scan_capture(scanner_http_capture, capture_started)
        stop_heartbeat.set()
        heartbeat_thread.join(timeout=max(1.0, HEARTBEAT_INTERVAL_SECONDS / 2))
        if slot_acquired:
            _release_parallel_shard_slot(r, parent_id, slot_id)
        # Discovery wakes a local-only continuation. Normal shards enter the
        # all-terminal barrier. Both paths are idempotent under redelivery.
        if parallel_discovery and parent_id:
            try:
                if not isinstance(job_data.get("_canonical_queue_payload"), Mapping):
                    raise ExecutionScopeError(
                        "parallel discovery requires canonical queue authority"
                    )
                async with db_pool.acquire() as conn:
                    parent_row = await conn.fetchrow(
                        """
                        SELECT scan_job_payload FROM scans WHERE id=$1 AND status='running'
                          AND options->>'parallel_stage'='discovery'
                          AND EXISTS (SELECT 1 FROM scans child WHERE child.id=$2
                                      AND child.parent_scan_id=$1 AND child.status IN ('completed','failed'))
                        """,
                        uuid.UUID(parent_id), uuid.UUID(scan_id),
                    )
                if not parent_row:
                    raise ExecutionScopeError(
                        "canonical discovery parent disappeared before continuation"
                    )
                parent_queue_payload = _as_report_dict(
                    parent_row.get('scan_job_payload')
                )
                continued = _enqueue_parallel_discovery_continuation(
                    r,
                    parent_id=parent_id,
                    discovery_scan_id=scan_id,
                    parallel_worker_count=int(job_data.get('parallel_worker_count') or 0),
                    parent_queue_payload=parent_queue_payload,
                )
                if continued:
                    print(
                        f"[{job_id[:8]}] discovery durable -> enqueued fan-out continuation",
                        flush=True,
                    )
            except Exception as e:
                print(f"[{job_id[:8]}] discovery continuation enqueue error: {e}", flush=True)
        elif parent_id:
            # Barrier + merge trigger. The DB all-terminal check in
            # reconcile_parallel_parent is the source of truth.
            try:
                r.decr(parallel_scan.shards_remaining_key(parent_id))
            except Exception:
                pass
            try:
                async with db_pool.acquire() as conn:
                    enqueued = await parallel_scan.reconcile_parallel_parent(
                        conn, parent_id, r, QUEUE_NAME
                    )
                if enqueued:
                    print(f"[{job_id[:8]}] all shards terminal -> enqueued merge for {parent_id[:8]}", flush=True)
            except Exception as e:
                print(f"[{job_id[:8]}] merge reconcile error: {e}", flush=True)
            await _fold_cancelled_parallel_parent(parent_id, f"shard {job_id[:8]}")


@asynccontextmanager
async def _merge_connection():
    # Aggregation itself needs the worker pool. Never pin its only session.
    if db_pool.get_max_size() == 1:
        conn = await asyncpg.connect(DATABASE_URL)
        try:
            yield conn
        finally:
            await conn.close()
    else:
        async with db_pool.acquire() as conn:
            yield conn


async def _dispatch_parallel_merge(job_data: dict):
    """Serialize result publication even across legacy duplicate deliveries."""
    parent = job_data.get("parent_scan_id")
    if not parent:
        return
    key = f"parallel-merge:{uuid.UUID(str(parent))}"
    async with _merge_connection() as conn:
        if not await conn.fetchval("SELECT pg_try_advisory_lock(hashtextextended($1, 0))", key):
            # Leave the replacement pending until a previous publisher exits.
            raise RuntimeError("Parallel parent aggregation is still in progress")
        try:
            await process_scan_merge_job(job_data)
        finally:
            await conn.fetchval("SELECT pg_advisory_unlock(hashtextextended($1, 0))", key)


async def process_scan_merge_job(job_data: dict):
    """Merge stage: aggregate child shard results into the parent report."""
    parent_id = job_data.get('parent_scan_id')
    if not parent_id:
        return
    r = get_redis()
    print(f"[merge {parent_id[:8]}] merging shards", flush=True)

    async with db_pool.acquire() as conn:
        parent = await conn.fetchrow("""
            SELECT target_id, target_url, options, scan_type, created_at, started_at,
                   job_id, status, campaign_id, shard_count
            FROM scans WHERE id = $1
        """, uuid.UUID(parent_id))
        if not parent:
            print(f"[merge {parent_id[:8]}] parent not found; aborting", flush=True)
            return
        if parent['status'] not in ('running', 'cancelled'):
            return
        cancelled_parent = parent['status'] == 'cancelled'
        if not cancelled_parent:
            children = await conn.fetch("""
                SELECT id, status, result, score, grade, findings_count, shard_index,
                       options, started_at, completed_at, campaign_id, error_message,
                       current_phase, executing_node_id, worker_id,
                       scan_action_plan_digest, scan_action_plan_json
                FROM scans
                WHERE parent_scan_id = $1 AND scan_role='shard'
                ORDER BY shard_index
            """, uuid.UUID(parent_id))
    if cancelled_parent:
        parent_job_id = parent['job_id'] or parent_id
        r.hset(
            f"job:{parent_job_id}",
            mapping={'status': 'cancelled', 'progress': '100', 'current_phase': 'cancelled'},
        )
        r.expire(f"job:{parent_job_id}", 86400)
        r.delete(parallel_scan.shards_remaining_key(parent_id))
        print(f"[merge {parent_id[:8]}] parent cancelled; merge skipped", flush=True)
        # Not merged, but the cancelled parent keeps the union of what its shards kept.
        await _fold_cancelled_parallel_parent(parent_id, f"merge {parent_id[:8]}")
        return

    target_id = str(parent['target_id']) if parent['target_id'] else None
    target_url = parent['target_url']
    parent_job_id = parent['job_id'] or parent_id
    campaign_id = str(parent['campaign_id']) if parent['campaign_id'] else None
    parent_options = _as_report_dict(parent['options']) or {}
    expected = parent_options.get(parallel_scan.PARALLEL_EXPECTED_SHARDS_KEY) or parent.get("shard_count")
    if (not children or (expected is not None and len(children) != int(expected))
            or parent_options.get(parallel_scan.PARALLEL_FANOUT_COMPLETE_KEY) is False
            or any(child['status'] not in ('completed', 'failed', 'cancelled') for child in children)):
        return
    partition_record = parent_options.get("parallel_action_partition_record")
    canonical_action_merge: dict[str, Any] | None = None
    has_canonical_child_plans = any(
        str(child.get("scan_action_plan_digest") or "") for child in children
    )
    if not isinstance(partition_record, Mapping) and has_canonical_child_plans:
        # A canonical V2 parallel parent must carry the immutable partition
        # record its children were compiled against. Absence is a merge
        # contract failure, never a silent legacy-style aggregation.
        error = (
            "Parallel action partition verification failed: canonical shard "
            "plans present without a parallel action partition record"
        )[:1000]
        async with db_pool.acquire() as conn:
            changed = await conn.execute(
                """
                UPDATE scans SET status='failed', progress=100,
                    current_phase='parallel_partition_failed',
                    completed_at=NOW(), error_message=$2,
                    result=$3::jsonb, assurance_score=0
                WHERE id=$1 AND status='running'
                """,
                uuid.UUID(parent_id),
                error,
                json.dumps({
                    "technical_outcome": "INCOMPLETE",
                    "error": error,
                    "parallel": {
                        "degraded": True,
                        "partition_verified": False,
                    },
                }),
            )
        if changed == "UPDATE 0":
            return
        r.hset(f"job:{parent_job_id}", mapping={
            "status": "failed",
            "progress": "100",
            "current_phase": "parallel_partition_failed",
            "error": error,
        })
        r.expire(f"job:{parent_job_id}", 86400)
        print(f"[merge {parent_id[:8]}] {error}", flush=True)
        return
    if isinstance(partition_record, Mapping):
        try:
            validate_parallel_partition_record(
                partition_record,
                parent_scan_id=parent_id,
                child_plan_digests={
                    str(child["id"]): str(
                        child.get("scan_action_plan_digest") or ""
                    )
                    for child in children
                },
                child_action_plans={
                    str(child["id"]): _as_report_dict(
                        child.get("scan_action_plan_json")
                    )
                    for child in children
                },
            )
            canonical_action_merge = merge_parallel_action_executions(
                partition_record,
                child_results={
                    str(child["id"]): _as_report_dict(child.get("result"))
                    for child in children
                },
                child_statuses={
                    str(child["id"]): str(child.get("status") or "unknown")
                    for child in children
                },
            )
        except ParallelActionPlanError as exc:
            error = f"Parallel action partition verification failed: {exc}"[:1000]
            async with db_pool.acquire() as conn:
                changed = await conn.execute(
                    """
                    UPDATE scans SET status='failed', progress=100,
                        current_phase='parallel_partition_failed',
                        completed_at=NOW(), error_message=$2,
                        result=$3::jsonb, assurance_score=0
                    WHERE id=$1 AND status='running'
                    """,
                    uuid.UUID(parent_id),
                    error,
                    json.dumps({
                        "technical_outcome": "INCOMPLETE",
                        "error": error,
                        "parallel": {
                            "degraded": True,
                            "partition_verified": False,
                        },
                    }),
                )
            if changed == "UPDATE 0":
                return
            r.hset(f"job:{parent_job_id}", mapping={
                "status": "failed",
                "progress": "100",
                "current_phase": "parallel_partition_failed",
                "error": error,
            })
            r.expire(f"job:{parent_job_id}", 86400)
            print(f"[merge {parent_id[:8]}] {error}", flush=True)
            return

    # Aggregate findings (union, deduped by canonical fingerprint) and pick the
    # richest completed child report as the base skeleton for the merged report.
    union: dict[str, dict] = {}
    base_result = None
    base_section_count = -1
    shard_summaries = []
    shard_coverage_records: list[dict] = []
    shard_execution_evidence: list[dict[str, Any]] = []
    shard_worklists_by_auth: dict[str, list] = {}  # ASM: union per auth identity
    min_score = None
    min_score_grade = None
    for ch in children:
        cres = _as_report_dict(ch['result'])
        status = ch['status']
        child_options = _as_report_dict(ch['options']) or {}
        child_partial = bool(
            str(ch.get('current_phase') or '') == 'partial'
            or (status == 'completed' and scan_scoring.parallel_result_is_partial(cres))
        )
        sc = cres.get('smart_coverage') if isinstance(cres, dict) else None
        shard_coverage_records.append({
            'status': status,
            'options': child_options,
            'smart_coverage': sc if isinstance(sc, dict) else {},
            'partial': child_partial,
        })
        shard_summaries.append({
            'scan_id': str(ch['id']),
            'shard_index': ch['shard_index'],
            'status': status,
            'score': ch['score'],
            'grade': ch['grade'],
            'findings_count': ch['findings_count'],
            'partial': child_partial,
            'stage': child_options.get('parallel_stage'),
            'node_id': str(ch.get('executing_node_id')) if ch.get('executing_node_id') else None,
            'worker_id': ch.get('worker_id'),
            'started_at': ch.get('started_at').isoformat() if ch.get('started_at') else None,
            'completed_at': ch.get('completed_at').isoformat() if ch.get('completed_at') else None,
            'error': ch.get('error_message'),
        })
        if status == 'completed' and ch['score'] is not None:
            if min_score is None or ch['score'] < min_score:
                min_score = ch['score']
                min_score_grade = ch['grade']
        if not cres:
            continue
        shard_execution_evidence.append({
            'scan_id': str(ch['id']),
            'shard_index': ch['shard_index'],
            'stage': child_options.get('parallel_stage'),
            'checks_skipped': cres.get('checks_skipped')
                if isinstance(cres.get('checks_skipped'), list)
                else ((_as_report_dict(cres.get('scan_metadata')) or {}).get('checks_skipped') or []),
            'scanner_execution_receipts': cres.get('scanner_execution_receipts')
                if isinstance(cres.get('scanner_execution_receipts'), list)
                else [],
        })
        wl = (cres.get('active_checks') or {}).get('active_worklist')
        if wl:
            auth_state = asm_inventory.auth_state_from_options(child_options)
            shard_worklists_by_auth.setdefault(auth_state, []).extend(wl)
        if status == 'completed' and child_options.get('parallel_backbone'):
            # The backbone carries the complete single-Smart report contract.
            # Endpoint shards enrich it; they must never replace its browser,
            # posture, discovery, and execution-receipt sections.
            base_section_count = 10**9
            base_result = cres
        elif status == 'completed':
            section_count = len(cres.get('result', {}) or {})
            if section_count > base_section_count:
                base_section_count = section_count
                base_result = cres
        for f in cres.get('findings', []) or []:
            fp = parallel_scan.finding_merge_key(f)
            if not fp:
                try:
                    fp = generate_finding_fingerprint(f)
                except Exception:
                    fp = json.dumps(f, sort_keys=True, default=str)[:256]
            _add_parent_union_finding(union, fp, f)

    # Union the coverage recon pass's findings (browser/DOM-XSS + global checks the
    # zero-rediscovery shards don't run, already verified by the recon's own smart
    # verification phase). Without this, parallel coverage misses whole classes a
    # single scan finds (DOM-XSS, /metrics exposure, BFLA).
    try:
        _recon_raw = r.get(f"coverage:recon_findings:{parent_id}")
        if _recon_raw:
            _recon_findings = json.loads(_recon_raw) or []
            for f in _recon_findings:
                fp = parallel_scan.finding_merge_key(f)
                if not fp:
                    try:
                        fp = generate_finding_fingerprint(f)
                    except Exception:
                        fp = json.dumps(f, sort_keys=True, default=str)[:256]
                _add_parent_union_finding(union, fp, f)
            r.delete(f"coverage:recon_findings:{parent_id}")
            print(f"[merge {parent_id[:8]}] unioned {len(_recon_findings)} recon findings", flush=True)
    except Exception as e:
        print(f"[merge {parent_id[:8]}] recon-findings union error: {e}", flush=True)

    union_findings = list(union.values())
    try:
        from findings import apply_dast_precision_policy
        host = urllib.parse.urlparse(target_url or "").hostname
        union_findings = apply_dast_precision_policy(union_findings, target_host=host or None)
    except Exception as e:
        print(f"[merge {parent_id[:8]}] precision policy skipped: {e}", flush=True)

    # Build merged report.
    merged = copy.deepcopy(base_result) if base_result else {'target': target_url, 'result': {}, 'findings': []}
    merged['findings'] = union_findings
    if not isinstance(merged.get('result'), dict):
        merged['result'] = {}

    # Recompute the parent score/grade from the FINAL union (shards + recon findings)
    # rather than copying the worst shard's score. The union strictly contains more
    # findings than any single shard, so a worst-shard grade can be optimistic and
    # ignores recon-only verified SQLi/DOM-XSS. Floor at the worst shard so the parent
    # is never graded better than any shard.
    agg_score = min_score
    agg_grade = min_score_grade
    _graded_block = None
    try:
        from grading import grade as _grade_report
        # grading.grade still produces the human-readable summary, notes, remediation and
        # compliance narrative. Its score and letter are discarded: it used D>=55 bands
        # while the canonical finalizer used D>=60, so the two disagreed about the same
        # findings. The shared scorer decides both here.
        _graded = _grade_report(merged)
        _risk = scan_scoring.risk(union_findings)
        _gs = _risk["score"]
        if min_score is None or _gs <= min_score:
            agg_score = _gs
            agg_grade = _risk["grade"]
            _graded_block = _graded
    except Exception as e:
        print(f"[merge {parent_id[:8]}] parent grade recompute skipped: {e}", flush=True)
    if agg_score is None:
        agg_score = merged['result'].get('score')
        agg_grade = merged['result'].get('grade')
    if agg_score is not None:
        merged['result']['score'] = agg_score
    if agg_grade is not None:
        merged['result']['grade'] = agg_grade
    # Apply the recomputed human-readable summary/notes/remediation so the result
    # SUMMARY block matches the union grade (it was showing the stale shard summary,
    # e.g. top-level F/32 but result.summary still "D (58/100) - 19 issues").
    if _graded_block is not None:
        # Not "compliance": the legacy grader's narrative must not replace the report's own block.
        for _k in ("summary", "notes", "remediation", "cvss_metrics"):
            if _graded_block.get(_k) is not None:
                merged["result"][_k] = _graded_block[_k]
        merged["result"]["score_policy"] = scan_scoring.SCORE_POLICY
        if agg_score is not None:
            merged["result"]["risk_score"] = agg_score
            merged["result"]["risk_grade"] = agg_grade

    # Recompute the verification/triage summary from the final union so the parent's
    # counts reflect recon + every shard, not a single shard's stale view.
    try:
        from findings import summarize_verification
        merged['verification_summary'] = summarize_verification(union_findings)
    except Exception as e:
        print(f"[merge {parent_id[:8]}] verification summary recompute skipped: {e}", flush=True)

    # Recompute the triage block from the union too — the base-shard triage often
    # showed confirmed.count=0 even when recon contributed verified Critical/High.
    try:
        def _u_sev(f):
            return str(f.get("severity") or "").lower()
        _confirmed = [f for f in union_findings if isinstance(f, dict) and f.get("verified") is True]
        _suspected_high = [
            f for f in union_findings
            if isinstance(f, dict) and not f.get("verified") and _u_sev(f) in ("critical", "high")
        ]
        _needs_review = [
            f for f in union_findings
            if isinstance(f, dict) and f.get("confidence_tier") in ("low", "uncertain")
        ]
        _ai_fp = [f for f in union_findings if isinstance(f, dict) and f.get("ai_verdict") == "false_positive"]
        _verif_skipped = [f for f in union_findings if isinstance(f, dict) and f.get("verification_skipped")]
        merged["triage"] = {
            "confirmed": {"count": len(_confirmed), "sample": _confirmed[:5]},
            "suspected_high": {"count": len(_suspected_high), "sample": _suspected_high[:5]},
            "needs_review": {"count": len(_needs_review), "sample": _needs_review[:5]},
            "ai_false_positive": {"count": len(_ai_fp), "sample": _ai_fp[:5]},
            "verification_skipped": {"count": len(_verif_skipped), "sample": _verif_skipped[:5]},
        }
    except Exception as e:
        print(f"[merge {parent_id[:8]}] triage recompute skipped: {e}", flush=True)

    # Recompute quality_metrics from the union too. This block was previously the
    # ONLY report section left stale after merge: base_result was deep-copied with
    # its single-shard quality_metrics while merged['findings'] grew to the union,
    # so total_findings / severity_distribution disagreed with findings[] and every
    # other recomputed block (docs proposed-next-steps §2). Same helper as the
    # single-scan path, so the numbers are identical for an identical finding set.
    try:
        from findings import compute_quality_metrics
        _base_qm = merged.get('quality_metrics') if isinstance(merged.get('quality_metrics'), dict) else {}
        _cov_status = _base_qm.get('coverage_status')
        if not _cov_status:
            _cov_status = (merged.get('smart_coverage') or {}).get('status') or 'complete'
        _checks_skipped = merged.get('checks_skipped')
        if not isinstance(_checks_skipped, list):
            _meta = merged.get('scan_metadata') if isinstance(merged.get('scan_metadata'), dict) else {}
            _checks_skipped = _meta.get('checks_skipped') if isinstance(_meta.get('checks_skipped'), list) else []
        _ai_enabled = bool((_base_qm.get('ai_validation') or {}).get('enabled'))
        merged['quality_metrics'] = compute_quality_metrics(
            union_findings,
            coverage_status=_cov_status,
            checks_skipped=_checks_skipped,
            ai_enabled=_ai_enabled,
        )
    except Exception as e:
        print(f"[merge {parent_id[:8]}] quality_metrics recompute skipped: {e}", flush=True)

    focused_family = _focused_family_from_parent_options(parent_options)
    focused_score, focused_grade = _recompute_focused_parent_result(
        merged,
        union_findings,
        focused_family,
    )
    if focused_score is not None:
        agg_score = focused_score
    if focused_grade is not None:
        agg_grade = focused_grade

    # Recompute attack chains over the full union (they need every finding).
    # attack_chains is a TOP-LEVEL report section, not part of the grade block.
    try:
        from scanner_tools.attack_chains import analyze_attack_chains
        include_partial = bool(parent_options.get('include_partial_attack_chains'))
        merged['attack_chains'] = analyze_attack_chains(union_findings, include_partial)
    except Exception as e:
        print(f"[merge {parent_id[:8]}] attack-chain recompute skipped: {e}", flush=True)

    completed_n = sum(1 for c in children if c['status'] == 'completed')
    failed_n = sum(1 for c in children if c['status'] == 'failed')
    cancelled_n = sum(1 for c in children if c['status'] == 'cancelled')
    partial_n = sum(
        1 for c in children
        if c['status'] == 'completed' and (
            str(c.get('current_phase') or '') == 'partial'
            or scan_scoring.parallel_result_is_partial(_as_report_dict(c.get('result')))
        )
    )
    strategy = parent_options.get('parallel_strategy')
    merged['parallel'] = {
        'strategy': strategy,
        'planned_request_budget': parent_options.get('parallel_planned_request_budget'),
        'backbone_request_budget': parent_options.get('parallel_backbone_request_budget'),
        'shards': shard_summaries,
        # Keep every child's execution proof without replacing the backbone's
        # top-level report contract. This makes the merged report auditable while
        # preserving the normal single-scan sections consumers already expect.
        'execution_evidence_by_shard': shard_execution_evidence,
        'shards_total': len(children),
        'shards_completed': completed_n,
        'shards_failed': failed_n,
        'shards_cancelled': cancelled_n,
        'shards_partial': partial_n,
        'canonical_action_execution': canonical_action_merge,
    }
    if canonical_action_merge is not None:
        existing_coverage = (
            merged.get('coverage') if isinstance(merged.get('coverage'), dict) else {}
        )
        existing_reliability = (
            existing_coverage.get('grade_reliability')
            if isinstance(existing_coverage.get('grade_reliability'), dict) else {}
        )
        extra_reasons = list(existing_reliability.get('reasons') or ())
        verification = (
            merged.get('verification_summary')
            if isinstance(merged.get('verification_summary'), dict) else {}
        )
        if int(verification.get('unproven_critical_high') or 0) > 0:
            extra_reasons.append('unproven_critical_high')
        merged['coverage'] = summarize_parallel_action_coverage(
            canonical_action_merge,
            additional_reliability_reasons=extra_reasons,
        )
        _apply_parallel_action_budget(merged, canonical_action_merge)

    # Coverage-aware merge: the parent must reflect the whole fan-out, not just
    # the base shard. For scope/coverage shards, use the assigned endpoint
    # slices as the source of truth so failed shards still remain in the
    # denominator. Family/auto shards fall back to reported shard coverage.
    if shard_coverage_records:
        coverage_merge = parallel_scan.aggregate_shard_coverage(strategy, shard_coverage_records)
        agg_cov = dict(merged.get('smart_coverage') or {})
        if coverage_merge.get('endpoints'):
            agg_cov['endpoints'] = {**(agg_cov.get('endpoints') or {}), **coverage_merge['endpoints']}
        if coverage_merge.get('auth_states_tested'):
            agg_cov['auth_states_tested'] = coverage_merge['auth_states_tested']
        if coverage_merge.get('discovery_sources'):
            agg_cov['discovery_sources'] = coverage_merge['discovery_sources']
        agg_cov['aggregated_from_shards'] = coverage_merge.get('aggregated_from_shards', 0)
        agg_cov['coverage_reports_from_shards'] = coverage_merge.get('coverage_reports_from_shards', 0)
        merged['smart_coverage'] = agg_cov  # top-level report section

    merged_subdomain_discovery = parent_options.get(
        'canonical_subdomain_discovery'
    )
    merged = _attach_scan_subdomain_summary(
        merged,
        (
            merged_subdomain_discovery
            if isinstance(merged_subdomain_discovery, Mapping) else None
        ),
    )
    merged_network_discovery = parent_options.get(
        'canonical_network_discovery'
    )
    merged = _attach_scan_network_summary(
        merged,
        (
            merged_network_discovery
            if isinstance(merged_network_discovery, Mapping) else None
        ),
    )

    coverage_incomplete = _mark_parallel_parent_coverage_incomplete(merged)

    if _mark_parallel_parent_degraded(
        merged,
        failed_count=failed_n,
        cancelled_count=cancelled_n,
        partial_count=partial_n,
        total_count=len(children),
    ):
        if isinstance(merged.get('result'), dict):
            agg_grade = merged['result'].get('grade', agg_grade)
            agg_score = merged['result'].get('score', agg_score)
    technically_incomplete = bool(
        failed_n or cancelled_n or partial_n or coverage_incomplete
    )
    merged['technical_outcome'] = 'INCOMPLETE' if technically_incomplete else 'COMPLETE'
    scan_scoring.recompute_parallel_parent_assurance(
        merged, completed_count=completed_n, total_count=len(children),
    )
    preflight_failed = finalize_parallel_assessment(
        merged, [_as_report_dict(child.get('result')) or {} for child in children],
    )
    agg_score, agg_grade = merged['result'].get('score'), merged['result'].get('grade')

    # Correct the report's target identity to the actual scanned target (guards
    # against any stale per-shard input drift). `input` is a top-level section.
    try:
        from urllib.parse import urlparse as _urlparse
        _pu = _urlparse(target_url)
        if isinstance(merged.get('input'), dict):
            merged['input'].update({
                'target': target_url,
                'normalized_host': _pu.hostname,
                'port': _pu.port or (443 if _pu.scheme == 'https' else 80),
                'scheme': _pu.scheme,
            })
    except Exception:
        pass

    merged['job_id'] = parent_job_id
    merged['scan_id'] = parent_id

    # Invariant harness over the final merged report (docs §1): run it after
    # shard counts, coverage aggregation, target correction, and partial-result
    # markers are applied so trust gates see the same report users receive.
    try:
        from findings import check_report_invariants
        _violations = check_report_invariants(merged)
        merged['invariant_violations'] = _violations
        if _violations:
            print(f"[merge {parent_id[:8]}] REPORT INVARIANT VIOLATIONS: {_violations}", flush=True)
    except Exception as e:
        print(f"[merge {parent_id[:8]}] invariant check skipped: {e}", flush=True)

    filepath = await persist_result_artifact(merged, parent_job_id, parent_id)

    # Persist the deduped union under the PARENT scan id (clean ownership).
    saved = 0
    if target_id and union_findings:
        # Leave the delivery retryable if durable result persistence fails.
        saved = await save_findings(parent_id, target_id, union_findings)

    completed_at = utc_now()
    start = parent['started_at'] or parent['created_at']
    duration = None
    if start is not None:
        duration = int((completed_at - start.replace(tzinfo=None)).total_seconds())

    # Parent is failed only if every shard failed; otherwise it completed.
    parent_status = 'failed' if preflight_failed or (children and completed_n == 0) else 'completed'

    # When every shard failed, summarize the first shard's error onto the parent so
    # the scan detail page shows WHY it failed instead of a bare 'failed' row with an
    # empty error_message.
    parent_error_message = str(merged['error']) if preflight_failed else None
    if parent_status == 'failed' and not preflight_failed:
        failed_children = [c for c in children if c['status'] == 'failed']
        first = failed_children[0] if failed_children else None
        if first is not None:
            shard_err = first.get('error_message')
            if not shard_err:
                res = first.get('result')
                if isinstance(res, str):
                    try:
                        res = json.loads(res)
                    except Exception:
                        res = None
                if isinstance(res, dict):
                    shard_err = res.get('error')
            parent_error_message = (
                f"All {failed_n} shard(s) failed; merge had no completed shard. "
                f"First failure (shard {first.get('shard_index')}): "
                f"{shard_err or 'no diagnostics recorded'}"
            )[:2000]

    async with db_pool.acquire() as conn:
        # Recomputed from the union, or cleared. Leaving it untouched let a parent keep an
        # assurance value a single shard had written, which describes that shard's slice of
        # the work rather than the whole scan.
        merged_assurance = (merged.get("result") or {}).get("assurance_score")
        changed = await conn.execute("""
            UPDATE scans SET status = $1, result = $2, score = $3, grade = $4,
                findings_count = $5, completed_at = $6, duration_seconds = $7,
                progress = 100, current_phase = $8, error_message = $9,
                assurance_score = $11
            WHERE id = $10 AND status = 'running'
        """, parent_status, json.dumps(merged), agg_score, agg_grade,
             len(union_findings), completed_at, duration,
             ('completed_partial' if technically_incomplete else 'completed')
             if parent_status == 'completed' else 'failed',
             parent_error_message,
             uuid.UUID(parent_id),
             int(merged_assurance) if isinstance(merged_assurance, int) else None)

    if changed == "UPDATE 0":
        await _fold_cancelled_parallel_parent(parent_id, f"merge {parent_id[:8]}")
        return

    # Continuous ASM: persist the UNION of every shard's discovered worklist
    # into the per-target inventory (docs §16). Closes the Phase-1 gap so
    # parallel/sharded scans populate the attack surface, not just standalone
    # scans. Best-effort; never fails the merge.
    if parent_status == 'completed' and target_id and shard_worklists_by_auth:
        try:
            async with db_pool.acquire() as conn:
                total = 0
                for auth_state, worklist in shard_worklists_by_auth.items():
                    total += await asm_inventory.upsert_endpoints(
                        conn, target_id, worklist, source='scan', auth_state=auth_state,
                        scan_id=parent_id,
                    )
            print(f"[merge {parent_id[:8]}] ASM inventory: upserted {total} endpoints from {len(children)} shards", flush=True)
        except Exception as e:
            print(f"[merge {parent_id[:8]}] ASM inventory error: {e}", flush=True)

    # Campaign attempt ledger for one-shot Full Coverage. This records shard
    # assignment outcomes without changing endpoint test_status. New scanner
    # reports carry per-endpoint telemetry. Legacy/no-telemetry completed
    # children are recorded as partial, never completed, so coverage cannot be
    # inflated by a batch-level success.
    if campaign_id and target_id and strategy in {'coverage', 'coverage_family'}:
        try:
            async with db_pool.acquire() as conn:
                expected_attempts = 0
                dynamic_coverage = str(parent_options.get('coverage_allocation') or '').strip().lower() == 'dynamic'
                family_aware = strategy == 'coverage_family'
                expected_total = parent_options.get('coverage_expected_attempts') if dynamic_coverage else None
                for ch in children:
                    cres = _as_report_dict(ch['result'])
                    child_options = _as_report_dict(ch['options']) or {}
                    endpoints = child_options.get('custom_endpoints') or []
                    if not isinstance(endpoints, list):
                        endpoints = []
                    attempt_family = asm_inventory.normalize_check_family(
                        child_options.get('coverage_attempt_family')
                        or child_options.get('asm_check_family')
                        or 'all'
                    )
                    if not endpoints:
                        continue
                    expected_attempts += len(endpoints)
                    auth_state = asm_inventory.auth_state_from_options(child_options)
                    telemetry_present = _active_endpoint_telemetry_present(cres)
                    attempts = _active_endpoint_attempts_from_report(cres)
                    if telemetry_present:
                        recorded = {'written': 0, 'completed_ids': [], 'partial_ids': [], 'error_ids': []}
                        missing_written = 0
                        if attempts:
                            recorded = await _record_endpoint_telemetry_attempts(
                                conn,
                                target_id=target_id,
                                attempts=attempts,
                                scan_id=str(ch['id']),
                                parent_scan_id=parent_id,
                                campaign_id=campaign_id,
                                worker_id=None,
                                auth_state=auth_state,
                                check_family=attempt_family,
                                started_at=ch['started_at'],
                                completed_at=ch['completed_at'] or completed_at,
                                source='parallel_coverage_merge',
                                replace_existing=True,
                            )
                        assigned_ids = await asm_inventory.endpoint_ids_for_worklist(
                            conn, target_id, endpoints, auth_state=auth_state
                        )
                        accounted = {
                            str(eid)
                            for eid in (
                                recorded.get('completed_ids', [])
                                + recorded.get('partial_ids', [])
                                + recorded.get('error_ids', [])
                            )
                        }
                        missing_ids = [eid for eid in assigned_ids if str(eid) not in accounted]
                        if missing_ids:
                            missing_written = await asm_inventory.record_endpoint_attempts(
                                conn,
                                missing_ids,
                                scan_id=str(ch['id']),
                                parent_scan_id=parent_id,
                                campaign_id=campaign_id,
                                worker_id=None,
                                auth_state=auth_state,
                                check_family=attempt_family,
                                started_at=ch['started_at'],
                                completed_at=ch['completed_at'] or completed_at,
                                status='partial',
                                attempted_params_count=0,
                                completed_params_count=0,
                                error_summary='not_reported_by_scanner_telemetry',
                                scanner_telemetry_json={
                                    'source': 'parallel_coverage_merge',
                                    'per_endpoint_telemetry': True,
                                    'missing_from_telemetry': True,
                                    'assigned_endpoints': len(endpoints),
                                    'child_status': str(ch['status'] or ''),
                                    'shard_index': ch['shard_index'],
                                },
                                replace_existing=True,
                            )
                        if not recorded['written'] and not missing_written:
                            print(
                                f"[merge {parent_id[:8]}] telemetry present but no endpoint attempts resolved "
                                f"for shard {ch['shard_index']}",
                                flush=True,
                            )
                        continue
                    endpoint_ids = await asm_inventory.endpoint_ids_for_worklist(
                        conn, target_id, endpoints, auth_state=auth_state
                    )
                    if not endpoint_ids:
                        continue
                    child_status = str(ch['status'] or '')
                    if child_status == 'completed':
                        attempt_status = 'partial'
                        attempted_params = 0
                        completed_params = 0
                        error_summary = 'completed_without_endpoint_telemetry'
                    elif child_status == 'cancelled':
                        attempt_status = 'partial'
                        attempted_params = 0
                        completed_params = 0
                        error_summary = 'cancelled'
                    else:
                        attempt_status = 'error'
                        attempted_params = 0
                        completed_params = 0
                        error_summary = child_status or 'failed'
                    await asm_inventory.record_endpoint_attempts(
                        conn,
                        endpoint_ids,
                        scan_id=str(ch['id']),
                        parent_scan_id=parent_id,
                        campaign_id=campaign_id,
                        worker_id=None,
                        auth_state=auth_state,
                        check_family=attempt_family,
                        started_at=ch['started_at'],
                        completed_at=ch['completed_at'] or completed_at,
                        status=attempt_status,
                        attempted_params_count=attempted_params,
                        completed_params_count=completed_params,
                        error_summary=error_summary,
                        scanner_telemetry_json={
                            'source': 'parallel_coverage_merge',
                            'per_endpoint_telemetry': False,
                            'completed_without_endpoint_telemetry': child_status == 'completed',
                            'assigned_endpoints': len(endpoints),
                            'child_status': child_status,
                            'shard_index': ch['shard_index'],
                        },
                        replace_existing=True,
                    )
                await asm_inventory.finish_campaign(conn, campaign_id, status=parent_status)
                campaign_coverage = await asm_inventory.campaign_attempt_summary(
                    conn,
                    campaign_id,
                    expected_total=int(expected_total or 0) if dynamic_coverage and expected_total else expected_attempts,
                    check_families=parent_options.get('coverage_check_families') if family_aware else None,
                    family_aware=family_aware,
                )
                worklist_meta = {
                    'truncated': bool(parent_options.get('coverage_worklist_truncated')),
                    'raw_discovered': parent_options.get('coverage_worklist_raw_discovered'),
                    'cap': parent_options.get('coverage_worklist_cap'),
                }
                if _apply_campaign_coverage_rollup(merged, campaign_coverage, worklist_meta):
                    filepath = await persist_result_artifact(
                        merged,
                        parent_job_id,
                        parent_id,
                        conn=conn,
                    )
                    await conn.execute(
                        "UPDATE scans SET result = $1 WHERE id = $2",
                        json.dumps(merged), uuid.UUID(parent_id),
                    )
        except Exception as e:
            print(f"[merge {parent_id[:8]}] coverage attempt-ledger error: {e}", flush=True)

    # Auto-retest severity-gated findings once, on the parent.
    if parent_status == 'completed' and target_id and union_findings:
        try:
            await queue_auto_retests_for_scan(parent_id, target_id, target_url)
        except Exception as e:
            print(f"[merge {parent_id[:8]}] auto-retest error: {e}", flush=True)

    r.hset(f"job:{parent_job_id}", mapping={
        'status': parent_status,
        'result_path': filepath,
        'score': str(agg_score) if agg_score is not None else 'N/A',
        'grade': str(agg_grade) if agg_grade else 'N/A',
        'completed_at': completed_at.isoformat(),
        'progress': '100',
        'current_phase': parent_status,
    })
    r.expire(f"job:{parent_job_id}", 86400)
    r.delete(parallel_scan.shards_remaining_key(parent_id))
    print(
        f"[merge {parent_id[:8]}] {parent_status} | shards {completed_n}/{len(children)} ok | "
        f"findings(union): {len(union_findings)} saved:{saved} | score:{agg_score} grade:{agg_grade}",
        flush=True,
    )


async def _fold_cancelled_parallel_parent(parent_id: str | None, log_prefix: str) -> int | None:
    return await fold_cancelled_parent(
        db_pool, parent_id, log_prefix, redis_provider=get_redis,
        finding_merge_key=parallel_scan.finding_merge_key, fingerprint=generate_finding_fingerprint,
        save_findings=save_findings,
    )


async def _reconcile_parallel_child_completion(parent_id: str | None, r, log_prefix: str) -> None:
    """Notify the parent barrier that one child reached a terminal state."""
    if not parent_id:
        return
    try:
        r.decr(parallel_scan.shards_remaining_key(parent_id))
    except Exception:
        pass
    try:
        async with db_pool.acquire() as conn:
            enqueued = await parallel_scan.reconcile_parallel_parent(
                conn, parent_id, r, QUEUE_NAME
            )
        if enqueued:
            print(f"[{log_prefix}] all children terminal -> enqueued merge for {parent_id[:8]}", flush=True)
    except Exception as e:
        print(f"[{log_prefix}] merge reconcile error: {e}", flush=True)
    await _fold_cancelled_parallel_parent(parent_id, log_prefix)


async def process_exploit_batch_job(job_data: dict):
    """Continuous ASM exploitation (docs §16): claim a batch of untested/stale
    inventory endpoints, test them, save findings, and stamp the inventory."""
    job_id = job_data.get('job_id', 'unknown')
    scan_id = job_data.get('scan_id')
    parent_id = job_data.get('parent_scan_id')
    target_id = job_data.get('target_id')
    target = job_data.get('target')
    options = job_data.get('options', {}) or {}
    campaign_id = job_data.get('campaign_id')
    batch_size = int(job_data.get('batch_size') or 100)
    stale_days = int(job_data.get('stale_days') if job_data.get('stale_days') is not None else 30)
    exploit_depth = bool(job_data.get('exploit_depth'))
    coverage_dynamic_worker = bool(options.get('coverage_dynamic_worker') or job_data.get('coverage_dynamic_worker'))
    campaign_only = bool(job_data.get('campaign_only') or options.get('coverage_dynamic_campaign_only'))
    check_family = asm_inventory.normalize_check_family(
        job_data.get('check_family')
        or options.get('coverage_attempt_family')
        or options.get('asm_check_family')
        or 'all'
    )
    endpoint_filter = asm_inventory.normalize_endpoint_filter(
        job_data.get('endpoint_filter') or options.get('asm_endpoint_filter')
    )
    finish_campaign_on_complete = bool(job_data.get('finish_campaign_on_complete', not bool(parent_id)))
    worker_id = _worker_runtime_identity() or f"worker:{job_id[:8]}"
    r = get_redis()
    now = utc_now()
    slot_acquired = False

    # Register the dispatcher's hold before any early return can strand it.
    await domain_rate.track_dispatch_hold(db_pool, job_data)

    if parent_id:
        async with db_pool.acquire() as conn:
            current = await conn.fetchrow("""
                SELECT child.status, parent.status AS parent_status
                FROM scans child
                LEFT JOIN scans parent ON child.parent_scan_id = parent.id
                WHERE child.id = $1
            """, uuid.UUID(scan_id))
        if current and (current['status'] == 'cancelled' or current['parent_status'] == 'cancelled'):
            print(f"[asm {job_id[:8]}] Coverage batch already cancelled; skipping", flush=True)
            if current['status'] != 'cancelled':
                async with db_pool.acquire() as conn:
                    await conn.execute("""
                        UPDATE scans
                        SET status = 'cancelled',
                            error_message = 'Cancelled by parent scan',
                            completed_at = NOW(),
                            progress = 100,
                            current_phase = 'cancelled'
                        WHERE id = $1
                    """, uuid.UUID(scan_id))
            r.hset(
                f"job:{job_id}",
                mapping={'status': 'cancelled', 'progress': '100', 'current_phase': 'cancelled'},
            )
            r.expire(f"job:{job_id}", 86400)
            try:
                async with db_pool.acquire() as conn:
                    await parallel_scan.reconcile_parallel_parent(conn, parent_id, r, QUEUE_NAME)
            except Exception as e:
                print(f"[asm {job_id[:8]}] merge reconcile error after cancelled batch skip: {e}", flush=True)
            return

    if campaign_only and not campaign_id:
        error_message = "campaign_only exploit batch missing campaign_id"
        print(f"[asm {job_id[:8]}] {error_message}", flush=True)
        async with db_pool.acquire() as conn:
            await conn.execute(
                """UPDATE scans SET status='failed', current_phase='corrupt_shard_context',
                       progress=100, completed_at=$1, error_message=$2 WHERE id=$3""",
                utc_now(), error_message, uuid.UUID(scan_id),
            )
        r.hset(
            f"job:{job_id}",
            mapping={
                'status': 'failed',
                'scan_id': scan_id,
                'current_phase': 'corrupt_shard_context',
                'progress': '100',
                'error_message': error_message,
            },
        )
        r.expire(f"job:{job_id}", 86400)
        await _reconcile_parallel_child_completion(parent_id, r, f"asm {job_id[:8]}")
        return

    slot_id = _shard_attempt_id(job_id)
    if parent_id:
        slot_acquired, shard_limit = _try_acquire_parallel_shard_slot(
            r, parent_id, options, slot_id=slot_id
        )
        if not slot_acquired:
            canonical_queue = isinstance(job_data.get("_canonical_queue_payload"), Mapping)
            wait_cycles = int((
                _redis_scalar_text(r.hget(f"job:{job_id}", "shard_slot_wait_cycles"))
                if canonical_queue else job_data.get('shard_slot_wait_cycles') or 0
            ) or 0) + 1
            requeued = _safe_requeue_payload(job_data)
            if not canonical_queue:
                requeued['shard_slot_wait_cycles'] = wait_cycles
                requeued['last_shard_slot_wait_at'] = utc_now_iso()
            enqueue_job(r, QUEUE_NAME, requeued)
            r.hset(f"job:{job_id}", mapping={
                'status': 'queued',
                'scan_id': scan_id,
                'current_phase': 'waiting_for_shard_slot',
                'parallel_shard_concurrency': str(shard_limit),
                'shard_slot_wait_cycles': str(wait_cycles),
            })
            r.expire(f"job:{job_id}", 86400)
            if wait_cycles == 1 or wait_cycles % 15 == 0:
                print(
                    f"[asm {job_id[:8]}] Coverage batch waiting for parent slot "
                    f"({shard_limit} max active children for {parent_id[:8]}; wait_cycle {wait_cycles})",
                    flush=True,
                )
            await asyncio.sleep(PARALLEL_SHARD_REQUEUE_DELAY_SECONDS)
            return

    handoff_status = await _confirmed_scan_handoff_status(scan_id)
    if handoff_status not in {'pending', 'queued'}:
        print(
            f"[asm {job_id[:8]}] scan is {handoff_status}; queued worker job skipped",
            flush=True,
        )
        r.hset(
            f"job:{job_id}",
            mapping={
                'status': handoff_status,
                'scan_id': scan_id or '',
                'progress': '100' if handoff_status in {'completed', 'cancelled', 'failed'} else '0',
                'current_phase': handoff_status,
            },
        )
        r.expire(f"job:{job_id}", 86400)
        if slot_acquired:
            _release_parallel_shard_slot(r, parent_id, slot_id)
        return

    # Claim the durable scan row before leasing endpoints. This makes a failed or
    # cancelled row authoritative even when Redis accepted the enqueue but the API lost
    # the response and marked its pending handoff failed.
    async with db_pool.acquire() as conn:
        scan_claim = await conn.execute(
            """
            UPDATE scans SET status='running', started_at=COALESCE(started_at, $1),
                current_phase='asm_claiming'
            WHERE id=$2 AND status IN ('pending', 'queued')
            """,
            now,
            uuid.UUID(scan_id),
        )
        if scan_claim.endswith("0"):
            current_status = await conn.fetchval(
                "SELECT status FROM scans WHERE id=$1",
                uuid.UUID(scan_id),
            )
        else:
            current_status = "running"
    if scan_claim.endswith("0"):
        current_status = str(current_status or "not_claimable")
        print(
            f"[asm {job_id[:8]}] scan is {current_status}; queued worker job skipped",
            flush=True,
        )
        r.hset(
            f"job:{job_id}",
            mapping={
                'status': current_status,
                'scan_id': scan_id or '',
                'progress': '100' if current_status in {'completed', 'cancelled', 'failed'} else '0',
                'current_phase': current_status,
            },
        )
        r.expire(f"job:{job_id}", 86400)
        if slot_acquired:
            _release_parallel_shard_slot(r, parent_id, slot_id)
        return

    # Canonical standalone ASM batches freeze and lease their exact endpoint IDs
    # before queue handoff so the action manifest cannot diverge from inventory
    # accounting. Parallel compatibility tests may call this handler directly;
    # only those non-queued paths retain worker-side selection.
    claimed: list[dict] = []
    canonical_claim_ids = (
        job_data.get("claimed_endpoint_ids")
        if isinstance(job_data.get("_canonical_asm_queue_payload"), Mapping)
        else None
    )
    claim_error: str | None = None
    try:
        async with db_pool.acquire() as conn:
            if canonical_claim_ids is not None:
                claimed = await asm_inventory.load_leased_test_batch(
                    conn,
                    canonical_claim_ids,
                    lease_owner=job_id,
                )
                if len(claimed) != len(canonical_claim_ids):
                    claim_error = (
                        "canonical ASM endpoint lease changed or expired before execution"
                    )
            else:
                claimed = await asm_inventory.claim_test_batch(
                    conn,
                    target_id,
                    limit=batch_size,
                    stale_days=stale_days,
                    lease_owner=f"{worker_id}:{job_id}",
                    campaign_id=campaign_id,
                    campaign_only=campaign_only,
                    check_family=check_family,
                    endpoint_filter=endpoint_filter,
                    auth_state=options.get('auth_state'),
                )
    except Exception as e:
        claim_error = str(e)
        print(f"[asm {job_id[:8]}] claim error: {e}", flush=True)

    if claim_error:
        completed_at = utc_now()
        async with db_pool.acquire() as conn:
            await conn.execute(
                """UPDATE scans SET status='failed', current_phase='scope_revalidation_failed',
                       progress=100, completed_at=$1, error_message=$2 WHERE id=$3""",
                completed_at, claim_error[:2000], uuid.UUID(scan_id),
            )
            if finish_campaign_on_complete:
                await asm_inventory.finish_campaign(
                    conn, campaign_id, status='failed'
                )
        r.hset(
            f"job:{job_id}",
            mapping={
                'status': 'failed',
                'current_phase': 'scope_revalidation_failed',
                'progress': '100',
                'error_message': claim_error[:1000],
            },
        )
        r.expire(f"job:{job_id}", 86400)
        if slot_acquired:
            _release_parallel_shard_slot(r, parent_id, slot_id)
        await _reconcile_parallel_child_completion(
            parent_id, r, f"asm {job_id[:8]}"
        )
        return

    if not claimed:
        async with db_pool.acquire() as conn:
            await conn.execute(
                """UPDATE scans SET status='completed', current_phase='no_untested_endpoints',
                       coverage_status='partial', progress=100, completed_at=$1, findings_count=0 WHERE id=$2""",
                utc_now(), uuid.UUID(scan_id),
            )
            if finish_campaign_on_complete:
                await asm_inventory.finish_campaign(conn, campaign_id, status='completed')
        r.hset(f"job:{job_id}", mapping={'status': 'completed', 'current_phase': 'no_untested_endpoints', 'progress': '100'})
        r.expire(f"job:{job_id}", 86400)
        print(f"[asm {job_id[:8]}] no untested/stale endpoints to test", flush=True)
        if slot_acquired:
            _release_parallel_shard_slot(r, parent_id, slot_id)
        await _reconcile_parallel_child_completion(parent_id, r, f"asm {job_id[:8]}")
        return

    auth_state = asm_inventory.normalize_auth_state(claimed[0].get('auth_state') if claimed else "anonymous")
    endpoints = [
        asm_inventory.to_custom_endpoint(
            c['method'], c['path'], c['param_shape'],
            param_location=c.get('param_location') or 'query',
            replay_spec=c.get('replay_spec'),
        )
        for c in claimed
    ]
    endpoint_ids = [c['id'] for c in claimed]
    batch_lease_owner = job_id if canonical_claim_ids is not None else f"{worker_id}:{job_id}"

    try:
        async with db_pool.acquire() as conn:
            rate = await _reserve_target_domain_endpoint_budget(
                conn,
                r,
                target_id=target_id,
                amount=len(endpoint_ids),
                already_reserved=int(job_data.get('domain_rate_reserved') or 0),
                all_or_nothing=(canonical_claim_ids is not None),
                entry_id=str(job_data.get('domain_rate_hold_id') or scan_id),
            )
    except Exception as exc:
        rate = {"granted": 0, "limited": True, "requested": len(endpoint_ids), "reason": str(exc)}
    rate_entry = str(rate.get("entry_id") or job_data.get('domain_rate_hold_id') or scan_id)
    granted, reduction = max(0, int(rate.get("granted") or 0)), None
    if await _maybe_fail_unadmittable_canonical_batch(
        db_pool, r, asm_inventory, domain_rate,
        canonical_claim_ids=canonical_claim_ids, endpoint_ids=endpoint_ids,
        rate=rate, rate_entry=rate_entry, scan_id=scan_id, job_id=job_id,
        campaign_id=campaign_id, finish_campaign_on_complete=finish_campaign_on_complete,
        completed_at=utc_now(),
    ):
        if slot_acquired:
            _release_parallel_shard_slot(r, parent_id, slot_id)
        await _reconcile_parallel_child_completion(parent_id, r, f"asm {job_id[:8]}")
        return
    defer_canonical_partial = bool(canonical_claim_ids is not None and 0 < granted < len(endpoint_ids))
    if (granted <= 0 or defer_canonical_partial) and endpoint_ids:
        if defer_canonical_partial:
            domain_rate.measure(rate_entry, 0)
        await _handle_rate_deferral_leases(
            db_pool, asm_inventory,
            canonical_claim_ids=canonical_claim_ids, endpoint_ids=endpoint_ids,
            job_id=job_id, legacy_release_fn=lambda conn, ids: _release_claimed_endpoints_for_domain_rate(conn, ids, batch_lease_owner),
        )
        if slot_acquired:
            _release_parallel_shard_slot(r, parent_id, slot_id)
            slot_acquired = False
        async with db_pool.acquire() as conn:
            released_claim = await domain_rate.record_wait(
                conn, r, job_data, job_id=job_id, scan_id=scan_id, rate=rate,
                status="pending", from_statuses=("running",),
            )
        if released_claim.endswith("0"):
            await _release_canonical_lease_best_effort(
                db_pool, asm_inventory,
                canonical_claim_ids=canonical_claim_ids, endpoint_ids=endpoint_ids, job_id=job_id,
            )
            current_status = str(current_status or "not_claimable")
            print(
                f"[asm {job_id[:8]}] scan became terminal before domain-rate requeue; skipping",
                flush=True,
            )
            return
        await _requeue_for_domain_rate(
            r,
            job_data,
            job_id=job_id,
            scan_id=scan_id,
            parent_id=parent_id,
            log_prefix=f"asm {job_id[:8]}",
            rate=rate,
        )
        return
    if 0 < granted < len(endpoint_ids):
        denied_ids = endpoint_ids[granted:]
        try:
            async with db_pool.acquire() as conn:
                await _release_claimed_endpoints_for_domain_rate(conn, denied_ids, batch_lease_owner)
        except Exception as exc:
            print(f"[asm {job_id[:8]}] partial domain-rate release error: {exc}", flush=True)
        claimed = claimed[:granted]
        endpoints = endpoints[:granted]
        endpoint_ids = endpoint_ids[:granted]
        reduction = domain_rate.reduction_record(rate)
        async with db_pool.acquire() as conn:
            await conn.execute(
                "UPDATE scans SET domain_rate_json=$2::jsonb WHERE id=$1",
                uuid.UUID(scan_id), json.dumps(domain_rate.admitted_record(rate, reduction)),
            )
        print(f"[asm {job_id[:8]}] {reduction['reason']}", flush=True)

    print(
        f"[asm {job_id[:8]}] testing {len(endpoints)} inventory endpoints "
        f"(auth_state={auth_state}, check_family={check_family}, endpoint_filter={endpoint_filter or 'all'}, "
        f"exploit_depth={exploit_depth})",
        flush=True,
    )

    # Active testing over the injected endpoints; lean discovery (they're known).
    scoped_opts = _asm_scan_options_for_auth_state(options, auth_state, check_family=check_family)
    if scoped_opts is None:
        completed_at = utc_now()
        result = {
            'target': target,
            'findings': [],
            'result': {'score': None, 'grade': None},
            'scan_metadata': {
                'asm_auth_state': auth_state,
                'auth_missing': True,
                'partial': True,
                'grade_reliable': False,
                'claimed_endpoints': len(endpoint_ids),
            },
        }
        transitioned = False
        try:
            async with db_pool.acquire() as conn, conn.transaction():
                owned = await asm_inventory.lock_owned_endpoint_ids(conn, endpoint_ids, batch_lease_owner)
                await asm_inventory.mark_partial(conn, owned, verdict='auth_missing', lease_owner=batch_lease_owner)
                await asm_inventory.record_endpoint_attempts(
                    conn,
                    owned,
                    scan_id=scan_id,
                    parent_scan_id=parent_id,
                    campaign_id=campaign_id,
                    worker_id=worker_id,
                    auth_state=auth_state,
                    check_family=check_family,
                    started_at=now,
                    completed_at=completed_at,
                    status='auth_missing',
                    attempted_params_count=0,
                    completed_params_count=0,
                    error_summary=f"auth_state={auth_state} credentials unavailable",
                    scanner_telemetry_json={
                        "claimed_endpoints": len(endpoint_ids),
                        "per_endpoint_telemetry": False,
                    },
                )
                await _record_asm_executor_tool_receipt(
                    conn,
                    scan_id=scan_id,
                    job_id=job_id,
                    target=target,
                    target_id=target_id,
                    parent_scan_id=parent_id,
                    campaign_id=campaign_id,
                    options=options,
                    result=result,
                    action="batch",
                    status="skipped",
                    parser_status="not_applicable",
                    started_at=now,
                    completed_at=completed_at,
                    duration_seconds=0,
                    endpoint_ids=endpoint_ids,
                    auth_state=auth_state,
                    check_family=check_family,
                    endpoint_filter=endpoint_filter,
                    summary={
                        "claimed_endpoints": len(endpoint_ids),
                        "skip_reason": "auth_missing",
                    },
                )
                transition = await conn.execute(
                    """UPDATE scans SET status='completed', result=$1, score=NULL, grade=NULL,
                           findings_count=0, completed_at=$2, duration_seconds=0,
                           progress=100, current_phase='auth_missing', coverage_status='partial', error_message=NULL
                       WHERE id=$3 AND status IN ('running', 'pending')""",
                    json.dumps(result), completed_at, uuid.UUID(scan_id),
                )
                if transition == "UPDATE 1" and finish_campaign_on_complete:
                    await asm_inventory.finish_campaign(conn, campaign_id, status='completed')
            transitioned = transition == "UPDATE 1"
        except Exception as e:
            print(f"[asm {job_id[:8]}] auth-missing inventory stamp error: {e}", flush=True)
        if not transitioned:
            if slot_acquired:
                _release_parallel_shard_slot(r, parent_id, slot_id)
            await _reconcile_parallel_child_completion(parent_id, r, f"asm {job_id[:8]}")
            return
        filepath = await persist_result_artifact(
            result, job_id, scan_id, parent_scan_id=parent_id, shard_index=job_data.get('shard_index'),
        )
        r.hset(f"job:{job_id}", mapping={
            'status': 'completed',
            'result_path': filepath,
            'completed_at': completed_at.isoformat(),
            'progress': '100',
            'current_phase': 'auth_missing',
        })
        r.expire(f"job:{job_id}", 86400)
        print(
            f"[asm {job_id[:8]}] skipped {len(endpoint_ids)} endpoints: "
            f"auth_state={auth_state} no longer available",
            flush=True,
        )
        if slot_acquired:
            _release_parallel_shard_slot(r, parent_id, slot_id)
        await _reconcile_parallel_child_completion(parent_id, r, f"asm {job_id[:8]}")
        return

    scan_opts = scoped_opts
    scan_opts['run_kind'] = 'asm_dynamic_batch' if coverage_dynamic_worker else 'asm_batch'
    scan_opts['parallel'] = False
    for k in (
        'scan_type', 'legacy_scan_type', 'quick', 'thorough',
        'shard_strategy', 'shards', 'auth_state_shards',
    ):
        scan_opts.pop(k, None)
    scan_opts['custom_endpoints'] = endpoints
    if coverage_dynamic_worker:
        scan_opts['focused_endpoints_only'] = True
        scan_opts['zero_rediscovery'] = True
        # Honor the planner's per-shard designation: exactly one coverage shard
        # per auth state runs host-wide global/posture checks
        # (skip_global_checks=False); the rest skip them so we don't re-emit the
        # same CSP/TLS/DNS findings per shard. Default to skipping when the
        # planner didn't say.
        scan_opts['skip_global_checks'] = bool(options.get('skip_global_checks', True))
    # Honor the planner's per-shard active budget when it set one; otherwise size it
    # with the SAME realistic per-endpoint cost as the coverage planner
    # (_coverage_active_seconds: ~20-32s/endpoint). The old hardcoded 8s/endpoint
    # re-clamped a shard planned at e.g. 1120s down to 320s, stopping SQLi after a
    # couple of endpoints — the dynamic pull-worker / ASM batch path was silently
    # overriding the planner.
    _planned_secs = (options.get('custom_budget') or {}).get('active_max_seconds')
    if isinstance(_planned_secs, (int, float)) and _planned_secs > 0:
        _active_secs = int(_planned_secs)
    else:
        _active_secs = parallel_scan._coverage_active_seconds(
            {**options, 'exploit_depth': exploit_depth}, len(endpoints)
        )
    lean = {
        'max_urls': 200, 'browser_max_pages': 5, 'browser_max_depth': 1,
        'param_discovery_url_limit': 0, 'param_discovery_max_params': 0,
        'nuclei_max_targets': 50,
        'active_max_endpoints': len(endpoints),
        'active_max_seconds': _active_secs,
        # Bound the WHOLE batch so a hang on a slow/remote endpoint can't tie up
        # the claimed in_progress endpoints for hours (the target's default smart
        # max_duration is 600 min). This watchdog must comfortably EXCEED the
        # active budget, not sit ~5 min above it: auth/setup/report overhead plus
        # CPU/IO/target contention when many batches run concurrently push real
        # wall-clock well past active_max_seconds, and a too-tight cap kills the
        # batch mid-active-scan — losing every finding for the claimed endpoints.
        # Give ~2x the active budget plus fixed overhead (more under exploit depth).
        'max_duration_minutes': max(
            15, min(90, (_active_secs // 60) * 2 + (20 if exploit_depth else 10))
        ),
    }
    if coverage_dynamic_worker:
        lean.update({
            'browser_max_pages': 0,
            'api_probe_limit': 0,
            'nuclei_max_targets': 0,
            'phase4_max_seconds': 0,
        })
        if check_family == 'bola':
            # Dynamic workers normally disable Phase 4 to keep SQLi/XSS lanes
            # lean. BOLA/IDOR is implemented in Phase 4, so a focused BOLA lane
            # must preserve a bounded Phase 4 window or it never executes.
            lean['phase4_max_seconds'] = parallel_scan.BOLA_DYNAMIC_PHASE4_SECONDS
    if exploit_depth:
        scan_opts['no_early_stop'] = True
        lean.update({'sqli_extract_max': 8, 'oob_max_findings': 8, 'max_findings_per_family': None})
    # ASM campaigns are an internal inventory workflow, not a parallel Scan
    # child. Keep their bounded scanner adapter options local instead of routing
    # them through the canonical parallel-plan budget normalizer.
    asm_budget = dict(scan_opts.get("custom_budget") or {})
    asm_budget.update(lean)
    scan_opts["custom_budget"] = asm_budget

    async with db_pool.acquire() as conn:
        update_result = await conn.execute(
            """
            UPDATE scans SET status='running', started_at=COALESCE(started_at, $1),
                current_phase='asm_exploit'
            WHERE id=$2 AND status='running'
            """,
            now, uuid.UUID(scan_id),
        )
    if update_result.endswith("0"):
        print(f"[asm {job_id[:8]}] Coverage batch cancelled before start; releasing claimed endpoints", flush=True)
        completed_at = utc_now()
        cancelled_result = {
            "target": target,
            "findings": [],
            "result": {"score": None, "grade": None},
            "scan_metadata": {
                "asm_cancelled_before_start": True,
                "claimed_endpoints": len(endpoint_ids),
            },
        }
        try:
            async with db_pool.acquire() as conn:
                await conn.execute(
                    """UPDATE target_endpoints
                       SET test_status='untested', last_attempt_status='cancelled',
                           lease_owner=NULL, lease_expires_at=NULL, updated_at=NOW()
                       WHERE id = ANY($1::uuid[]) AND test_status='in_progress' AND lease_owner=$2""",
                    endpoint_ids, batch_lease_owner,
                )
                await _record_asm_executor_tool_receipt(
                    conn,
                    scan_id=scan_id,
                    job_id=job_id,
                    target=target,
                    target_id=target_id,
                    parent_scan_id=parent_id,
                    campaign_id=campaign_id,
                    options=scan_opts,
                    result=cancelled_result,
                    action="batch",
                    status="skipped",
                    parser_status="not_run",
                    started_at=now,
                    completed_at=completed_at,
                    duration_seconds=int((completed_at - now).total_seconds()),
                    endpoint_ids=endpoint_ids,
                    auth_state=auth_state,
                    check_family=check_family,
                    endpoint_filter=endpoint_filter,
                    summary={
                        "claimed_endpoints": len(endpoint_ids),
                        "skip_reason": "cancelled_before_start",
                    },
                )
        except Exception:
            pass
        if slot_acquired:
            _release_parallel_shard_slot(r, parent_id, slot_id)
        r.hset(
            f"job:{job_id}",
            mapping={'status': 'cancelled', 'progress': '100', 'current_phase': 'cancelled'},
        )
        r.expire(f"job:{job_id}", 86400)
        if parent_id:
            try:
                async with db_pool.acquire() as conn:
                    await parallel_scan.reconcile_parallel_parent(conn, parent_id, r, QUEUE_NAME)
            except Exception as e:
                print(f"[asm {job_id[:8]}] merge reconcile error after cancelled batch start: {e}", flush=True)
        return
    r.hset(f"job:{job_id}", mapping={'status': 'running', 'scan_id': scan_id, 'started_at': now.isoformat(), 'heartbeat': now.isoformat()})

    stop_heartbeat = threading.Event()
    hb = threading.Thread(
        target=send_heartbeats,
        args=(job_id, stop_heartbeat, parent_id, slot_id),
        name=f"heartbeat-{job_id[:8]}",
        daemon=True,
    )
    hb.start()
    error = None
    lease_task = asyncio.create_task(asm_inventory.keep_test_batch_leased(
        db_pool, endpoint_ids, lease_owner=batch_lease_owner, scan_id=scan_id,
    ))
    try:
        try:
            scan_opts = await _hydrate_generic_scan_credentials(scan_opts, scan_id)
            scan_opts = await _hydrate_managed_scan_credentials(scan_opts, scan_id)
            domain_rate.mark_executing(rate_entry)
            result = await _execute_reserved_deterministic_scan(
                target, scan_opts, scan_id=scan_id, job_id=job_id,
            )
        except Exception as e:
            result = {'target': target, 'error': str(e), 'result': {'score': None, 'grade': None}, 'findings': []}
        domain_rate.annotate_result(result, reduction)
        # A cancelled batch keeps what its settled actions confirmed, as a partial attempt
        # (endpoints it did not finish go back to the inventory); the batch stays cancelled
        # and its campaign is not completed by it.
        batch_cancelled = is_kept_cancelled_report(result)
        findings = result.get('findings', []) or []
        error = result.get('error')
        meta = result.get('scan_metadata') if isinstance(result.get('scan_metadata'), dict) else {}
        partial = bool(meta.get('partial') or meta.get('timed_out'))
        score = result.get('result', {}).get('score')
        grade = result.get('result', {}).get('grade')
        completed_at = utc_now()
        duration = int((completed_at - now).total_seconds())
        telemetry_present = _active_endpoint_telemetry_present(result)
        attempts = _active_endpoint_attempts_from_report(result) if telemetry_present else []
        if error:
            receipt_status = "failed"
            receipt_parser_status = "failed"
        elif meta.get('timed_out'):
            receipt_status = "timeout"
            receipt_parser_status = "partial"
        elif partial:
            receipt_status = "recorded"
            receipt_parser_status = "partial"
        elif telemetry_present:
            receipt_status = "success"
            receipt_parser_status = "parsed"
        else:
            receipt_status = "recorded"
            receipt_parser_status = "partial"
        try:
            async with db_pool.acquire() as conn:
                await _record_asm_executor_tool_receipt(
                    conn,
                    scan_id=scan_id,
                    job_id=job_id,
                    target=target,
                    target_id=target_id,
                    parent_scan_id=parent_id,
                    campaign_id=campaign_id,
                    options=scan_opts,
                    result=result,
                    action="batch",
                    status=receipt_status,
                    parser_status=receipt_parser_status,
                    started_at=now,
                    completed_at=completed_at,
                    duration_seconds=duration,
                    endpoint_ids=endpoint_ids,
                    auth_state=auth_state,
                    check_family=check_family,
                    endpoint_filter=endpoint_filter,
                    error=error,
                    timed_out=bool(meta.get('timed_out')),
                    summary={
                        "claimed_endpoints": len(endpoint_ids),
                        "assigned_endpoints": len(endpoints),
                        "attempts_reported": len(attempts),
                        "findings_count": len(findings),
                        "telemetry_present": telemetry_present,
                        "partial": partial,
                    },
                )
        except Exception as e:
            print(f"[asm {job_id[:8]}] ASM receipt record error: {e}", flush=True)
        filepath = await persist_result_artifact(
            result,
            job_id,
            scan_id,
            parent_scan_id=parent_id,
            shard_index=job_data.get('shard_index'),
        )
        saved = 0
        if target_id and findings and not error and not parent_id:
            try:
                saved = await save_findings(scan_id, target_id, findings)
            except Exception as e:
                print(f"[asm {job_id[:8]}] save_findings error: {e}", flush=True)
        # The final transaction takes over from periodic renewals with a row lock.
        lease_task.cancel()
        await asyncio.gather(lease_task, return_exceptions=True)
        inventory_gap = None
        lost_leases = 0
        if not error:
            try:
                async with db_pool.acquire() as conn, conn.transaction():
                    owned = await asm_inventory.lock_owned_endpoint_ids(conn, endpoint_ids, batch_lease_owner)
                    lost_leases = len(endpoint_ids) - len(owned)
                    if lost_leases:
                        inventory_gap = "asm_lease_lost"
                    if telemetry_present:
                        recorded = {'completed_ids': [], 'partial_ids': [], 'error_ids': []}
                        if attempts:
                            recorded = await _record_endpoint_telemetry_attempts(
                                conn,
                                target_id=target_id,
                                attempts=attempts,
                                scan_id=scan_id,
                                parent_scan_id=parent_id,
                                campaign_id=campaign_id,
                                worker_id=worker_id,
                                auth_state=auth_state,
                                check_family=check_family,
                                started_at=now,
                                completed_at=completed_at,
                                source='dynamic_full_coverage_batch' if coverage_dynamic_worker else 'asm_exploit_batch',
                                owned_ids={str(eid) for eid in owned},
                            )
                        completed_ids = list(dict.fromkeys(recorded['completed_ids']))
                        incomplete_ids = list(dict.fromkeys(recorded['partial_ids'] + recorded['error_ids']))
                        accounted = {str(eid) for eid in completed_ids + incomplete_ids}
                        missing_ids = [eid for eid in owned if str(eid) not in accounted]
                        if completed_ids:
                            await asm_inventory.mark_tested(
                                conn,
                                completed_ids,
                                verdict=('findings' if findings else 'clean'),
                                lease_owner=batch_lease_owner,
                            )
                        incomplete_n = len(endpoint_ids) - len(completed_ids)
                        domain_rate.measure(rate_entry, incomplete_n)
                        if missing_ids:
                            incomplete_ids.extend(missing_ids)
                            await asm_inventory.record_endpoint_attempts(
                                conn,
                                missing_ids,
                                scan_id=scan_id,
                                parent_scan_id=parent_id,
                                campaign_id=campaign_id,
                                worker_id=worker_id,
                                auth_state=auth_state,
                                check_family=check_family,
                                started_at=now,
                                completed_at=completed_at,
                                status='partial',
                                attempted_params_count=0,
                                completed_params_count=0,
                                error_summary='not_reported_by_scanner_telemetry',
                                scanner_telemetry_json={
                                    "claimed_endpoints": len(endpoint_ids),
                                    "per_endpoint_telemetry": True,
                                    "missing_from_telemetry": True,
                                },
                            )
                        incomplete_ids = list(dict.fromkeys(incomplete_ids))
                        if incomplete_ids:
                            verdict = 'partial_findings' if findings else ('partial_timeout' if meta.get('timed_out') else 'partial')
                            await asm_inventory.mark_partial(conn, incomplete_ids, verdict=verdict, lease_owner=batch_lease_owner)
                    elif not batch_cancelled and isinstance(result.get('canonical_action_execution'), Mapping):
                        _, incomplete_n = await _record_canonical_v2_asm_evidence(
                            conn, asm_inventory,
                            claimed=claimed, findings=findings, result=result,
                            scan_id=scan_id, parent_id=parent_id, campaign_id=campaign_id,
                            worker_id=worker_id, auth_state=auth_state, check_family=check_family,
                            started_at=now, completed_at=completed_at, lease_owner=batch_lease_owner,
                        )
                        domain_rate.measure(rate_entry, incomplete_n)
                    else:
                        incomplete_n = len(endpoint_ids)
                        domain_rate.measure(rate_entry, incomplete_n)
                        await asm_inventory.record_incomplete_batch(
                            conn, owned, lease_owner=batch_lease_owner, partial=partial,
                            timed_out=bool(meta.get('timed_out')), claimed_count=len(endpoint_ids),
                            findings_count=len(findings), scan_id=scan_id, parent_scan_id=parent_id,
                            campaign_id=campaign_id, worker_id=worker_id, auth_state=auth_state,
                            check_family=check_family, started_at=now, completed_at=completed_at,
                        )
                    if incomplete_n and not inventory_gap:
                        inventory_gap = "asm_endpoint_coverage_incomplete"
                    if finish_campaign_on_complete and not batch_cancelled:
                        # Campaigns have no partial terminal state. Preserve the partial
                        # report but fail a standalone campaign that lost ownership.
                        await asm_inventory.finish_campaign(
                            conn, campaign_id, status='failed' if lost_leases else 'completed',
                        )
            except Exception as e:
                inventory_gap = "asm_inventory_stamp_failed"
                print(f"[asm {job_id[:8]}] inventory stamp error: {e}", flush=True)
            if inventory_gap and not batch_cancelled:
                partial = True
                _mark_inventory_gap(result, reason=inventory_gap, lost_leases=lost_leases)
                filepath = await persist_result_artifact(
                    result, job_id, scan_id, parent_scan_id=parent_id, shard_index=job_data.get('shard_index'),
                )
            try:
                # Worklist refresh is best effort and must not roll back committed evidence.
                async with db_pool.acquire() as conn:
                    wl = await _harvest_asm_batch_worklist(
                        conn, result, scan_id=scan_id, target_url=target, scan_opts=scan_opts,
                    )
                    if wl:  # keep inventory fresh with anything new this run surfaced
                        await asm_inventory.upsert_endpoints(
                            conn, target_id, wl, source='asm', auth_state=auth_state,
                            scan_id=scan_id,
                        )
            except Exception as e:
                print(f"[asm {job_id[:8]}] inventory worklist refresh error: {e}", flush=True)
        else:
            try:
                async with db_pool.acquire() as conn, conn.transaction():
                    owned = await asm_inventory.lock_owned_endpoint_ids(conn, endpoint_ids, batch_lease_owner)
                    await asm_inventory.mark_partial(conn, owned, verdict='error', lease_owner=batch_lease_owner)
                    await asm_inventory.record_endpoint_attempts(
                        conn,
                        owned,
                        scan_id=scan_id,
                        parent_scan_id=parent_id,
                        campaign_id=campaign_id,
                        worker_id=worker_id,
                        auth_state=auth_state,
                        check_family=check_family,
                        started_at=now,
                        completed_at=completed_at,
                        status='error',
                        attempted_params_count=0,
                        completed_params_count=0,
                        error_summary=str(error)[:1000],
                        scanner_telemetry_json={
                            "claimed_endpoints": len(endpoint_ids),
                            "per_endpoint_telemetry": False,
                        },
                    )
                    if finish_campaign_on_complete:
                        await asm_inventory.finish_campaign(conn, campaign_id, status='failed')
            except Exception as e:
                print(f"[asm {job_id[:8]}] attempt-ledger error stamp failed: {e}", flush=True)
        terminal_phase = 'failed' if error else ('partial' if partial else 'completed')
        final_status = 'failed' if error else 'completed'
        async with db_pool.acquire() as conn, conn.transaction():
            current = await conn.fetchrow("SELECT status FROM scans WHERE id = $1 FOR UPDATE", uuid.UUID(scan_id))
            if current and current['status'] in ('failed', 'cancelled', 'completed'):
                final_status = current['status']
                terminal_phase = current['status']
            elif batch_cancelled:
                final_status = terminal_phase = 'cancelled'
                await conn.execute(
                    """UPDATE scans SET status='cancelled',
                              error_message=COALESCE(error_message, 'Cancelled by user')
                       WHERE id=$1 AND status NOT IN ('completed','failed','cancelled')""",
                    uuid.UUID(scan_id),
                )
            else:
                # Stored beside the score so a list view can show that a clean grade came
                # from a shallow scan without opening the report.
                assurance = (result.get("result") or {}).get("assurance_score")
                coverage = dict(result.get("coverage") or {})
                if error:
                    coverage["status"] = "failed"
                elif partial and coverage.get("status") not in {"failed", "cancelled"}:
                    coverage["status"] = "partial"
                else:
                    coverage["status"] = coverage.get("status") or "complete"
                await conn.execute(
                    """UPDATE scans SET status=$1, result=$2, score=$3, grade=$4, findings_count=$5,
                           completed_at=$6, duration_seconds=$7, progress=100, current_phase=$8,
                           error_message=$10, assurance_score=$11, coverage_status=$12, coverage_json=$13 WHERE id=$9""",
                    final_status, json.dumps(result), score, grade, len(findings),
                    completed_at, duration, terminal_phase, uuid.UUID(scan_id),
                    (error if error else None),
                    int(assurance) if isinstance(assurance, int) else None,
                    coverage["status"], json.dumps(coverage),
                )
        if batch_cancelled and final_status == 'cancelled':
            # The row stays cancelled; it stores the kept report the merge unions.
            await persist_kept_cancelled_scan(
                db_pool, scan_id=scan_id, result=result, completed_at=completed_at,
                duration=duration, coverage=result.get('coverage') if isinstance(result.get('coverage'), dict) else {},
                budget_used=None,
            )
        r.hset(f"job:{job_id}", mapping={
            'status': final_status, 'result_path': filepath,
            'completed_at': completed_at.isoformat(), 'progress': '100',
            'current_phase': terminal_phase,
        })
        r.expire(f"job:{job_id}", 86400)
        print(
            f"[asm {job_id[:8]}] done | tested {len(endpoints)} | auth_state {auth_state} | "
            f"findings {len(findings)} (saved {saved}) | partial {partial} | error {bool(error)}",
            flush=True,
        )
    finally:
        if not lease_task.done():
            lease_task.cancel()
            await asyncio.gather(lease_task, return_exceptions=True)
        stop_heartbeat.set()
        hb.join(timeout=max(1.0, HEARTBEAT_INTERVAL_SECONDS / 2))
        # Release any endpoints still 'in_progress' (error/crash) back to 'untested' to retry later.
        try:
            async with db_pool.acquire() as conn:
                await conn.execute(
                    """UPDATE target_endpoints
                       SET test_status='untested', last_attempt_status='failed',
                           lease_owner=NULL, lease_expires_at=NULL, updated_at=NOW()
                       WHERE id = ANY($1::uuid[]) AND test_status='in_progress' AND lease_owner=$2""",
                    endpoint_ids, batch_lease_owner,
                )
        except Exception:
            pass
        if slot_acquired:
            _release_parallel_shard_slot(r, parent_id, slot_id)
        await _reconcile_parallel_child_completion(parent_id, r, f"asm {job_id[:8]}")


STALE_REQUEUE_FAIL_AFTER_SECONDS = int(os.environ.get('SHAKERSCAN_STALE_FAIL_AFTER_SECONDS') or 180)
STALE_JOB_MAX_REQUEUE_HARD_CAP = 500  # backstop against a pathological tight loop


class ExecutionScopeError(RuntimeError):
    """Queued work no longer matches the control plane's durable scan scope."""


def _safe_requeue_payload(job_data: Mapping[str, Any]) -> dict[str, Any]:
    """Return the original secret-free canonical envelope after materialization."""
    asm_canonical = job_data.get("_canonical_asm_queue_payload")
    if isinstance(asm_canonical, Mapping):
        return dict(asm_canonical)
    canonical = job_data.get("_canonical_queue_payload")
    if isinstance(canonical, Mapping):
        return dict(canonical)
    return dict(job_data)


def _redis_scalar_text(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value or "")


async def _resolve_scan_job_target_addresses(target_url: str) -> tuple[str, ...]:
    parsed = urllib.parse.urlsplit(str(target_url or ""))
    hostname = str(parsed.hostname or "").strip().rstrip(".")
    if parsed.scheme.lower() not in {"http", "https"} or not hostname:
        raise CanonicalScanJobMaterializationError(
            "persisted Scan target URL has no resolvable HTTP(S) host"
        )
    try:
        return (str(ipaddress.ip_address(hostname)),)
    except ValueError:
        pass
    port = int(parsed.port or (443 if parsed.scheme.lower() == "https" else 80))
    try:
        records = await asyncio.get_running_loop().getaddrinfo(
            hostname, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP,
        )
    except OSError as exc:
        raise CanonicalScanJobMaterializationError(
            "runtime DNS resolution failed for scan-job/v2"
        ) from exc
    addresses: list[str] = []
    for record in records:
        try:
            address = str(ipaddress.ip_address(str(record[4][0]).split("%", 1)[0]))
        except (IndexError, ValueError):
            continue
        if address not in addresses:
            addresses.append(address)
        if len(addresses) >= 16:
            break
    if not addresses:
        raise CanonicalScanJobMaterializationError(
            "runtime DNS returned no usable address for scan-job/v2"
        )
    return tuple(addresses)


async def _materialize_scan_job_v2(queue_payload: Mapping[str, Any]) -> dict[str, Any]:
    """Load private Scan inputs only after proving the canonical Redis envelope."""
    scan_id = str(queue_payload.get("scan_id") or "").strip()
    try:
        scan_uuid = uuid.UUID(scan_id)
    except ValueError as exc:
        raise CanonicalScanJobMaterializationError(
            "queued scan-job/v2 has an invalid Scan identity"
        ) from exc
    async with db_pool.acquire() as conn:
        row = await conn.fetchrow(
            """
            SELECT target_id, target_url, job_id, options, scan_generation,
                   policy_json, budget_json, scan_job_payload, scan_job_digest,
                   parent_scan_id, scan_role, shard_index, shard_count, campaign_id
            FROM scans
            WHERE id=$1
            """,
            scan_uuid,
        )
    if not row:
        raise CanonicalScanJobMaterializationError(
            "queued scan-job/v2 has no durable Scan record"
        )
    addresses = await _resolve_scan_job_target_addresses(str(row["target_url"] or ""))
    materialized = materialize_canonical_scan_job(
        queue_payload, row, resolved_addresses=addresses,
    )
    campaign_id = _row_get(row, "campaign_id")
    materialized["campaign_id"] = str(campaign_id) if campaign_id else None
    return materialized


def _execution_target_key(value: Any) -> str:
    raw = str(value or "").strip()
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        return raw
    try:
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        return raw
    if parsed.scheme.lower() not in {"http", "https"} or not hostname:
        return raw
    host = hostname.lower().rstrip(".")
    host_authority = f"[{host}]" if ":" in host else host
    default_port = 80 if parsed.scheme.lower() == "http" else 443
    authority = host_authority if port in {None, default_port} else f"{host_authority}:{port}"
    path = parsed.path or "/"
    return urllib.parse.urlunsplit((parsed.scheme.lower(), authority, path, parsed.query, ""))


def _execution_target_authority(value: Any, *, default_scheme: str = "https") -> tuple[str, int] | None:
    raw = str(value or "").strip()
    parsed = urllib.parse.urlsplit(raw if "://" in raw else f"{default_scheme}://{raw}")
    try:
        host = str(parsed.hostname or "").lower().rstrip(".")
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    except ValueError:
        return None
    return (host, int(port)) if host else None


async def _revalidate_job_execution_scope(job_data: dict[str, Any]) -> bool:
    """Re-derive target/terminal scope immediately before worker execution.

    This does not classify public versus private targets: operators retain full
    freedom to scan authorized local labs. It fences stale or tampered queue
    payloads against the durable scan row and cancelled parent state.
    """
    raw_scan_id = str(job_data.get("scan_id") or "").strip()
    if not raw_scan_id:
        return True
    try:
        scan_id = uuid.UUID(raw_scan_id)
    except ValueError as exc:
        raise ExecutionScopeError("queued work has an invalid scan identity") from exc
    async with db_pool.acquire() as conn:
        row = await conn.fetchrow(
            """
            SELECT child.target_url, child.status, parent.status AS parent_status
            FROM scans child
            LEFT JOIN scans parent ON parent.id=child.parent_scan_id
            WHERE child.id=$1
            """,
            scan_id,
        )
    if not row:
        raise ExecutionScopeError("queued work has no durable scan record")
    if str(row.get("status") or "") in {"completed", "failed", "cancelled"}:
        return False
    if str(row.get("parent_status") or "") == "cancelled":
        return False
    queued_target = str(job_data.get("target") or "").strip()
    durable_target = str(row.get("target_url") or "").strip()
    if durable_target and not queued_target:
        raise ExecutionScopeError("queued work is missing its durable scan target")
    if queued_target and _execution_target_key(queued_target) != _execution_target_key(durable_target):
        options = job_data.get("options") if isinstance(job_data.get("options"), Mapping) else {}
        inferred_match = bool(
            options.get("target_scheme_inferred")
            and _execution_target_authority(queued_target)
            == _execution_target_authority(durable_target)
        )
        if not inferred_match:
            raise ExecutionScopeError("queued target does not match the durable scan target")
    return True


async def _fail_execution_scope(
    job_data: dict[str, Any],
    message: str,
    *,
    phase: str = "scope_revalidation_failed",
) -> None:
    raw_scan_id = str(job_data.get("scan_id") or "").strip()
    job_id = str(job_data.get("job_id") or "").strip()
    try:
        scan_id = uuid.UUID(raw_scan_id)
    except ValueError:
        scan_id = None
    if scan_id:
        async with db_pool.acquire() as conn:
            failed_row = await conn.fetchrow(
                """
                UPDATE scans
                SET status='failed', progress=100, current_phase=$3,
                    error_message=$2, completed_at=NOW()
                WHERE id=$1 AND status NOT IN ('completed','failed','cancelled')
                RETURNING parent_scan_id
                """,
                scan_id,
                message[:500],
                phase[:100],
            )
            parent_id = failed_row.get("parent_scan_id") if failed_row else None
            if parent_id:
                # Scope/materialization refusal happens before the ordinary shard
                # execution wrapper, so its normal terminal-parent reconciliation
                # cannot run. Open the merge barrier here as soon as the last
                # sibling becomes terminal; otherwise the logical parent remains
                # "running" until the stale-parent timeout even though no work is
                # left to execute.
                await parallel_scan.reconcile_parallel_parent(
                    conn,
                    str(parent_id),
                    get_redis(),
                    QUEUE_NAME,
                )
    if job_id:
        try:
            get_redis().hset(
                f"job:{job_id}",
                mapping={"status": "failed", "current_phase": phase[:100], "error": message[:500]},
            )
        except Exception:
            pass


async def _refuse_stale_job_if_needed(job_data: dict) -> bool:
    """Fail-closed worker freshness. If a job was submitted with
    require_current_workers (or SHAKERSCAN_WORKER_FAIL_CLOSED) and THIS worker's
    build fingerprint does not match the submit-time expected one, do NOT run stale
    code — running it silently corrupts results (the worker-skew class). Requeue so
    a current worker takes it; if no current worker accepts it within the stale
    fail-closed window, fail the scan rather than loop. Returns True if refused."""
    options = job_data.get('options') if isinstance(job_data.get('options'), dict) else {}
    expected_fp = options.get('expected_build_fingerprint_at_submit')
    require_current = bool(
        options.get('require_current_workers')
        or options.get('require_current_worker_assignment')
    ) or \
        str(os.environ.get('SHAKERSCAN_WORKER_FAIL_CLOSED') or '').strip().lower() in ('1', 'true', 'yes')
    if not (expected_fp and require_current):
        return False
    worker_fp = _worker_build_fingerprint()
    # Fail CLOSED: only a worker that can PROVE it is current (fingerprint present
    # AND equal to the submit-time expected one) may run. An unknown fingerprint
    # (None) is NOT provably current, so it must be refused — treating "unknown" as
    # "safe to run" was a fail-OPEN bug.
    if worker_fp is not None and worker_fp == expected_fp:
        return False

    job_id = str(job_data.get('job_id') or 'unknown')
    scan_id = job_data.get('scan_id')
    source_queue = str(
        job_data.get("_base_queue_name")
        or (RETEST_QUEUE_NAME if job_data.get('type') == 'finding_retest' else QUEUE_NAME)
    )
    # Time-based, not count-based: a current worker in a MIXED fleet picks up the
    # requeued job within seconds, so the window never elapses. Only when NO current
    # worker takes it for the whole window (the fleet is uniformly stale, e.g. a
    # half-finished deploy) do we fail closed. A bounce count alone would false-fail
    # a job that merely got picked up by stale workers a few times.
    now = time.time()
    canonical_queue = isinstance(job_data.get("_canonical_queue_payload"), Mapping)
    if canonical_queue:
        redis_client = get_redis()
        first_stale = float(_redis_scalar_text(
            redis_client.hget(f"job:{job_id}", "first_stale_requeue_at")
        ) or 0) or now
        attempts = int(_redis_scalar_text(
            redis_client.hget(f"job:{job_id}", "stale_requeue_attempts")
        ) or 0) + 1
    else:
        first_stale = float(job_data.get('first_stale_requeue_at') or 0) or now
        attempts = int(job_data.get('stale_requeue_attempts') or 0) + 1
    if (now - first_stale) < STALE_REQUEUE_FAIL_AFTER_SECONDS and attempts <= STALE_JOB_MAX_REQUEUE_HARD_CAP:
        if canonical_queue:
            get_redis().hset(
                f"job:{job_id}",
                mapping={
                    "first_stale_requeue_at": first_stale,
                    "stale_requeue_attempts": attempts,
                },
            )
        else:
            job_data['first_stale_requeue_at'] = first_stale
            job_data['stale_requeue_attempts'] = attempts
        enqueue_job(get_redis(), source_queue, _safe_requeue_payload(job_data))
        print(f"[{job_id[:8]}] REFUSED stale build (worker {worker_fp} != submit {expected_fp}); "
              f"requeued for a current worker (attempt {attempts}, {now - first_stale:.0f}s waiting)", flush=True)
        await asyncio.sleep(2)
        return True

    msg = (f"No current-build worker available for {STALE_REQUEUE_FAIL_AFTER_SECONDS}s "
           f"(require_current_workers): worker build {worker_fp} != submit-time expected {expected_fp}. "
           "Restart ALL workers to deploy current code.")
    if scan_id:
        try:
            async with db_pool.acquire() as conn:
                await conn.execute(
                    "UPDATE scans SET status='failed', error_message=$2, completed_at=NOW(), "
                    "assurance_score=0 "
                    "WHERE id=$1 AND status NOT IN ('completed','cancelled')",
                    uuid.UUID(scan_id), msg[:500])
        except Exception as e:
            print(f"[{job_id[:8]}] stale-fail DB update error: {e}", flush=True)
    get_redis().hset(f"job:{job_id}", mapping={'status': 'failed', 'current_phase': 'build_stale'})
    print(f"[{job_id[:8]}] FAILED build-stale: no current worker for "
          f"{STALE_REQUEUE_FAIL_AFTER_SECONDS}s ({attempts} bounces)", flush=True)
    return True


async def _attribute_job_execution(job_data: dict[str, Any]) -> None:
    """Stamp the durable scan row before dispatch so every phase has host/node provenance."""
    scan_id = str(job_data.get("scan_id") or "").strip()
    if not scan_id:
        return
    try:
        scan_uuid = uuid.UUID(scan_id)
    except ValueError:
        return
    worker_id = _worker_runtime_identity()
    raw_node_id = str(os.environ.get("SHAKERSCAN_NODE_ID") or "").strip()
    try:
        node_uuid = uuid.UUID(raw_node_id) if raw_node_id else None
    except ValueError as exc:
        raise RuntimeError("SHAKERSCAN_NODE_ID is not a UUID") from exc
    async with db_pool.acquire() as conn:
        node = None
        if node_uuid is not None:
            node = await conn.fetchrow(
                """
                SELECT id, name, region, egress_ip, labels, build_fingerprint,
                       worker_image_digest, active_worker_image_digest, agent_version,
                       desired_state_version, applied_state_version, last_error,
                       rollout_in_progress, status, drain
                FROM nodes WHERE id=$1
                """,
                node_uuid,
            )
            node_current = bool(
                node
                and str(node.get("status") or "") == "healthy"
                and not bool(node.get("drain"))
                and not bool(node.get("rollout_in_progress"))
                and not node.get("last_error")
                and int(node.get("applied_state_version") or 0) >= int(node.get("desired_state_version") or 1)
                and str(node.get("active_worker_image_digest") or "")
                == str(node.get("worker_image_digest") or "")
            )
            if not node_current:
                raise RuntimeError("fleet node is missing or disabled, or is not current; refusing job execution")
        labels = parse_json_field(node.get("labels")) if node else {}
        labels = labels if isinstance(labels, dict) else {}
        execution_context = {
            "node_id": str(node_uuid) if node_uuid else None,
            "node_name": str(node.get("name") or "") if node else None,
            "worker_id": worker_id,
            "worker_build_fingerprint": _worker_build_fingerprint(),
            "worker_image_digest": (
                str(node.get("active_worker_image_digest") or "") if node
                else str(os.environ.get("FLEET_WORKER_IMAGE_DIGEST") or "")
            ) or None,
            "node_build_fingerprint": str(node.get("build_fingerprint") or "") if node else None,
            "node_agent_version": str(node.get("agent_version") or "") if node else None,
            "region": str(node.get("region") or "") if node else None,
            "egress_ip": str(node.get("egress_ip") or "") if node else None,
            "transport": str(labels.get("transport") or "standalone"),
            "credential_scope": "overlay_shared_store" if node else "standalone_local",
        }
        row = await conn.fetchrow(
            """
            UPDATE scans
            SET worker_id = $2,
                executing_node_id = COALESCE($3, executing_node_id),
                execution_context = $4::jsonb
            WHERE id = $1
            RETURNING id
            """,
            scan_uuid,
            worker_id,
            node_uuid,
            json.dumps(execution_context, sort_keys=True, separators=(",", ":")),
        )
    if node_uuid is not None and not row:
        raise RuntimeError("fleet node is missing or disabled; refusing job execution")


async def _fleet_node_accepts_work() -> bool:
    """Fail closed while a joined node is draining, rolling, disabled, or unreachable."""
    raw_node_id = str(os.environ.get("SHAKERSCAN_NODE_ID") or "").strip()
    if not raw_node_id:
        return True
    try:
        node_id = uuid.UUID(raw_node_id)
    except ValueError:
        return False
    try:
        async with db_pool.acquire() as conn:
            row = await conn.fetchrow(
                """
                SELECT status, drain, rollout_in_progress, desired_state_version,
                       applied_state_version, worker_image_digest,
                       active_worker_image_digest, last_error, last_heartbeat_at,
                       last_heartbeat_at >= NOW() - ($2::int * INTERVAL '1 second') AS heartbeat_current
                FROM nodes WHERE id=$1
                """,
                node_id,
                max(60, int(os.environ.get("FLEET_HEARTBEAT_TIMEOUT_SECONDS") or 300)),
            )
    except Exception as exc:
        print(f"[fleet] cannot authorize node scheduling: {exc}", flush=True)
        return False
    return bool(
        row
        and str(row.get("status") or "") == "healthy"
        and not bool(row.get("drain"))
        and not bool(row.get("rollout_in_progress"))
        and bool(row.get("heartbeat_current"))
        and not row.get("last_error")
        and int(row.get("applied_state_version") or 0) >= int(row.get("desired_state_version") or 1)
        and str(row.get("active_worker_image_digest") or "")
        == str(row.get("worker_image_digest") or "")
    )


def _fleet_busy_marker(job_data: dict[str, Any]) -> Path | None:
    """Publish host-visible job occupancy so the node agent can drain safely."""
    if not str(os.environ.get("SHAKERSCAN_NODE_ID") or "").strip():
        return None
    container_id = str(os.environ.get("HOSTNAME") or "").strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,127}", container_id):
        raise RuntimeError("fleet worker hostname cannot be used for a busy marker")
    directory = RESULTS_DIR / ".fleet-busy"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    marker = directory / f"{container_id}.json"
    temporary = directory / f".{container_id}.{os.getpid()}.tmp"
    payload = {
        "node_id": str(os.environ.get("SHAKERSCAN_NODE_ID") or ""),
        "container_id": container_id,
        "job_id": str(job_data.get("job_id") or ""),
        "scan_id": str(job_data.get("scan_id") or ""),
        "started_at": utc_now_iso(),
    }
    temporary.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
    temporary.chmod(0o600)
    temporary.replace(marker)
    return marker


def _clear_fleet_busy_marker(marker: Path | None) -> None:
    if marker is None:
        return
    try:
        marker.unlink(missing_ok=True)
    except OSError as exc:
        print(f"[fleet] busy marker cleanup failed: {exc}", flush=True)


_AGENT_TOOL_OUTPUT_BYTES = max(
    4_096, min(200_000, int(os.environ.get("SHAKERSCAN_AGENT_TOOL_OUTPUT_BYTES", "80000")))
)
_AGENT_TOOL_RESULT_TTL_SECONDS = max(
    60, min(86_400, int(os.environ.get("SHAKERSCAN_AGENT_TOOL_RESULT_TTL_SECONDS", "3600")))
)
_DIRECT_ADDRESS_SCANNERS = frozenset({"nmap", "naabu"})


def _agent_scanner_network_binding(name: str | None) -> str:
    return (
        "exact_address_subset"
        if name in _DIRECT_ADDRESS_SCANNERS
        else "hostname_preserving_pinned_socks5"
    )


# The tools a worker pauses (stops, then continues) while their target holds the Scan off. Not
# sqlmap: its time-based checks time each answer, and a stopped process would read the pause
# as the target's delay. Not the crawlers (katana: -crawl-duration) nor ffuf (-maxtime): they
# bound themselves by their own clock, which a stopped process does not stop, so they would
# exit as soon as they were continued. Their next requests still wait in the tunnel.
_SELF_TIMED_TOOLS = frozenset({"sqlmap", "katana", "katana_headless", "ffuf"})
_PAUSED_ON_HOLD_TOOLS = frozenset(target_pacing.PACED_TOOLS - _SELF_TIMED_TOOLS)


def _agent_tool_pause(
    name: str, proc: asyncio.subprocess.Process, pinned_proxy: Any,
) -> target_backoff.ToolPause | None:
    """The pause of one running tool for its target's live 429 or ban holds, or None."""
    if pinned_proxy is None or name not in _PAUSED_ON_HOLD_TOOLS:
        return None
    origin = str(getattr(pinned_proxy, "paced_origin", "") or "")
    if not origin:
        return None
    return target_backoff.ToolPause(
        lambda: target_friction.held_seconds((origin,)),
        pause=lambda: signal_process_tree(proc.pid, signal.SIGSTOP),
        resume=lambda: signal_process_tree(proc.pid, signal.SIGCONT),
    )


def _note_agent_tool_answers(
    name: str,
    execution_target: str,
    typed_output: Mapping[str, Any],
    wire_log_archive: tuple[list[dict[str, Any]], int] | None,
) -> str | None:
    """Read the answers a finished tool recorded itself for friction (a 429, a WAF ban)."""
    answers: list[Mapping[str, Any]] = [
        item for item in (wire_log_archive[0] if wire_log_archive else ())
        if isinstance(item, Mapping)
    ]
    answers.extend(
        record for record in typed_output.get("records") or ()
        if isinstance(record, Mapping) and record.get("status") is not None
    )
    if not answers:
        return None
    try:
        kind = target_backoff.observe_tool_answers(execution_target, answers)
    except Exception:  # noqa: BLE001 - friction evidence never decides the attempt
        return None
    if kind:
        print(f"[scan] {name} recorded the target pushing back ({kind})", file=sys.stderr, flush=True)
    return kind


def _terminate_agent_tool_process_group(proc: asyncio.subprocess.Process) -> None:
    # The tool's whole tree: a headless crawler's browser runs in process groups of its own.
    if proc.returncode is None and not kill_process_tree(proc.pid):
        proc.kill()


async def _read_agent_tool_streams(
    proc: asyncio.subprocess.Process,
    *,
    max_bytes: int,
    overflow: asyncio.Event,
) -> tuple[bytes, bytes]:
    """Drain both pipes while retaining at most ``max_bytes`` in aggregate."""
    lock = asyncio.Lock()
    retained = 0

    async def read_one(stream: asyncio.StreamReader | None) -> bytes:
        nonlocal retained
        if stream is None:
            return b""
        chunks: list[bytes] = []
        while True:
            chunk = await stream.read(8192)
            if not chunk:
                break
            async with lock:
                remaining = max(0, max_bytes - retained)
                if remaining:
                    kept = chunk[:remaining]
                    chunks.append(kept)
                    retained += len(kept)
                if len(chunk) > remaining:
                    overflow.set()
        return b"".join(chunks)

    stdout_task = asyncio.create_task(read_one(proc.stdout))
    stderr_task = asyncio.create_task(read_one(proc.stderr))
    return tuple(await asyncio.gather(stdout_task, stderr_task))  # type: ignore[return-value]


# Settlement helpers live in agent_tools (module-size ratchet: the monolith is frozen).
_agent_scanner_request_settlement = agent_tools.agent_scanner_request_settlement


def _materialize_bounded_ffuf_wordlist(
    *, options: Mapping[str, Any], reservation: Mapping[str, Any], scratch_dir: str, authenticated: bool = False,
) -> tuple[str, int]:
    """Create the exact owner-only wordlist (without action entries when a session is attached)."""
    try:
        request_limit = max(0, int(reservation.get("http_requests") or 0))
    except (TypeError, ValueError) as exc:
        raise agent_tools.AgentToolError("ffuf request reservation is invalid") from exc
    if request_limit < 1:
        raise agent_tools.AgentToolError("ffuf has no reserved requests")
    selected: list[str] = []
    seen: set[str] = set()
    # The negative-control slots are reserved before the list is filled, so the controls never
    # displace the last entries (the corporate list read after the common one).
    entry_limit = max(1, request_limit - control_slot_count(request_limit))
    try:
        lines = [line for source in agent_tools.scanner_ffuf_wordlist_sources(options)
                 for line in Path(source).read_text(encoding="utf-8").splitlines()]
    except OSError as exc:
        raise agent_tools.AgentToolError("ffuf bundled wordlist is unavailable") from exc
    for raw in lines:
        entry = raw.strip()
        if (
            not entry
            or entry.startswith("#")
            or len(entry.encode("utf-8")) > 512
            or any(character in entry for character in "\x00\r\n")
            or entry in seen or (authenticated and path_may_change_state(entry))
        ):
            continue
        seen.add(entry)
        selected.append(entry)
        if len(selected) >= entry_limit:
            break
    if not selected:
        raise agent_tools.AgentToolError("ffuf bundled wordlist has no safe entries")
    selected = with_negative_controls(selected, request_limit=request_limit, seed=scratch_dir)
    destination = Path(scratch_dir) / "bounded-wordlist.txt"
    descriptor = os.open(
        destination,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )
    with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(selected) + "\n")
    return str(destination), len(selected)


async def _execute_agent_scanner_process(
    job_data: Mapping[str, Any],
    *,
    heartbeat: Callable[[], Awaitable[None]] | None = None,
) -> dict[str, Any]:
    """Run one fixed-template scanner and return a bounded typed result."""
    job_id = str(job_data.get("job_id") or "").strip()
    cancel_key = f"agent_tool_cancel:{job_id}"
    broker_lease = str(
        os.environ.get("SHAKERSCAN_BROKER_LEASE") or ""
    ).strip().lower() in {"1", "true", "yes", "on"}
    redis_client = None if broker_lease else get_redis()
    started_at = datetime.now(timezone.utc)
    monotonic_started = time.monotonic()
    proc: asyncio.subprocess.Process | None = None
    status = "failed"
    error: str | None = None
    stdout = ""
    err: bytes = b""
    returncode: int | None = None
    scratch_dir: str | None = None
    pinned_proxy: PinnedSocksProxy | None = None
    httpx_configuration = None
    read_streams: asyncio.Task[tuple[bytes, bytes]] | None = None
    process_started = False
    execution_uncertain = False
    abnormal_exit = False
    process_enforcement: dict[str, Any] = {}
    browser_profile_receipt: dict[str, Any] = {}
    wire_log_counter: dict[str, Any] | None = None
    # The tool's own logged transactions, for the Scan archive (read with the counter).
    wire_log_archive: tuple[list[dict[str, Any]], int] | None = None
    memory_ceiling: ProcessTreeMemoryCeiling | None = None
    tool_pause: target_backoff.ToolPause | None = None
    name = str(job_data.get("tool_name") or "").strip().lower()
    execution_target = str(job_data.get("execution_target") or "")
    registered_target = str(job_data.get("registered_target") or "")
    cancelled = (
        job_data.get("_cancelled")
        if callable(job_data.get("_cancelled")) else None
    )
    heavy_slot = HeavyScannerSlot(redis_client, name)
    try:
        if not job_id:
            raise agent_tools.AgentToolError("scanner job requires an identity")
        name, _ignored, options = agent_tools.coerce_run_tool({
            "name": job_data.get("tool_name"),
            "target": execution_target,
            "options": job_data.get("scanner_options"),
        })
        execution_target = agent_tools.validate_scanner_execution_target(
            registered_target,
            execution_target,
        )
        pinned_address = agent_tools.validate_pinned_scanner_address(
            job_data.get("pinned_address"),
            job_data.get("authorized_addresses"),
        )
        parsed_execution = urllib.parse.urlsplit(execution_target)
        target_port = parsed_execution.port or (
            443 if parsed_execution.scheme.lower() == "https" else 80
        )
        reserved_budget = (
            dict(job_data.get("_reserved_budget") or {})
            if isinstance(job_data.get("_reserved_budget"), Mapping)
            else {}
        )
        if not reserved_budget:
            raise agent_tools.AgentToolError(
                "scanner process requires its durable reserved budget"
            )
        connection_ceiling = max(
            1,
            int(reserved_budget.get("http_requests") or 0),
            int(reserved_budget.get("tcp_ports_attempted") or 0),
        )
        if name not in _DIRECT_ADDRESS_SCANNERS:
            # The target's holds (429 Retry-After, a ban) are shared with every worker through Redis.
            target_backoff.BACKOFF.share(redis_client)
            target_friction.share_redis(redis_client)
            pinned_proxy = await PinnedSocksProxy(
                hostname=str(parsed_execution.hostname or ""),
                pinned_addresses=job_data.get("authorized_addresses") or (),
                port=target_port,
                # Bound to the target's scheme: a redirect to the other scheme on the same port
                # (an identity sent over plain http to an https service) is refused in the tunnel.
                scheme=str(parsed_execution.scheme or "").lower() or None,
                max_connections=connection_ceiling,
                admit=job_data.get("_request_gate") if callable(job_data.get("_request_gate")) else None,
            ).start()
        runtime_paths: dict[str, Any] = {}
        browser_storage = (
            dict(job_data.get("browser_storage") or {})
            if isinstance(job_data.get("browser_storage"), Mapping) else {}
        )
        if name in {"ffuf", "sqlmap", "dalfox"} or (
            name == "katana_headless" and browser_storage
        ):
            scratch_dir = tempfile.mkdtemp(
                prefix=f"shakerscan-{name}-{job_id[:8]}-"
            )
            os.chmod(scratch_dir, 0o700)
        if name == "ffuf":
            wordlist_path, word_count = _materialize_bounded_ffuf_wordlist(
                options=options, authenticated=bool(job_data.get("trusted_headers")),
                reservation=reserved_budget,
                scratch_dir=str(scratch_dir),
            )
            runtime_paths.update({
                "ffuf_wordlist": wordlist_path,
                "ffuf_word_count": word_count,
            })
        if name == "sqlmap":
            runtime_paths["sqlmap_output_dir"] = str(scratch_dir)
        if name in agent_tools.SCANNER_WIRE_LOG_FILES:
            runtime_paths["scratch_dir"] = str(scratch_dir)
        if name == "katana_headless" and browser_storage:
            if pinned_proxy is None or not scratch_dir:
                raise agent_tools.AgentToolError(
                    "authenticated headless crawl requires the pinned browser transport"
                )
            browser_profile_dir = str(Path(scratch_dir) / "chrome-profile")
            seed_timeout = min(
                20,
                max(1, int(reserved_budget.get("tool_wall_seconds") or 0) - 1),
            )
            try:
                browser_profile_receipt = await asyncio.wait_for(
                    seed_browser_profile(
                        user_data_dir=browser_profile_dir,
                        target_origin=urllib.parse.urlunsplit((
                            parsed_execution.scheme,
                            parsed_execution.netloc,
                            "", "", "",
                        )),
                        seed=browser_storage,
                        chromium_path=str(agent_tools._SYSTEM_CHROME_PATH),
                        proxy_url=pinned_proxy.proxy_url,
                    ),
                    timeout=seed_timeout,
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # browser API errors stay private and fail before traffic
                raise agent_tools.AgentToolError(
                    "authenticated browser profile could not be seeded"
                ) from exc
            runtime_paths["chrome_data_dir"] = browser_profile_dir
        if name == "httpx" and job_data.get("trusted_headers"):
            from runtime.httpx_credentials import HttpxCredentialConfiguration
            httpx_configuration = HttpxCredentialConfiguration(
                agent_tools.httpx_credential_config_bytes(job_data["trusted_headers"]))
            runtime_paths["httpx_config_fd"] = httpx_configuration.descriptor
        options = await target_pacing.pace_scanner_options(db_pool, job_data, options, execution_target, tool=name,
            wall_seconds=int(reserved_budget.get("tool_wall_seconds") or 0), heartbeat=heartbeat, cancelled=cancelled, error=agent_tools.AgentToolError)
        process_plan = agent_tools.build_enforced_scanner_plan(
            name,
            execution_target,
            options,
            reserved_budget=reserved_budget,
            pinned_address=pinned_address,
            pinned_proxy_url=(
                pinned_proxy.proxy_url if pinned_proxy is not None else None
            ),
            oob_interactsh_server=job_data.get("oob_interactsh_server"),
            oob_interactsh_token=job_data.get("oob_interactsh_token"),
            trusted_headers=job_data.get("trusted_headers"),
            runtime_paths=runtime_paths,
        )
        binary = process_plan.binary
        argv = list(process_plan.argv)
        process_enforcement = process_plan.enforcement_receipt()
        requested_timeout = int(job_data.get("timeout_ms") or process_plan.timeout_ms)
        # Queued behind the host's heavy-process slots, heartbeating; the wait is not tool time.
        monotonic_started += await heavy_slot.acquire_for_process(
            process_timeout_ms=process_plan.timeout_ms, heartbeat=heartbeat, cancelled=cancelled)
        elapsed_before_process_ms = max(
            0, int((time.monotonic() - monotonic_started) * 1_000),
        )
        remaining_wall_ms = (
            int(reserved_budget.get("tool_wall_seconds") or 0) * 1_000
            - elapsed_before_process_ms
        )
        if remaining_wall_ms < 1_000:
            raise agent_tools.AgentToolError(
                "scanner setup exhausted its reserved wall-clock budget"
            )
        timeout_ms = min(
            process_plan.timeout_ms,
            requested_timeout,
            remaining_wall_ms,
        )
        process_environment = {
            key: value
            for key, value in os.environ.items()
            if key.upper() not in {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"}
        }
        # External tools must reach the target through the pinned transport
        # channel (argv/plan env), never an ambient worker proxy variable.
        process_environment.update(dict(process_plan.env))
        # A crawler's whole process tree, browser included, runs under a memory ceiling the
        # supervisor enforces below, so a runaway crawl is stopped and reported partial
        # instead of taking the worker container to its cgroup limit. The static crawler
        # also gets a data-segment bound; both get a Go soft limit (deployment_policy).
        memory_limit, memory_source = deployment_policy.crawler_memory_ceiling(name)
        process_environment.update(deployment_policy.crawler_memory_environment(name, memory_limit))
        launch = deployment_policy.crawler_memory_bound_argv(name, limit_bytes=memory_limit) + [binary, *argv]
        proc = await asyncio.create_subprocess_exec(
            *launch,
            env=process_environment,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
            pass_fds=(httpx_configuration.descriptor,) if httpx_configuration is not None else (),
        )
        process_started = True
        memory_ceiling = ProcessTreeMemoryCeiling(proc.pid, memory_limit, source=memory_source)
        # Stopped while the target holds the Scan off (a 429's Retry-After, a WAF ban): a tool
        # that kept running sent into the hold, timed out on its held requests and spent its
        # wall clock on the cooldown. The time paused extends its deadline and is not tool time.
        tool_pause = _agent_tool_pause(name, proc, pinned_proxy)
        overflow = asyncio.Event()
        read_streams = asyncio.create_task(
            _read_agent_tool_streams(
                proc,
                max_bytes=agent_tools.agent_tool_output_bytes(reserved_budget, floor=_AGENT_TOOL_OUTPUT_BYTES, tool=name),
                overflow=overflow,
            )
        )
        wait_process = asyncio.create_task(proc.wait())
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout_ms / 1000.0
        next_heartbeat = loop.time() + 15.0
        cancel_check = ThrottledCancelCheck(lambda: (cancelled is not None and cancelled()) or (
            redis_client is not None and redis_client.exists(cancel_key)))
        while not wait_process.done():
            if await cancel_check.requested(loop.time()):
                status, error = "cancelled", "cancelled"
                _terminate_agent_tool_process_group(proc)
                break
            if overflow.is_set():
                # The retained records are trustworthy; only what followed is lost.
                status, error = "success", "output_truncated"
                _terminate_agent_tool_process_group(proc)
                break
            proxy_limit = getattr(pinned_proxy, "limit_exceeded", None)
            if proxy_limit is not None and proxy_limit.is_set():
                status, error = "failed", "connection_limit_exceeded"
                _terminate_agent_tool_process_group(proc)
                break
            if tool_pause is not None:
                await tool_pause.poll_async()
            if loop.time() >= deadline + (tool_pause.paused_seconds if tool_pause is not None else 0.0):
                status, error = "timeout", "timeout"
                _terminate_agent_tool_process_group(proc)
                break
            if memory_ceiling.over_ceiling():  # exit classification below names the reason
                _terminate_agent_tool_process_group(proc)
                break
            if heartbeat is not None and loop.time() >= next_heartbeat:
                await heartbeat()
                next_heartbeat = loop.time() + 15.0
            await asyncio.sleep(0.05)
        if tool_pause is not None:
            tool_pause.release()
            if tool_pause.pauses:
                monotonic_started += tool_pause.paused_seconds
                print(
                    f"[scan] {name} paused {tool_pause.paused_seconds:.0f} s while the target held "
                    "the Scan off", file=sys.stderr, flush=True,
                )
        await wait_process
        out, err = await read_streams
        returncode = proc.returncode
        stdout = (out or b"").decode("utf-8", "replace")
        pinned_url, _pinned_host, _pinned_header = agent_tools._pinned_scanner_url(
            execution_target,
            pinned_address,
        )
        original_origin = urllib.parse.urlunsplit(
            (*urllib.parse.urlsplit(execution_target)[:2], "", "", "")
        )
        pinned_origin = urllib.parse.urlunsplit(
            (*urllib.parse.urlsplit(pinned_url)[:2], "", "", "")
        )
        stdout = stdout.replace(pinned_origin, original_origin)
        if overflow.is_set() and status not in {"cancelled", "timeout"}:
            status, error = "success", "output_truncated"
        # The pinned proxy may stop a tool at its connection ceiling. The resulting
        # SIGKILL is a consequence of that limit, not the primary failure reason.
        if status not in {"cancelled", "timeout"} and error not in {
            "output_truncated", "connection_limit_exceeded",
        }:
            if returncode not in (0, None):
                # The tool died (a signal such as the kernel's OOM kill or the memory
                # ceiling's SIGKILL arrives as a negative code, the data-segment bound as
                # Go's exit 2) or reported an error. Output it wrote before that is
                # trustworthy, but it is not the whole run: partial, never complete.
                abnormal_exit = bool(stdout.strip())
                status = "success" if abnormal_exit else "failed"
                error = (
                    "crawler_memory_bound_exceeded"
                    if deployment_policy.crawler_memory_bound_exceeded(
                        err or b"", ceiling_reached=memory_ceiling.exceeded)
                    else f"exit_{returncode}" if abnormal_exit
                    else redact_text((err or b"").decode("utf-8", "replace")[:300])
                    or f"exit_{returncode}"
                )
            else:
                status = "success"
    except FileNotFoundError:
        error = "scanner_not_available"
    except (agent_tools.AgentToolError, KeyError, TypeError, ValueError, HeavySlotUnavailable) as exc:
        error = f"contract:{str(exc)[:240]}"
    except asyncio.CancelledError:
        if proc is not None and proc.returncode is None:
            _terminate_agent_tool_process_group(proc)
            await proc.wait()
        if read_streams is not None:
            await asyncio.gather(read_streams, return_exceptions=True)
        raise
    except (ReservationConflict, ReservationStoreError):
        if proc is not None and proc.returncode is None:
            _terminate_agent_tool_process_group(proc)
            await proc.wait()
        if read_streams is not None:
            await asyncio.gather(read_streams, return_exceptions=True)
        raise
    except Exception as exc:  # noqa: BLE001 - caller charges uncertain execution fully
        if proc is not None and proc.returncode is None:
            _terminate_agent_tool_process_group(proc)
            await proc.wait()
        if read_streams is not None:
            await asyncio.gather(read_streams, return_exceptions=True)
        error = f"worker_fault:{type(exc).__name__}"
        execution_uncertain = process_started
    finally:
        if tool_pause is not None:
            tool_pause.release()  # never leave a stopped process behind
        heavy_slot.release()
        if httpx_configuration is not None:
            httpx_configuration.close()
        if pinned_proxy is not None:
            await pinned_proxy.close()
        if scratch_dir:
            # The tool's own wire log lives in the scratch directory; read it before the
            # directory goes away so the reservation can settle on the exact count.
            try:
                wire_log_counter = agent_tools.scanner_file_request_counter(name, scratch_dir)
            except Exception:  # noqa: BLE001 - an unreadable log keeps the full hold
                wire_log_counter = None
            # Over HTTPS the tunnel cannot read the tool's requests; its own log is their only
            # record (sqlmap's traffic file, Dalfox's HAR), archived with the tunnel.
            try:
                wire_log_archive = agent_tools.scanner_wire_log_transactions(
                    name, scratch_dir, origin=scanner_archive_origin(execution_target),
                )
            except Exception:  # noqa: BLE001 - the archive never decides the run
                wire_log_archive = None
            shutil.rmtree(scratch_dir, ignore_errors=True)

    typed_output = agent_tools.parse_scanner_output(
        name,
        stdout,
        allowed_host=(
            # Every crawl tool, not just the non-headless one. A browser follows
            # the page's own third-party links, so without this filter off-origin
            # URLs entered the observations and the runtime destination re-check
            # correctly failed the whole scan as out of scope.
            urllib.parse.urlsplit(registered_target).hostname
            if name in agent_tools.KATANA_TOOLS
            else None
        ),
        wire_log=wire_log_counter,
    )
    # A 429 or WAF ban the tool saw itself (over HTTPS the tunnel could not read it) switches the
    # Scan's target lanes to one action at a time.
    _note_agent_tool_answers(name, execution_target, typed_output, wire_log_archive)
    # Apply known identity values before any parsed output or error can be persisted.
    identity_values = agent_tools.scanner_credential_redaction_values(job_data.get("trusted_headers"))
    if identity_values:
        typed_output = redact_sensitive(typed_output, redact_strings=True, scrub_text=True, known_values=identity_values)
        error = redact_text(error, known_values=identity_values)
    settlement = agent_tools.wire_evidence_settlement(
        _agent_scanner_request_settlement(name, stdout, err, file_counter=wire_log_counter),
        pinned_proxy,
    )
    if status in {"failed", "cancelled"} and not stdout.strip():
        if error == "scanner_not_available" or str(error or "").startswith("contract:"):
            settlement = {
                "mode": "exact",
                "actual": 0,
                "observed_minimum": 0,
                "source": "not_executed",
            }
    safe_lines = [
        json.dumps(record, sort_keys=True, separators=(",", ":"))[:1200]
        for record in list(typed_output.get("records") or [])[:60]
        if isinstance(record, dict)
    ]
    record_count = int(typed_output.get("record_count") or 0)
    finished_at = datetime.now(timezone.utc)
    network_telemetry = {
        "connections_attempted": (
            int(getattr(pinned_proxy, "connection_attempts", 0))
            if pinned_proxy is not None else 0
        ),
        "http_requests_observed": int(getattr(pinned_proxy, "http_requests_observed", 0) or 0),
        "wire_requests_measurable": bool(getattr(pinned_proxy, "wire_requests_measurable", True)),
        "connections_opened": (
            int(getattr(pinned_proxy, "connections_opened", 0))
            if pinned_proxy is not None else 0
        ),
        "connections_rejected": (
            int(getattr(pinned_proxy, "connections_rejected", 0))
            if pinned_proxy is not None else 0
        ),
        "upstream_connection_attempts": (
            int(getattr(pinned_proxy, "upstream_connection_attempts", 0))
            if pinned_proxy is not None else 0
        ),
        "address_attempts": (
            dict(getattr(pinned_proxy, "address_attempts", {}))
            if pinned_proxy is not None else {}
        ),
        "address_connections": (
            dict(getattr(pinned_proxy, "address_connections", {}))
            if pinned_proxy is not None else {}
        ),
        "bytes_to_target": (
            int(getattr(pinned_proxy, "bytes_to_target", 0))
            if pinned_proxy is not None else 0
        ),
        "bytes_from_target": (
            int(getattr(pinned_proxy, "bytes_from_target", 0))
            if pinned_proxy is not None else 0
        ),
        "targets": 1 if process_started else 0,
    }
    if tool_pause is not None and tool_pause.pauses:
        # How long the tool was stopped while its target held the Scan off.
        network_telemetry["target_pause"] = tool_pause.receipt()
    return {
        "job_id": job_id,
        "status": status,
        "error": agent_tools.scanner_truncation_error(error, typed_output),
        "returncode": returncode,
        "started_at": started_at.isoformat(),
        "finished_at": finished_at.isoformat(),
        "elapsed_seconds": max(0, int(time.monotonic() - monotonic_started + 0.999)),
        "partial": (status == "timeout" or error == "connection_limit_exceeded") and record_count > 0 or abnormal_exit or agent_tools.scanner_truncation_error(error, typed_output) == "output_truncated",
        "timed_out": status == "timeout",
        "output_lines": safe_lines,
        "line_count": record_count,
        "typed_output": typed_output,
        "settlement": settlement,
        "process_enforcement": process_enforcement,
        "memory_ceiling": memory_ceiling.receipt() if memory_ceiling is not None else None,
        "network_telemetry": network_telemetry,
        "browser_profile": browser_profile_receipt,
        "execution_uncertain": execution_uncertain,
        "network_binding": _agent_scanner_network_binding(name),
        # The tunnel's account for the Scan request archive (recorded by capabilities/scanner.py).
        "tunnel": tunnel_with_wire_log(
            pinned_proxy.tunnel_record(scheme=urllib.parse.urlsplit(execution_target).scheme),
            wire_log_archive,
        ) if process_started and hasattr(pinned_proxy, "tunnel_record") else None,
    }


# Its pinned transport awaits a batch's shared request gate before each target connection,
# so a SQLi slice may run candidates concurrently through it (scan.sqli_concurrency).
_execute_agent_scanner_process.enforces_request_gate = True  # type: ignore[attr-defined]


async def process_agent_scanner_tool_job(job_data: dict[str, Any]) -> None:
    """Execute a legacy fixed-template scanner job outside the API process."""
    job_id = str(job_data.get("job_id") or "").strip()
    result_key = f"agent_tool_result:{job_id}"
    cancel_key = f"agent_tool_cancel:{job_id}"
    redis_client = get_redis()
    result = await _execute_agent_scanner_process(job_data)
    result.pop("tunnel", None)  # archive-only; not part of the queued job result
    if job_id:
        redis_client.set(
            result_key,
            json.dumps(result, default=str, separators=(",", ":")),
            ex=_AGENT_TOOL_RESULT_TTL_SECONDS,
        )
        redis_client.hset(
            f"job:{job_id}",
            mapping={
                "status": str(result.get("status") or "failed"),
                "current_phase": "agent_tool_complete",
                "error": str(result.get("error") or ""),
            },
        )
        redis_client.expire(f"job:{job_id}", _AGENT_TOOL_RESULT_TTL_SECONDS)
        redis_client.delete(cancel_key)


def _worker_hunt_ledger_limits(budget: Mapping[str, Any]) -> dict[str, int]:
    from hunt.start_contract import hunt_ledger_limits
    return hunt_ledger_limits(budget)


def _worker_json_object(value: Any) -> dict[str, Any]:
    return json_object_field(value)


def _worker_json_array(value: Any) -> list[Any]:
    return json_array_field(value)


async def _dispatch_registered_hunt_adapter(
    *,
    hunt_id: str,
    action_id: str,
    specification: Any,
    target: TargetBinding,
    capability_input: Mapping[str, Any],
    requested_budget: Mapping[str, int],
    adapter: Any,
    reservation_id: str | None,
    action_digest: str | None,
    heartbeat: Any,
    cancelled: Any,
    adapter_managed_cancellation: bool = False,
    traffic_attribution: bool = True,
) -> Any:
    """Run a worker adapter through the target-independent Hunt dispatcher."""
    request = HuntActionRequest(
        hunt_id=str(hunt_id),
        action_id=str(action_id),
        capability_name=specification.name,
        target=target,
        capability_input=capability_input,
        requested_budget=requested_budget,
        reservation_id=reservation_id,
        action_digest=action_digest,
        traffic_attribution=traffic_attribution,
    )
    factory = RegisteredHuntAdapterFactory({
        specification.adapter: lambda _spec, _request: adapter,
    })
    return await HUNT_ACTION_DISPATCHER.execute(
        request,
        factory,
        heartbeat=heartbeat,
        cancelled=cancelled,
        adapter_managed_cancellation=adapter_managed_cancellation,
    )


def _worker_terminal_replay_result(stored: Any, *, job_id: str) -> dict[str, Any]:
    receipt = dict(stored.receipt or {})
    return {
        "job_id": job_id,
        "status": "success" if stored.record.status == "committed" else "failed",
        "error": stored.record.failure_reason,
        "replayed": int(stored.record.actual.get("http_requests") or 0),
        "budget_consumed": dict(stored.record.actual),
        "used_after_reconciliation": dict(stored.ledger_after_settlement or {}),
        "reservation_id": stored.record.reservation_id,
        "receipt": receipt,
        "observations": list(receipt.get("observations") or []),
        "durable_budget_settled": True,
        "idempotent_redelivery": True,
    }


async def process_request_collection_replay_job(job_data: dict[str, Any]) -> None:
    """Decrypt and execute one exact collection selection on the assigned worker.

    The queue contains only opaque IDs, a selector, and the collection digest observed
    by the control plane.  The worker reloads every authority object from PostgreSQL,
    creates the exact plan in private memory, and holds the Hunt ledger before sending
    any target bytes.
    """
    job_id = str(job_data.get("job_id") or "").strip()
    result_key = f"agent_tool_result:{job_id}"
    cancel_key = f"agent_tool_cancel:{job_id}"
    redis_client = get_redis()
    store = PostgresBudgetReservationStore()
    credential_stack = AsyncExitStack()
    receipt_context: dict[str, Any] | None = None
    result: dict[str, Any] = {
        "job_id": job_id,
        "status": "failed",
        "error": "worker_fault",
        "durable_budget_settled": False,
    }
    try:
        if not job_id:
            raise ReplayExecutionError("replay job requires an identity")
        hunt_id = str(uuid.UUID(str(job_data.get("hunt_id") or "")))
        action_id = str(uuid.UUID(str(job_data.get("action_id") or "")))
        collection_id = str(uuid.UUID(str(job_data.get("collection_id") or "")))
        binding_id = str(uuid.UUID(str(job_data.get("binding_id") or "")))
        selection_id = str(uuid.UUID(str(job_data.get("selection_id") or "")))
        reservation_id = str(uuid.UUID(str(job_data.get("reservation_id") or "")))
        queued_action_digest = str(job_data.get("action_digest") or "").lower()
        if not re.fullmatch(r"[0-9a-f]{64}", queued_action_digest):
            raise ReplayExecutionError("replay action digest is invalid")
        expected_payload_sha256 = str(job_data.get("expected_payload_sha256") or "").lower()
        if not re.fullmatch(r"[0-9a-f]{64}", expected_payload_sha256):
            raise ReplayExecutionError("replay job collection digest is invalid")
        expected_selection_digest = str(job_data.get("selection_digest") or "").lower()
        if not re.fullmatch(r"[0-9a-f]{64}", expected_selection_digest):
            raise ReplayExecutionError("replay job selection digest is invalid")
        expected_environment_id = str(job_data.get("environment_id") or "").strip() or None
        if expected_environment_id:
            expected_environment_id = str(uuid.UUID(expected_environment_id))
        expected_environment_sha256 = str(
            job_data.get("expected_environment_sha256") or ""
        ).lower() or None
        if expected_environment_sha256 and not re.fullmatch(
            r"[0-9a-f]{64}", expected_environment_sha256
        ):
            raise ReplayExecutionError("replay job environment digest is invalid")
        from capabilities.replay import revalidate_hunt_replay_authority, REPLAY_CAPABILITIES
        capability_name = str(job_data.get("capability_name") or "collections.replay_safe")
        if capability_name not in REPLAY_CAPABILITIES:
            raise ReplayExecutionError("unknown replay capability")
        active_replay = capability_name == "collections.replay_active"
        replay_policy = str(job_data.get("replay_policy") or "").strip()
        if replay_policy not in {"safe_reads", "confirmed_active"}:
            raise ReplayExecutionError("replay job policy is not executable")
        queued_allowed_origins = tuple(
            str(item) for item in job_data.get("allowed_origins") or () if str(item)
        )
        if not queued_allowed_origins:
            raise ReplayExecutionError("replay job has no exact origin binding")
        selector_raw = _worker_json_object(job_data.get("selector"))
        selector = RequestSelector(
            request_ids=tuple(str(item) for item in selector_raw.get("request_ids") or ()),
            methods=tuple(str(item) for item in selector_raw.get("methods") or ()),
            path_regex=str(selector_raw.get("path_regex") or "") or None,
            safe_methods_only=not active_replay,
            limit=max(1, min(int(selector_raw.get("limit") or 25), 25)),
        )
        credential_profile_id = str(job_data.get("credential_profile_id") or "").strip()
        principal_slot = str(job_data.get("principal_slot") or "").strip().lower()
        raw_expected_profile_version = job_data.get("expected_profile_version")
        if credential_profile_id or principal_slot or raw_expected_profile_version is not None:
            try:
                credential_profile_id = str(uuid.UUID(credential_profile_id))
                expected_profile_version = int(raw_expected_profile_version)
            except (TypeError, ValueError, AttributeError) as exc:
                raise ReplayExecutionError("managed principal queue binding is invalid") from exc
            if principal_slot not in {"primary", "secondary", "service"}:
                raise ReplayExecutionError("managed principal queue slot is invalid")
            if expected_profile_version < 1:
                raise ReplayExecutionError("managed principal queue version is invalid")
        else:
            expected_profile_version = None

        async with db_pool.acquire() as conn:
            async with conn.transaction():
                run = await conn.fetchrow(
                    "SELECT * FROM hunt_runs WHERE id=$1 FOR UPDATE", uuid.UUID(hunt_id),
                )
                if not run:
                    raise ReplayExecutionError("replay Hunt does not exist")
                target_kind = str(run["target_kind"])
                if target_kind in {"web", "api", "network"} and run["target_id"]:
                    target_owner_id = run["target_id"]
                    collection_owner_column = "target_id"
                elif target_kind == "device" and run["device_target_id"]:
                    target_owner_id = run["device_target_id"]
                    collection_owner_column = "device_target_id"
                else:
                    raise ReplayExecutionError(
                        "collection replay requires a web, API, or device HTTP Hunt"
                    )
                action = await conn.fetchrow(
                    """SELECT id, capability_name, status FROM hunt_actions
                       WHERE id=$1 AND hunt_run_id=$2 FOR UPDATE""",
                    uuid.UUID(action_id), uuid.UUID(hunt_id),
                )
                if not action or str(action["capability_name"]) != capability_name:
                    raise ReplayExecutionError("replay action identity is not valid")
                collection = await conn.fetchrow(
                    f"""SELECT c.id, c.encrypted_payload, c.payload_sha256,
                              b.id AS binding_id, b.allowed_origins, b.environment_id,
                              e.encrypted_payload AS encrypted_environment,
                              e.payload_sha256 AS environment_sha256,
                              s.id AS selection_id, s.replay_policy, s.selector_json,
                              s.selection_digest
                       FROM request_collections c
                       JOIN request_collection_bindings b
                         ON b.id=$2 AND b.collection_id=c.id AND b.is_active=true
                       JOIN request_collection_selections s
                         ON s.id=$3 AND s.collection_id=c.id
                        AND s.binding_id=b.id AND s.revoked_at IS NULL
                       LEFT JOIN request_collection_environments e
                         ON e.id=b.environment_id AND e.collection_id=c.id
                        AND e.is_active=true
                       WHERE c.id=$1 AND target_collection_visible(c.id,$4)
                         AND c.is_active=true
                         AND b.target_id=$4 AND (b.target_kind=$5 OR
                           (b.target_kind IN ('web','api','network','device') AND $5 IN ('web','api','network','device')))
                       FOR UPDATE OF c, b, s""",
                    uuid.UUID(collection_id), uuid.UUID(binding_id),
                    uuid.UUID(selection_id), target_owner_id, target_kind,
                )
                if not collection:
                    raise ReplayExecutionError(
                        "request collection selection is unavailable or bound to another target"
                    )
                if str(collection["payload_sha256"] or "").lower() != expected_payload_sha256:
                    raise ReplayExecutionError("request collection changed after action admission")
                stored_origins = tuple(
                    str(item) for item in _worker_json_array(collection["allowed_origins"])
                    if str(item)
                )
                if stored_origins != queued_allowed_origins:
                    raise ReplayExecutionError("request collection origin binding changed")
                stored_environment_id = (
                    str(collection["environment_id"])
                    if collection["environment_id"] else None
                )
                stored_environment_sha256 = (
                    str(collection["environment_sha256"] or "").lower() or None
                )
                if (
                    stored_environment_id != expected_environment_id
                    or stored_environment_sha256 != expected_environment_sha256
                ):
                    raise ReplayExecutionError("request collection environment binding changed")
                if str(collection["replay_policy"] or "") != replay_policy:
                    raise ReplayExecutionError("request collection replay policy changed")
                stored_selection = RequestCollectionSelection.from_mapping(
                    _worker_json_object(collection["selector_json"])
                )
                recomputed_selection_digest = request_collection_selection_digest(
                    collection_id=collection_id,
                    payload_sha256=expected_payload_sha256,
                    binding_id=binding_id,
                    allowed_origins=stored_origins,
                    selector=stored_selection,
                    replay_policy=replay_policy,
                    environment_sha256=stored_environment_sha256,
                )
                if (
                    str(collection["selection_digest"] or "").lower()
                    != expected_selection_digest
                    or recomputed_selection_digest != expected_selection_digest
                ):
                    raise ReplayExecutionError("request collection selection changed")
                context = _worker_json_object(run["context_pack"])
                hunt_policy = _worker_json_object(run["policy_json"])
                dispatch_replay_authority(capability_name, hunt_policy, replay_policy=replay_policy)
                if active_replay:
                    initial_target, initial_url = _worker_hunt_web_target(run, context, hunt_policy)
                    await revalidate_hunt_replay_authority(conn, run=run, target=initial_target,
                        target_url=initial_url, capability_name=capability_name, replay_policy=replay_policy,
                        revalidate=_revalidate_hunt_action_authority)
                existing_reservation = await store.load(
                    conn, reservation_id, for_update=True,
                )
                if existing_reservation is not None:
                    if (
                        existing_reservation.action_id != action_id
                        or existing_reservation.record.owner_kind != "hunt"
                        or existing_reservation.record.owner_id != hunt_id
                        or existing_reservation.record.capability_name
                        != capability_name
                        or existing_reservation.action_digest
                        != queued_action_digest
                    ):
                        raise ReservationConflict(
                            "replay reservation identity does not match the queued action"
                        )
                    if existing_reservation.record.terminal:
                        result = _worker_terminal_replay_result(
                            existing_reservation, job_id=job_id,
                        )
                        return
                    if existing_reservation.record.status in {
                        "reserved", "running"
                    }:
                        result = {
                            "job_id": job_id,
                            "status": existing_reservation.record.status,
                            "error": "idempotent_redelivery_in_flight",
                            "reservation_id": reservation_id,
                            "durable_budget_settled": False,
                            "idempotent_redelivery": True,
                        }
                        return

        raw_payload = str(decrypt_secret(collection["encrypted_payload"]) or "")
        if not raw_payload or raw_payload.startswith("enc:fernet:"):
            raise ReplayExecutionError("request collection could not be decrypted on the worker")
        try:
            payload = json.loads(raw_payload)
        except json.JSONDecodeError as exc:
            raise ReplayExecutionError("request collection payload is invalid") from exc
        if not isinstance(payload, Mapping):
            raise ReplayExecutionError("request collection payload is not an object")
        payload_digest = hashlib.sha256(
            json.dumps(
                payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
            ).encode("utf-8")
        ).hexdigest()
        if payload_digest != expected_payload_sha256:
            raise ReplayExecutionError("decrypted request collection failed its integrity check")
        if expected_environment_id:
            raw_environment = str(
                decrypt_secret(collection["encrypted_environment"]) or ""
            )
            if not raw_environment or raw_environment.startswith("enc:fernet:"):
                raise ReplayExecutionError(
                    "request collection environment could not be decrypted on the worker"
                )
            try:
                environment = json.loads(raw_environment)
            except json.JSONDecodeError as exc:
                raise ReplayExecutionError(
                    "request collection environment payload is invalid"
                ) from exc
            if not isinstance(environment, Mapping):
                raise ReplayExecutionError(
                    "request collection environment payload is not an object"
                )
            environment_digest = hashlib.sha256(
                json.dumps(
                    environment,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                ).encode("utf-8")
            ).hexdigest()
            if environment_digest != expected_environment_sha256:
                raise ReplayExecutionError(
                    "decrypted request collection environment failed its integrity check"
                )
            payload = {**dict(payload), "environment": dict(environment)}

        target_context = (
            dict(context.get("target") or {})
            if isinstance(context.get("target"), Mapping) else {}
        )
        from hunt.service_binding import collection_target
        target = collection_target(run, context, hunt_policy, queued_allowed_origins)
        target_url = target.allowed_origins[0]
        stored_runtime_selector = RequestSelector(
            request_ids=stored_selection.request_ids,
            folders=stored_selection.folders,
            methods=stored_selection.methods,
            path_regex=stored_selection.path_regex,
            tags=stored_selection.tags,
            safe_methods_only=stored_selection.safe_methods_only or not active_replay,
            limit=min(stored_selection.max_requests, 2_000),
        )
        allowed_request_ids = {
            str(item.get("id") or "")
            for item in select_requests(payload, stored_runtime_selector)
            if item.get("id")
        }
        # A queued capture request withheld from replay (its path carries a credential) is left
        # out; the queue is refused when nothing else remains or it exceeds the selection.
        if refusal := replay_queue_refusal(payload, selector.request_ids, allowed_request_ids):
            raise ReplayExecutionError(refusal)
        plan = build_selected_replay_plan(
            payload,
            selector,
            allowed_origins=target.allowed_origins,
            default_origin=(target.allowed_origins[0] if target.allowed_origins else None),
            authorization=ReplayAuthorization(
                active_testing=active_replay and hunt_policy.get("active_testing") is True,
                allow_state_changing_http=active_replay and hunt_policy.get("allow_state_changing_http") is True,
                approval_receipt_id=hunt_policy.get("approval_receipt_id") if active_replay else None,
            ),
        )
        receipt_context = {
            "collection_id": collection_id,
            "selection_id": selection_id,
            "selection_digest": expected_selection_digest,
            "collection_payload_digest": expected_payload_sha256,
            "target_binding_digest": target.digest,
        }
        if expected_environment_sha256:
            receipt_context["environment_digest"] = expected_environment_sha256
        if credential_profile_id:
            context_ref = select_hunt_principal_reference(context, principal_slot, capability=capability_name)
            if context_ref is None or context_ref["profile_id"] != credential_profile_id:
                raise ReplayExecutionError("managed principal queue reference changed")
            if context_ref["profile_version"] != expected_profile_version:
                raise ReplayExecutionError("managed principal context version changed")
            async with db_pool.acquire() as conn:
                authority = await validate_worker_credential_authority(
                    conn,
                    owner_kind="hunt",
                    owner_id=hunt_id,
                    target=target,
                    approval_receipt_id=hunt_policy.get("approval_receipt_id"),
                    scope_receipt_id=hunt_policy.get("scope_receipt_id"),
                    action_name=f"hunt.capability:{capability_name}",
                )
                resolved = await credential_stack.enter_async_context(
                    WorkerCredentialResolver().resolve(
                        conn,
                        profile_id=credential_profile_id,
                        target=target,
                        capability=capability_name,
                        authority=authority,
                    )
                )
            if (
                resolved.profile.current_version != expected_profile_version
                or resolved.profile.principal_slot != principal_slot
            ):
                raise ReplayExecutionError("managed principal profile changed after admission")
            plan = bind_replay_credential_headers(
                plan,
                resolved.http_headers().as_dict(),
                auth_kind=resolved.profile.auth_kind,
            )
            receipt_context.update({
                "principal_profile_ref": resolved.profile.profile_id,
                "principal_profile_version": resolved.profile.current_version,
                "principal_slot": resolved.profile.principal_slot,
                "principal_binding_digest": hashlib.sha256(json.dumps({
                    "schema_version": "request-replay-principal-binding/v1",
                    "profile_id": resolved.profile.profile_id,
                    "profile_version": resolved.profile.current_version,
                    "principal_slot": resolved.profile.principal_slot,
                    "auth_kind": resolved.profile.auth_kind,
                    "target_binding_digest": target.digest,
                }, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
            })
        additional_budget = worker_hunt_replay_budget(
            run=run, context=context, policy=hunt_policy, origins=stored_origins,
            wall_seconds=int(job_data.get("tool_wall_seconds") or 60),
            request_count=len(plan.requests),
            managed_principal=bool(credential_profile_id),
            active_replay=active_replay,
        )
        requested_budget = replay_reservation_budget(plan, additional_budget)
        requested = DurableBudgetReservation.request(
            owner_kind="hunt",
            owner_id=hunt_id,
            capability_name=capability_name,
            amounts=requested_budget,
            reservation_id=reservation_id,
        )

        persisted = None
        held_ledger: dict[str, int] = {}
        async with db_pool.acquire() as conn:
            async with conn.transaction():
                locked = await conn.fetchrow(
                    "SELECT * FROM hunt_runs WHERE id=$1 FOR UPDATE", uuid.UUID(hunt_id),
                )
                if not locked or str(locked["status"]) not in {"active", "awaiting_planner"}:
                    raise ReplayExecutionError("Hunt is no longer executable")
                if locked["device_target_id"]:
                    await require_device_admission(conn, locked,
                        fragility=len(plan.requests), requests=len(plan.requests))
                stored = await store.create_requested(
                    conn,
                    action_id=action_id,
                    action_digest=queued_action_digest,
                    record=requested,
                )
                if stored.record.terminal:
                    result = _worker_terminal_replay_result(stored, job_id=job_id)
                    return
                if stored.record.status != "requested":
                    raise ReservationConflict(
                        "replay action already has an active durable reservation"
                    )
                budget = _worker_json_object(locked["budget_json"])
                limits = _worker_hunt_ledger_limits(budget)
                used = _worker_json_object(locked["budget_used_json"])
                consumed = {key: int(used.get(key) or 0) for key in limits}
                try:
                    reserved, held_ledger = stored.record.reserve_against(
                        limits=limits,
                        consumed=consumed,
                        lease_seconds=max(90, additional_budget["tool_wall_seconds"] + 10),
                    )
                except BudgetExceeded as exc:
                    released = stored.record.release(
                        proof_not_started=True,
                        reason="budget_exhausted_before_execution",
                    )
                    await store.persist_terminal(
                        conn,
                        previous=stored,
                        terminal=released,
                        ledger_after_settlement=consumed,
                        receipt=None,
                    )
                    shortage = await record_budget_shortage(
                        conn, hunt_id=uuid.UUID(hunt_id), limits=limits,
                        used=consumed, shortages=exc.shortages,
                    )
                    await conn.execute(
                        """UPDATE hunt_actions SET status='failed', completed_at=NOW(),
                                  result_summary=$2 WHERE id=$1""",
                        uuid.UUID(action_id), json.dumps(shortage),
                    )
                    result = {
                        "job_id": job_id,
                        "status": "failed",
                        **shortage,
                        "reservation_id": reservation_id,
                        "budget_consumed": {},
                        "durable_budget_settled": True,
                    }
                    return
                persisted = await store.persist_transition(
                    conn,
                    previous=stored,
                    current=reserved,
                    ledger_after_hold=held_ledger,
                )
                used.update(held_ledger)
                await conn.execute(
                    """UPDATE hunt_runs SET budget_used_json=$2, status='active',
                              updated_at=NOW() WHERE id=$1""",
                    uuid.UUID(hunt_id), json.dumps(used),
                )
                await conn.execute(
                    "UPDATE hunt_actions SET status='running' WHERE id=$1",
                    uuid.UUID(action_id),
                )

        settled_ledger = dict(held_ledger)

        async def persist_runtime_transition(
            current: DurableBudgetReservation, _ledger: Mapping[str, int],
        ) -> None:
            nonlocal persisted
            if persisted is None:
                raise ReservationStoreError("replay reservation persistence was not initialized")
            async with db_pool.acquire() as conn:
                async with conn.transaction():
                    owner = await conn.fetchrow(
                        "SELECT * FROM hunt_runs WHERE id=$1 FOR UPDATE",
                        uuid.UUID(hunt_id),
                    )
                    if not owner or str(owner["status"]) not in {
                        "active", "awaiting_planner", "budget_exhausted"
                    }:
                        raise ReplayExecutionError("Hunt stopped before the next replay request")
                    if active_replay:
                        await revalidate_hunt_replay_authority(conn, run=owner, target=target,
                            target_url=target_url, capability_name=capability_name, replay_policy=replay_policy,
                            revalidate=_revalidate_hunt_action_authority)
                    latest = await store.load(
                        conn, reservation_id, for_update=True,
                    )
                    if latest is None or latest.record.state_digest != persisted.record.state_digest:
                        raise ReservationConflict("replay reservation changed before worker transition")
                    persisted = await store.persist_transition(
                        conn, previous=latest, current=current,
                    )

        async def persist_runtime_settlement(
            terminal: DurableBudgetReservation,
            receipt: Any,
            _ledger: Mapping[str, int],
        ) -> None:
            nonlocal persisted, settled_ledger
            if persisted is None:
                raise ReservationStoreError("replay reservation persistence was not initialized")
            async with db_pool.acquire() as conn:
                async with conn.transaction():
                    locked = await conn.fetchrow(
                        "SELECT * FROM hunt_runs WHERE id=$1 FOR UPDATE", uuid.UUID(hunt_id),
                    )
                    if not locked:
                        raise ReservationStoreError("replay Hunt disappeared during settlement")
                    latest = await store.load(conn, reservation_id, for_update=True)
                    if latest is None or latest.record.state_digest != persisted.record.state_digest:
                        raise ReservationConflict("replay reservation changed before settlement")
                    current_used = _worker_json_object(locked["budget_used_json"])
                    current_ledger = {
                        key: int(current_used.get(key) or 0)
                        for key in _worker_hunt_ledger_limits(
                            _worker_json_object(locked["budget_json"])
                        )
                    }
                    await record_device_traffic(conn, locked,
                        int(terminal.actual.get("device_fragility_points") or 0), status=receipt.status)
                    settled_ledger = terminal.reconcile_consumed(current_ledger)
                    persisted = await store.persist_terminal(
                        conn,
                        previous=latest,
                        terminal=terminal,
                        ledger_after_settlement=settled_ledger,
                        receipt=receipt,
                    )
                    current_used.update(settled_ledger)
                    await conn.execute(
                        "UPDATE hunt_runs SET budget_used_json=$2, updated_at=NOW() WHERE id=$1",
                        uuid.UUID(hunt_id), json.dumps(current_used),
                    )
                    await conn.execute(
                        """UPDATE hunt_actions SET status=$2, result_summary=$3,
                                  receipt_id=$4, completed_at=NOW() WHERE id=$1""",
                        uuid.UUID(action_id),
                        (
                            "completed"
                            if terminal.status == "committed" and receipt.status in {"success", "succeeded"}
                            else "partial"
                            if receipt.partial
                            else "cancelled"
                            if receipt.status == "cancelled"
                            else "failed"
                        ),
                        json.dumps({
                            "reservation_id": reservation_id,
                            "budget_reservation_id": reservation_id,
                            "budget_reservation_state": terminal.status,
                            "receipt_id": receipt.receipt_id,
                            "receipt_hash": receipt.receipt_hash,
                            "status": receipt.status,
                            "ok": receipt.status in {"success", "succeeded"},
                            "partial": receipt.partial,
                            "timed_out": receipt.timed_out,
                            "observation_count": len(receipt.observations),
                            "budget_consumed": dict(terminal.actual),
                            "budget_accounting": worker_hunt_budget_accounting(
                                latest.record.requested,
                                terminal.actual,
                                settled_ledger,
                                reservation_id=reservation_id,
                                settlement_status="succeeded",
                            ),
                        }),
                        uuid.UUID(receipt.receipt_id),
                    )

        worker_id = _worker_runtime_identity() or f"worker:{job_id[:8]}"
        replay_spec = agent_tools.CAPABILITY_REGISTRY.require(
            capability_name
        )
        async with db_pool.acquire() as authority_conn:
            await revalidate_hunt_replay_authority(authority_conn, run=run, target=target,
                target_url=target_url, capability_name=capability_name, replay_policy=replay_policy,
                revalidate=_revalidate_hunt_action_authority)
        from capabilities.replay import RecordedHuntReplayTransport
        archived_calls, replay_recorder = http_archive.hunt_run_call_recorder(run, action_id=action_id,
            capability_name=capability_name, adapter=replay_spec.adapter, target_url=target_url)
        replay_adapter = ReplayExecutionAdapter(
            specification=replay_spec,
            execution_kwargs={
                "plan": plan,
                "target": target,
                "owner_kind": "hunt",
                "owner_id": hunt_id,
                "worker_id": worker_id,
                "limits": _worker_hunt_ledger_limits(
                    _worker_json_object(run["budget_json"])
                ),
                "consumed": held_ledger,
                "transport": RecordedHuntReplayTransport(PinnedAiohttpReplayTransport(), replay_recorder, principal_slot=principal_slot),
                "timeout_seconds": max(
                    0.1,
                    min(
                        30.0,
                        float(additional_budget["tool_wall_seconds"])
                        / len(plan.requests),
                    ),
                ),
                "reservation_id": reservation_id,
                "lease_seconds": max(
                    90, additional_budget["tool_wall_seconds"] + 10
                ),
                "on_reservation": persist_runtime_transition,
                "on_settlement": persist_runtime_settlement,
                "require_durable_persistence": True,
                "additional_budget": additional_budget,
                "initial_reservation": (
                    persisted.record if persisted is not None else None
                ),
                "receipt_context": receipt_context,
                "receipt_capability_name": replay_spec.name,
                "receipt_adapter_name": replay_spec.adapter,
                "receipt_adapter_version": replay_spec.adapter_version,
                "receipt_input_digest": queued_action_digest,
            },
        )
        try:
            execution = await _dispatch_registered_hunt_adapter(
                hunt_id=hunt_id,
                action_id=action_id,
                specification=replay_spec,
                target=target,
                capability_input={
                    "collection_id": collection_id,
                    "request_ids": list(selector.request_ids),
                    "limit": selector.limit,
                },
                requested_budget=persisted.record.requested,
                adapter=replay_adapter,
                reservation_id=reservation_id,
                action_digest=queued_action_digest,
                heartbeat=lambda: asyncio.sleep(0),
                cancelled=lambda: bool(redis_client.exists(cancel_key)),
                adapter_managed_cancellation=True,
                traffic_attribution=(_worker_json_object(run.get("policy_json")).get("traffic_attribution") is not False),
            )
        finally:
            async with db_pool.acquire() as archive_conn:
                await http_archive.archive_hunt_capture(archive_conn, archived_calls, hunt_id, run["id"], RESULTS_DIR)
        outcome = replay_adapter.outcome
        if outcome is None:
            raise ReplayExecutionError(
                execution.errors[0]
                if execution.errors
                else "replay capability failed before durable settlement"
            )
        public_receipt = outcome.receipt.public_dict()
        result = {
            "job_id": job_id,
            "status": execution.status,
            "error": None if outcome.reservation.status == "committed" else outcome.reservation.failure_reason,
            "ok": execution.status == "success",
            "partial": execution.partial,
            "replayed": int(outcome.reservation.actual.get("http_requests") or 0),
            "observations": [dict(item) for item in execution.observations],
            "budget_consumed": dict(execution.actual_budget),
            "used_after_reconciliation": settled_ledger,
            "reservation_id": reservation_id,
            "receipt_id": public_receipt.get("receipt_id"), "receipt": public_receipt,
            "safe_methods_only": not active_replay,
            "secret_values_visible": False,
            "durable_budget_settled": True,
            "network_binding": "runtime_target_binding",
        }
    except asyncio.CancelledError:
        raise
    except HuntDispatchRejected as exc:  # refused before any hold or traffic: settled blocked
        result = await settle_rejected_replay_dispatch(
            db_pool, job_data, exc, job_id=job_id, store=PostgresBudgetReservationStore(),
        )
    except (
        ReplayExecutionError,
        RequestReplayError,
        RequestCollectionContractError,
        CredentialReferenceError,
        CredentialResolutionError,
        ReservationConflict,
        ReservationStoreError,
        ValueError,
        TypeError,
        KeyError,
    ) as exc:
        result = {
            "job_id": job_id,
            "status": "failed",
            "error": f"contract:{str(exc)[:240]}",
            "durable_budget_settled": False,
        }
    except Exception as exc:  # noqa: BLE001 - publish a bounded operational result
        result = {
            "job_id": job_id,
            "status": "failed",
            "error": f"worker_fault:{type(exc).__name__}",
            "durable_budget_settled": False,
        }
    finally:
        try:
            await credential_stack.aclose()
        except Exception:  # noqa: BLE001 - cleanup must not suppress durable replay results
            pass
        if job_id:
            redis_client.set(
                result_key,
                json.dumps(result, default=str, separators=(",", ":")),
                ex=_AGENT_TOOL_RESULT_TTL_SECONDS,
            )
            redis_client.hset(
                f"job:{job_id}",
                mapping={
                    "status": str(result.get("status") or "failed"),
                    "current_phase": "request_collection_replay_complete",
                    "error": str(result.get("error") or ""),
                },
            )
            redis_client.expire(f"job:{job_id}", _AGENT_TOOL_RESULT_TTL_SECONDS)
            redis_client.delete(cancel_key)


def _worker_terminal_network_result(
    stored: Any,
    *,
    job_id: str,
    network_binding: str = "runtime_target_binding",
    action_result: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    receipt = dict(stored.receipt or {})
    partial = bool(receipt.get("partial"))
    receipt_status = str(receipt.get("status") or "").strip().lower()
    status = (
        "partial" if stored.record.status == "committed" and partial
        else "success" if stored.record.status == "committed"
        else "cancelled" if receipt_status == "cancelled"
        else "blocked" if receipt_status == "blocked"
        else "failed"
    )
    observations = [
        dict(item) for item in receipt.get("observations") or []
        if isinstance(item, Mapping)
    ]
    return {
        "verified_finding_ids": list((action_result or {}).get("verified_finding_ids") or []),
        "captures": list((action_result or {}).get("captures") or []),
        "job_id": job_id,
        "status": status,
        "ok": status == "success",
        "error": stored.record.failure_reason,
        "partial": partial,
        "timed_out": bool(receipt.get("timed_out")),
        "typed_output": {
            "parser": receipt.get("parser_version"),
            "parser_status": "partial" if partial else "parsed" if status == "success" else "failed",
            "records": observations,
            "record_count": len(observations),
            "errors": list(receipt.get("errors") or []),
        },
        "budget_consumed": dict(stored.record.actual),
        "used_after_reconciliation": dict(stored.ledger_after_settlement or {}),
        "reservation_id": stored.record.reservation_id,
        "budget_reservation_id": stored.record.reservation_id,
        "budget_reservation_state": stored.record.status,
        "receipt_id": str(receipt.get("receipt_id") or "") or None,
        "receipt": receipt,
        "durable_budget_settled": True,
        "idempotent_redelivery": True,
        "network_binding": network_binding,
    }


from hunt.target_binding import web_hunt_target as _worker_hunt_web_target
from hunt.sqli_target import sqli_injection_point_refusal
from hunt.scanner_identity import resolve_scanner_identity
from runtime.hunt_scanner_contract import signed_in_request
from hunt.scanner_sqli_proof import prove_hunt_sqli_signal
from runtime.public_secrecy import PublicSecrecy
from hunt.dispatch_authority import HuntDispatchRejected, dispatch_http_request_authority, dispatch_http_target, dispatch_replay_authority, dispatch_scope_binding, require_dispatchable, settle_rejected_dispatch, settle_rejected_replay_dispatch
from hunt.device_traffic import reserve_device_traffic, require_worker_device_policy, settle_device_traffic, require_device_admission, record_device_traffic
from hunt.distinct_accounting import bound_distinct_usage, record_attempted_usage


async def _revalidate_hunt_action_authority(
    conn: Any,
    *,
    run: Mapping[str, Any],
    target: TargetBinding,
    target_url: str,
    policy: ScanPolicy,
    capability_name: str,
    capability_input: Mapping[str, Any] | None = None,
) -> None:
    """Recheck mutable target and receipt authority immediately before traffic."""
    if agent_tools.CAPABILITY_REGISTRY.require(capability_name).placement_requirements.get("network_reachability"):
        require_worker_device_policy(run, capability_name)
    if run.get("device_target_id"):
        current = await conn.fetchrow(
            "SELECT primary_locator AS locator, is_active FROM device_targets WHERE id=$1",
            run["device_target_id"],
        )
        frozen_locator = registered_hunt_locator(run, target.canonical_host)
    else:
        current = await conn.fetchrow(
            "SELECT url AS locator, is_active FROM targets WHERE id=$1",
            run["target_id"],
        )
        frozen_locator = registered_hunt_locator(run, target_url)
    if not current or not current["is_active"]:
        raise HuntDispatchRejected("Hunt target is no longer active")
    if str(current["locator"] or "").strip() != frozen_locator:
        raise HuntDispatchRejected("Hunt target locator changed after admission")
    authority_decision = await revalidate_scan_action_authority(
        conn,
        action=SimpleNamespace(
            capability_name=capability_name, capability_input=dict(capability_input or {}),
        ),
        # A destination a person authorized for this Hunt is checked on its grant (D39).
        target_binding=await dispatch_scope_binding(conn, run=run, target=target, target_url=target_url),
        scope_receipt_id=target.scope_receipt_id,
        approval_receipt_id=policy.approval_receipt_id,
    )
    if authority_decision is ActionAuthorityDecision.ALLOWED:
        return
    if authority_decision is ActionAuthorityDecision.REJECTED_REVOKED:
        record_operational_event(get_redis(), "approval_revocation")
    if authority_decision is ActionAuthorityDecision.REJECTED_SCOPE:
        record_operational_event(get_redis(), "target_transport_block")
    raise HuntDispatchRejected(f"Hunt action authority rejected at dispatch: {authority_decision.value}")


def _worker_hunt_profile_context(
    context: Mapping[str, Any],
    principal_slot: str,
    *,
    capability: str,
    profile_id: str | None = None,
) -> dict[str, Any]:
    reference = select_hunt_principal_reference(
        context, principal_slot, capability=capability,
    )
    if reference is None:
        raise CredentialReferenceError(
            "authenticated Hunt capability requires a managed principal"
        )
    matches = [
        dict(item)
        for item in context.get("credential_refs") or ()
        if isinstance(item, Mapping)
        and str(item.get("profile_id") or "") == reference["profile_id"]
        and str(item.get("principal_slot") or "") == reference["principal_slot"]
    ]
    if len(matches) != 1:
        raise CredentialReferenceError(
            "managed Hunt principal context is missing or ambiguous"
        )
    item = matches[0]
    if profile_id is not None and str(item.get("profile_id") or "") != str(profile_id):
        raise CredentialReferenceError(
            "authentication session profile differs from the Hunt principal"
        )
    return item


def _worker_session_credential(
    resolved: Any,
    context_ref: Mapping[str, Any],
    *,
    target: TargetBinding,
) -> TargetBoundSessionCredential:
    interactive = resolved.interactive_http()
    allowed = tuple(sorted({
        str(item).strip()
        for item in context_ref.get("allowed_capabilities") or ()
        if str(item).strip()
    }))
    if not allowed:
        raise CredentialReferenceError("managed Hunt principal grants no session capabilities")
    binding_digest = hashlib.sha256(json.dumps({
        "schema_version": "hunt-session-credential-binding/v1",
        "profile_id": resolved.profile.profile_id,
        "profile_version": resolved.profile.current_version,
        "principal_slot": resolved.profile.principal_slot,
        "target_binding_digest": target.digest,
    }, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    return TargetBoundSessionCredential(
        lane=resolved.profile.principal_slot,
        auth_kind=resolved.profile.auth_kind,
        endpoint_url=interactive.endpoint_url,
        binding_digest=binding_digest,
        username=interactive.username,
        secret=interactive.secret,
        client_id=interactive.client_id,
        scopes=interactive.scopes,
        profile_id=resolved.profile.profile_id,
        profile_version=resolved.profile.current_version,
        principal=(resolved.profile.principal_label or resolved.profile.principal_slot),
        compatible_capabilities=allowed,
        oauth_password_explicitly_allowed=(
            resolved.profile.auth_kind == "oauth_password"
        ),
    )


async def _record_hunt_network_tool_receipt(
    conn: Any,
    *,
    receipt_id: uuid.UUID,
    hunt_id: uuid.UUID,
    action_id: uuid.UUID,
    reservation_id: str,
    action_digest: str,
    target: TargetBinding,
    policy: ScanPolicy,
    prepared: Any,
    status: str,
    partial: bool,
    timed_out: bool,
    parser_errors: list[str],
    record_count: int,
    reserved: Mapping[str, int],
    actual: Mapping[str, int],
    used_after: Mapping[str, int],
    started_at: datetime,
    finished_at: datetime,
) -> None:
    redacted_argv = _redact_receipt_value([
        {
            "adapter": prepared.adapter_name,
            "execution": dict(prepared.redacted_execution),
        }
    ])
    target_scope = _redact_receipt_value({
        "hunt_id": str(hunt_id),
        "hunt_action_id": str(action_id),
        "target_id": target.target_id,
        "target_kind": target.target_kind,
        "runtime_target_binding": True,
    })
    command_hash = _tool_receipt_hash({
        "capability_name": prepared.capability_name,
        "action_digest": action_digest,
        "redacted_argv": redacted_argv,
        "target_scope": target_scope,
    })
    tool_status = (
        "timeout" if timed_out
        else "success" if status in {"success", "partial"}
        else "failed"
    )
    parser_status = "partial" if partial else "parsed" if status == "success" else "failed"
    await conn.execute(
        """
        INSERT INTO tool_receipts (
            id, tool_name, tool_version, adapter_version, command_hash, redacted_argv,
            worker_build, container_image, target_scope, scope_receipt_id,
            approval_receipt_id, status, parser_status, exit_code, timed_out,
            started_at, finished_at, parsed_evidence_instance_ids, redaction_summary,
            metadata_json, created_by, capability_name, adapter_name, budget_json,
            partial, hunt_id
        ) VALUES (
            $1,$2,$3,$4,$5,$6::jsonb,
            $7,$8,$9::jsonb,$10,
            $11,$12,$13,$14,$15,
            $16,$17,$18::jsonb,$19,
            $20::jsonb,$21,$22,$23,$24::jsonb,
            $25,$26
        )
        """,
        receipt_id,
        prepared.adapter_name,
        prepared.adapter_version,
        prepared.adapter_version,
        command_hash,
        json.dumps(redacted_argv),
        os.environ.get("BUILD_FINGERPRINT"),
        os.environ.get("WORKER_IMAGE"),
        json.dumps(target_scope),
        target.scope_receipt_id,
        _optional_uuid(policy.approval_receipt_id),
        tool_status,
        parser_status,
        0 if status in {"success", "partial"} else 124 if timed_out else 1,
        timed_out,
        started_at,
        finished_at,
        json.dumps([]),
        "canonical Hunt capability; target and arguments are server-owned and redacted",
        json.dumps(_redact_receipt_value({
            "hunt_action_id": str(action_id),
            "durable_budget_reservation_id": reservation_id,
            "action_digest": action_digest,
            "record_count": max(0, int(record_count)),
            "parser_errors": parser_errors[:20],
        })),
        "worker:hunt_v2",
        prepared.capability_name,
        prepared.adapter_name,
        json.dumps({
            "reserved": dict(reserved),
            "actual": dict(actual),
            "used_after_reconciliation": dict(used_after),
        }),
        partial,
        hunt_id,
    )


def _worker_scanner_execution_target(
    registered_target: str,
    capability_input: Mapping[str, Any],
) -> str:
    path = str(capability_input.get("path") or "").strip()
    if not path:
        candidate = registered_target
    else:
        if not path.startswith("/") or path.startswith("//"):
            raise agent_tools.AgentToolError(
                "scanner path must be an absolute same-origin path starting with /"
            )
        candidate = urllib.parse.urljoin(registered_target, path)
        if (
            urllib.parse.urlsplit(candidate)[:2]
            != urllib.parse.urlsplit(registered_target)[:2]
        ):
            raise agent_tools.AgentToolError(
                "scanner path escapes the persisted Hunt target origin"
            )
    return agent_tools.validate_scanner_execution_target(
        registered_target,
        candidate,
    )


async def process_canonical_scanner_capability_job(
    job_data: dict[str, Any],
) -> None:
    """Execute a canonical external Hunt scanner under its durable reservation."""
    job_id = str(job_data.get("job_id") or "").strip()
    result_key = f"agent_tool_result:{job_id}"
    cancel_key = f"agent_tool_cancel:{job_id}"
    redis_client = get_redis()
    store = PostgresBudgetReservationStore()
    result: dict[str, Any] = {
        "job_id": job_id,
        "status": "failed",
        "error": "worker_fault",
        "durable_budget_settled": False,
    }
    publish_result = True
    persisted = None
    try:
        if not job_id:
            raise agent_tools.AgentToolError("scanner capability job requires an identity")
        hunt_id = uuid.UUID(str(job_data.get("hunt_id") or ""))
        action_id = uuid.UUID(str(job_data.get("action_id") or ""))
        reservation_id = str(
            uuid.UUID(str(job_data.get("budget_reservation_id") or ""))
        )
        queued_action_digest = str(job_data.get("action_digest") or "").lower()
        if not re.fullmatch(r"[0-9a-f]{64}", queued_action_digest):
            raise agent_tools.AgentToolError(
                "scanner capability action digest is invalid"
            )
        capability_name = str(
            job_data.get("capability_name") or ""
        ).strip().lower()
        if not HUNT_ACTION_DISPATCHER.has_placement(
            capability_name, "worker_scanner"
        ):
            raise agent_tools.AgentToolError(
                "capability is not a durable external scanner action"
            )
        capability_input = dict(job_data.get("capability_input") or {})
        spec = agent_tools.CAPABILITY_REGISTRY.require(capability_name)
        if not spec.process_tool_name or not spec.binary:
            raise agent_tools.AgentToolError(
                "canonical scanner capability has no fixed-template adapter"
            )
        worker_id = _worker_runtime_identity() or f"worker:{job_id[:8]}"

        async with db_pool.acquire() as conn:
            async with conn.transaction():
                run = await conn.fetchrow(
                    "SELECT * FROM hunt_runs WHERE id=$1 FOR UPDATE",
                    hunt_id,
                )
                if not run:
                    raise agent_tools.AgentToolError("scanner Hunt does not exist")
                action = await conn.fetchrow(
                    """SELECT id, capability_name, status FROM hunt_actions
                       WHERE id=$1 AND hunt_run_id=$2 FOR UPDATE""",
                    action_id,
                    hunt_id,
                )
                if (
                    not action
                    or str(action["capability_name"]) != capability_name
                ):
                    raise agent_tools.AgentToolError(
                        "scanner action identity is invalid"
                    )
                stored = await store.load(conn, reservation_id, for_update=True)
                if (
                    stored is None
                    or stored.action_id != str(action_id)
                    or stored.record.owner_kind != "hunt"
                    or stored.record.owner_id != str(hunt_id)
                    or stored.record.capability_name != capability_name
                ):
                    raise ReservationConflict(
                        "scanner reservation identity does not match the queued action"
                    )
                if stored.action_digest != queued_action_digest:
                    raise ReservationConflict(
                        "scanner reservation action digest does not match the queue"
                    )
                if stored.record.terminal:
                    result = _worker_terminal_network_result(
                        stored,
                        job_id=job_id,
                        network_binding=_agent_scanner_network_binding(
                            spec.process_tool_name
                        ),
                    )
                    return
                if stored.record.status == "running":
                    publish_result = False
                    result = {
                        "job_id": job_id,
                        "status": "running",
                        "error": "idempotent_redelivery_running",
                        "budget_reservation_id": reservation_id,
                        "durable_budget_settled": False,
                        "idempotent_redelivery": True,
                    }
                    return
                if (
                    stored.record.status != "reserved"
                    or str(action["status"]) != "reserved"
                ):
                    raise ReservationConflict(
                        "scanner action is not dispatchable"
                    )
                context = _worker_json_object(run["context_pack"])
                hunt_policy = require_dispatchable(
                    run, capability_name, "scanner", requires_active_approval=spec.requires_active_approval,
                )
                target, registered_target = _worker_hunt_web_target(run, context, hunt_policy)
                # A scanner capability may be pointed at another service port on
                # the same authorized host. Resolve it the same way http.request
                # does (host-pinned, active-testing required) and scan the
                # selected origin instead of the stored target URL.
                scanner_base = registered_target
                from hunt.service_binding import service_origin_changed
                uses_service_origin = service_origin_changed(target, capability_input.get("origin"))
                if capability_input.get("origin") is not None:
                    from capabilities.http import resolve_hunt_http_origin
                    from capabilities.http import _origin as _http_service_origin
                    try:
                        target = resolve_hunt_http_origin(
                            target, capability_input.get("origin"), hunt_policy,
                        )
                    except ValueError as exc:
                        raise agent_tools.AgentToolError(str(exc)) from exc
                    scanner_base = _http_service_origin(capability_input["origin"]) or registered_target
                execution_target = _worker_scanner_execution_target(
                    scanner_base,
                    capability_input,
                )
                if capability_name == "sqli.verify" and (
                    refusal := sqli_injection_point_refusal(execution_target, capability_input)
                ):
                    # Admission refuses this first; a queued call is released, never run.
                    raise HuntDispatchRejected(refusal)
                authorized_addresses = [
                    str(item)
                    for item in target.allowed_addresses
                    if str(item)
                ][:16]
                if not authorized_addresses:
                    raise agent_tools.AgentToolError(
                        "Hunt has no frozen target resolution set"
                    )
                pinned_address = agent_tools.validate_pinned_scanner_address(
                    None,
                    authorized_addresses,
                )
                policy = ScanPolicy(
                    active_testing=bool(hunt_policy.get("active_testing")),
                    scope_receipt_id=target.scope_receipt_id,
                    approval_receipt_id=hunt_policy.get(
                        "approval_receipt_id"
                    ),
                )
                await _revalidate_hunt_action_authority(
                    conn,
                    run=run,
                    target=target,
                    target_url=registered_target,
                    policy=policy,
                    capability_name=capability_name,
                )
                # The principal or session the call names, resolved under the Hunt's current
                # authority before anything is reserved as running (hunt/scanner_identity.py).
                scanner_identity = await resolve_scanner_identity(
                    conn, context=context, target=target, policy=hunt_policy,
                    approval_receipt_id=policy.approval_receipt_id, hunt_id=hunt_id,
                    capability_name=capability_name, values=capability_input,
                    execution_target=execution_target, session_store=PostgresAuthSessionStore(),
                    run=run,
                )
                limits = _worker_hunt_ledger_limits(
                    _worker_json_object(run["budget_json"])
                )
                def scanner_hold(base: Mapping[str, Any]) -> dict[str, int]:
                    hold = {key: int(value) for key, value in base.items() if key in limits}
                    hold["agent_actions"] = 1
                    # A signed-in call is approval-gated at admission, so it holds one too.
                    if spec.requires_active_approval or uses_service_origin or signed_in_request(capability_input):
                        hold["active_actions"] = 1
                    reserve_device_traffic(run, agent_tools.CAPABILITY_REGISTRY.require(capability_name), hold)
                    return hold
                # The run's per-profile hold, or the registry hold (stepped down or admitted before it existed).
                requested_budget = agent_tools.admitted_hunt_scanner_hold(stored.record.requested, [
                    scanner_hold(base) for base in agent_tools.hunt_scanner_dispatch_budgets(
                        capability_name, **agent_tools.hunt_scanner_budget_context(run, capability_input))])
                recomputed_digest = hunt_capability_action_digest(
                    hunt_id=hunt_id,
                    action_id=action_id,
                    capability_name=capability_name,
                    target_kind=str(run["target_kind"]),
                    target_id=run["device_target_id"] or run["target_id"],
                    capability_input=capability_input,
                    requested_budget=requested_budget,
                    scope_receipt_id=target.scope_receipt_id,
                    approval_receipt_id=policy.approval_receipt_id,
                )
                if stored.action_digest != queued_action_digest:
                    raise ReservationConflict(
                        "scanner queue payload does not match its durable action"
                    )
                if (
                    recomputed_digest != queued_action_digest
                    or dict(stored.record.requested) != requested_budget
                ):
                    # Queued with a hold or an input this release does not run (an earlier
                    # release's, from before an upgrade): nothing is sent, and the hold is
                    # released and the action settled now rather than left to the sweeper.
                    raise HuntDispatchRejected(
                        "this call was queued with a hold or an input this release does not run "
                        "(queued before an upgrade); nothing was sent, its hold was released, and "
                        "it can be called again"
                    )
                lease_seconds = hunt_capability_lease_seconds(
                    requested_budget
                )
                running = stored.record.start(
                    worker_id=worker_id,
                    lease_seconds=lease_seconds,
                )
                persisted = await store.persist_transition(
                    conn,
                    previous=stored,
                    current=running,
                )
                updated = await conn.execute(
                    """UPDATE hunt_actions SET status='running', timeline_at=COALESCE(timeline_at, started_at), started_at=NOW()
                       WHERE id=$1 AND hunt_run_id=$2 AND status='reserved'""",
                    action_id,
                    hunt_id,
                )
                if not str(updated).endswith(" 1"):
                    raise ReservationConflict(
                        "scanner action changed before worker dispatch"
                    )

        async def heartbeat_reservation() -> None:
            nonlocal persisted
            if persisted is None:
                raise ReservationStoreError(
                    "scanner reservation persistence was not initialized"
                )
            async with db_pool.acquire() as heartbeat_conn:
                async with heartbeat_conn.transaction():
                    owner = await heartbeat_conn.fetchrow(
                        "SELECT status FROM hunt_runs WHERE id=$1 FOR UPDATE",
                        hunt_id,
                    )
                    if not owner or str(owner["status"]) not in {
                        "active",
                        "awaiting_planner",
                        "budget_exhausted",
                    }:
                        raise ReservationStoreError(
                            "Hunt stopped during scanner execution"
                        )
                    latest = await store.load(
                        heartbeat_conn,
                        reservation_id,
                        for_update=True,
                    )
                    if (
                        latest is None
                        or latest.record.state_digest
                        != persisted.record.state_digest
                        or latest.record.worker_id != worker_id
                    ):
                        raise ReservationConflict(
                            "scanner reservation changed before heartbeat"
                        )
                    heartbeat_record = latest.record.heartbeat(
                        worker_id=worker_id,
                        lease_seconds=lease_seconds,
                    )
                    persisted = await store.persist_transition(
                        heartbeat_conn,
                        previous=latest,
                        current=heartbeat_record,
                    )

        scanner_options, oob_server, oob_token = agent_tools.canonical_hunt_scanner_execution(
            capability_name, capability_input, hunt_policy, persisted.record.requested)
        receipt_properties = dict(
            spec.input_schema.get("properties") or {}
        )
        receipt_input = {
            key: value
            for key, value in scanner_options.items()
            if key in receipt_properties
        }
        if receipt_input.get("path"):
            receipt_input["path"] = str(
                receipt_input["path"]
            ).split("?", 1)[0]
        safe_path = urllib.parse.urlsplit(execution_target).path or "/"
        browser_proof_adapter = _hunt_browser_xss_proof_adapter(
            capability_name=capability_name,
            spec=spec,
            target=target,
            execution_target=execution_target,
            action_id=str(action_id),
            deep_domxss=scanner_options.get("deep_domxss") is True,
        )
        scanner_adapter = ScannerExecutionAdapter(
            specification=spec,
            process_payload={
                "job_id": job_id,
                "tool_name": spec.process_tool_name,
                "execution_target": execution_target,
                "registered_target": registered_target,
                "scanner_options": scanner_options,
                "trusted_headers": dict(scanner_identity.headers),
                "timeout_ms": agent_tools.hunt_scanner_timeout_ms(spec.default_timeout_ms, persisted.record.requested),
                "pinned_address": pinned_address,
                "authorized_addresses": authorized_addresses,
                "oob_interactsh_server": oob_server,
                "oob_interactsh_token": oob_token,
            },
            process_runner=_execute_agent_scanner_process,
            requested_budget=persisted.record.requested,
            # A body test's requests are verifier writes, held and settled in their own ceiling.
            mutation_dimension="verifier_write_requests",
            redacted_execution={
                **receipt_input,
                "path": safe_path,
                "as_principal": scanner_identity.principal_slot,
                **({"session_ref": scanner_identity.session_ref} if scanner_identity.session_ref else {}),
            },
        )
        # A hash-route DOM XSS lives in the URL fragment the server never receives, so
        # Dalfox cannot reach it. Explicit deep verification of one query parameter also
        # belongs in the pinned browser. The alternate runtime uses this action's own
        # reservation; ordinary server-visible parameters keep the scanner adapter.
        active_adapter = browser_proof_adapter or scanner_adapter
        adapter_name = str(active_adapter.adapter_name)
        adapter_version = str(active_adapter.adapter_version)
        # One deadline for every phase of this action (the scanner, then its proof): the reserved
        # wall, counted from the scanner's dispatch.
        action_deadline = time.monotonic() + int(persisted.record.requested.get("tool_wall_seconds") or 0)
        execution = await _dispatch_registered_hunt_adapter(
            hunt_id=str(hunt_id),
            action_id=str(action_id),
            specification=spec,
            target=target,
            capability_input=capability_input,
            requested_budget=persisted.record.requested,
            adapter=active_adapter,
            reservation_id=reservation_id,
            action_digest=queued_action_digest,
            heartbeat=heartbeat_reservation,
            cancelled=lambda: bool(redis_client.exists(cancel_key)),
            adapter_managed_cancellation=browser_proof_adapter is not None,
            traffic_attribution=(_worker_json_object(run.get("policy_json")).get("traffic_attribution") is not False),
        )
        process_result = getattr(active_adapter, "process_result", {}) or {}
        typed_output = (
            dict(process_result.get("typed_output") or {})
            if isinstance(process_result.get("typed_output"), Mapping)
            else {}
        )
        observations = [dict(item) for item in execution.observations]
        parser_errors = [
            str(item) for item in typed_output.get("errors") or ()
        ][:20]
        status = execution.status
        is_partial = execution.partial
        timed_out = execution.timed_out
        error = (
            str(process_result.get("error") or "").strip()
            or (execution.errors[0] if execution.errors else None)
        )
        actual = dict(execution.actual_budget)
        proof_ran = False
        if capability_name == "sqli.verify" and status in {"success", "partial"}:
            # A sqlmap signal becomes a finding only through the Scan's repeated proof: the
            # action's second phase, under the same deadline, cancellation and reservation.
            proof = await prove_hunt_sqli_signal(
                pool=db_pool, results_dir=RESULTS_DIR, run=run, action_id=action_id, target=target,
                execution_target=execution_target, values=scanner_options, observations=observations,
                reserved=persisted.record.requested, actual=actual, headers=scanner_identity.headers,
                principal_slot=scanner_identity.principal_slot, heartbeat=heartbeat_reservation,
                cancelled=lambda: bool(redis_client.exists(cancel_key)), deadline=action_deadline,
            )
            proof_ran = proof.ran
            observations.extend(dict(item) for item in proof.observations)
            for dimension, amount in proof.used.items():
                actual[dimension] = int(actual.get(dimension) or 0) + amount
            # One outcome for the action: a cancelled or timed-out phase is the action's.
            if proof.status == "cancelled":
                status, is_partial = "cancelled", False
            elif proof.status == "partial":
                status, is_partial = "partial", True
            timed_out = timed_out or proof.timed_out
            if proof.status != "success" and not error:
                error = (proof.errors or (proof.status,))[0]
        # Nothing the action settles exceeds what it reserved.
        actual = {
            name: min(int(amount), int(persisted.record.requested.get(name, amount)))
            for name, amount in actual.items()
        }
        action_status = (
            "completed"
            if status == "success"
            else "partial"
            if is_partial
            else "cancelled"
            if status == "cancelled"
            else "failed"
        )
        # The one secrecy boundary (runtime/public_secrecy.py): every observation of every phase,
        # and the error, before the receipt, the record, endpoint knowledge or a finding sees them.
        from runtime.hunt_http_exchange import saved_login_known_values
        secrecy = PublicSecrecy.for_headers(scanner_identity.headers, await saved_login_known_values(db_pool, hunt_id, target))
        observations = secrecy.observations(observations)
        # The tool's parsed output is published with the job result (the action's answer).
        typed_output = secrecy.value(typed_output)
        if error:
            error = secrecy.text(str(error), target_text=False)

        started_at = str(
            process_result.get("started_at")
            or persisted.record.started_at.isoformat()
        )
        # The action finishes after its last phase.
        finished_at = (
            datetime.now(timezone.utc).isoformat() if proof_ran else str(
                process_result.get("finished_at") or datetime.now(timezone.utc).isoformat())
        )
        receipt_id = uuid.uuid4()
        prepared_receipt = SimpleNamespace(
            capability_name=capability_name,
            adapter_name=adapter_name,
            adapter_version=adapter_version,
            redacted_execution=dict(execution.redacted_execution),
        )
        async with db_pool.acquire() as conn:
            async with conn.transaction():
                locked = await conn.fetchrow(
                    "SELECT * FROM hunt_runs WHERE id=$1 FOR UPDATE",
                    hunt_id,
                )
                if not locked:
                    raise ReservationStoreError(
                        "scanner Hunt disappeared during settlement"
                    )
                latest = await store.load(
                    conn,
                    reservation_id,
                    for_update=True,
                )
                if (
                    latest is None
                    or persisted is None
                    or latest.record.state_digest
                    != persisted.record.state_digest
                    or latest.record.status != "running"
                    or latest.record.worker_id != worker_id
                ):
                    raise ReservationConflict(
                        "scanner reservation changed before settlement"
                    )
                current_used = _worker_json_object(
                    locked["budget_used_json"]
                )
                current_ledger = {
                    key: int(current_used.get(key) or 0)
                    for key in _worker_hunt_ledger_limits(
                        _worker_json_object(locked["budget_json"])
                    )
                }
                await settle_device_traffic(conn, locked, latest.record.requested, actual, status=action_status)
                terminal, capability_receipt = terminalize_hunt_capability(
                    latest.record,
                    action_digest=queued_action_digest,
                    capability_name=capability_name,
                    adapter_name=adapter_name,
                    adapter_version=adapter_version,
                    parser_version=execution.parser_version,
                    target_id=target.target_id,
                    target_kind=target.target_kind,
                    capability_input=execution.redacted_execution,
                    action_status=action_status,
                    actual_budget=actual,
                    worker_id=worker_id,
                    started_at=started_at,
                    finished_at=finished_at,
                    receipt_id=str(receipt_id),
                    scope_receipt_id=target.scope_receipt_id,
                    approval_receipt_id=policy.approval_receipt_id,
                    result={
                        "ok": status == "success",
                        "error": error,
                        "timed_out": timed_out,
                        "receipt_observations": observations,
                    },
                )
                reconciled = terminal.reconcile_consumed(current_ledger)
                await _record_hunt_network_tool_receipt(
                    conn,
                    receipt_id=receipt_id,
                    hunt_id=hunt_id,
                    action_id=action_id,
                    reservation_id=reservation_id,
                    action_digest=queued_action_digest,
                    target=target,
                    policy=policy,
                    prepared=prepared_receipt,
                    status=("partial" if is_partial else status),
                    partial=is_partial,
                    timed_out=bool(process_result.get("timed_out")) or timed_out,
                    parser_errors=parser_errors,
                    record_count=len(observations),
                    reserved=latest.record.requested,
                    actual=actual,
                    used_after=reconciled,
                    started_at=datetime.fromisoformat(
                        started_at.replace("Z", "+00:00")
                    ),
                    finished_at=datetime.fromisoformat(
                        finished_at.replace("Z", "+00:00")
                    ),
                )
                verified_finding_ids = await materialize_verified_hunt_findings(
                    conn, hunt_id, action_id, uuid.UUID(target.target_id),
                    registered_target, capability_name, receipt_id,
                    capability_input, observations, target_kind=target.target_kind,
                    allowed_origins=target.allowed_origins,
                    evidence_principals=scanner_identity.evidence_principals(),
                )
                from hunt.endpoint_knowledge import record_discovered_endpoints
                await record_discovered_endpoints(conn, target=target, origin=execution_target,
                    capability=capability_name, input=capability_input, records=observations)
                persisted = await store.persist_terminal(
                    conn,
                    previous=latest,
                    terminal=terminal,
                    ledger_after_settlement=reconciled,
                    receipt=capability_receipt,
                )
                current_used.update(reconciled)
                await conn.execute(
                    "UPDATE hunt_runs SET budget_used_json=$2, updated_at=NOW() WHERE id=$1",
                    hunt_id,
                    json.dumps(current_used),
                )
                action_result = {
                    "status": status,
                    "ok": status == "success",
                    "partial": is_partial,
                    "timed_out": timed_out,
                    "observation_count": len(observations),
                    "error": error,
                    "record_count": len(observations),
                    "parser_errors": parser_errors, "verified_finding_ids": verified_finding_ids,
                    "as_principal": scanner_identity.principal_slot,
                    "budget_consumed": dict(terminal.actual),
                    "budget_accounting": worker_hunt_budget_accounting(
                        latest.record.requested,
                        terminal.actual,
                        reconciled,
                        reservation_id=reservation_id,
                        settlement_status="succeeded",
                        charge_basis=("measured_wire_settlement" if
                            execution.redacted_execution.get("wire_telemetry", {}).get("accounting_mode") == "exact"
                            else "conservative_enforced_ceiling"),
                    ),
                    "budget_reservation_id": reservation_id,
                    "budget_reservation_state": terminal.status,
                    "receipt_id": str(receipt_id),
                }
                updated = await conn.execute(
                    """UPDATE hunt_actions
                       SET status=$2, result_summary=$3, receipt_id=$4,
                           completed_at=NOW()
                       WHERE id=$1 AND hunt_run_id=$5 AND status='running'""",
                    action_id,
                    action_status,
                    json.dumps(action_result),
                    receipt_id,
                    hunt_id,
                )
                if not str(updated).endswith(" 1"):
                    raise ReservationConflict(
                        "scanner action changed before settlement"
                    )
        result = {
            **secrecy.value(dict(process_result)),
            "status": status,
            "error": error,
            "ok": status == "success",
            "partial": is_partial,
            "typed_output": typed_output,
            "budget_consumed": dict(terminal.actual),
            "used_after_reconciliation": dict(reconciled),
            "reservation_id": reservation_id,
            "budget_reservation_id": reservation_id,
            "budget_reservation_state": terminal.status,
            "receipt_id": str(receipt_id),
            "receipt": capability_receipt.public_dict(), "verified_finding_ids": verified_finding_ids,
            "durable_budget_settled": True,
        }
    except asyncio.CancelledError:
        raise
    except HuntDispatchRejected as exc:  # refused before traffic: release the hold now (D39)
        result = await settle_rejected_dispatch(db_pool, job_data, exc, job_id=job_id)
    except (
        agent_tools.AgentToolError,
        ReservationConflict,
        ReservationStoreError,
        KeyError,
        TypeError,
        ValueError,
    ) as exc:
        result = {
            "job_id": job_id,
            "status": "failed",
            "error": f"contract:{str(exc)[:240]}",
            "durable_budget_settled": False,
        }
    except Exception as exc:  # noqa: BLE001 - stale running work is recovered fail closed
        result = {
            "job_id": job_id,
            "status": "failed",
            "error": f"worker_fault:{type(exc).__name__}",
            "durable_budget_settled": False,
        }
    finally:
        if job_id and publish_result:
            redis_client.set(
                result_key,
                json.dumps(result, default=str, separators=(",", ":")),
                ex=_AGENT_TOOL_RESULT_TTL_SECONDS,
            )
            redis_client.hset(
                f"job:{job_id}",
                mapping={
                    "status": str(result.get("status") or "failed"),
                    "current_phase": "canonical_scanner_capability_complete",
                    "error": str(result.get("error") or ""),
                },
            )
            redis_client.expire(
                f"job:{job_id}",
                _AGENT_TOOL_RESULT_TTL_SECONDS,
            )
            redis_client.delete(cancel_key)


async def process_canonical_browser_capability_job(job_data: dict[str, Any]) -> None:
    """Execute one target-bound browser action under its durable Hunt hold."""
    job_id = str(job_data.get("job_id") or "").strip()
    result_key = f"agent_tool_result:{job_id}"
    cancel_key = f"agent_tool_cancel:{job_id}"
    redis_client = get_redis()
    store = PostgresBudgetReservationStore()
    result: dict[str, Any] = {
        "job_id": job_id,
        "status": "failed",
        "error": "worker_fault",
        "durable_budget_settled": False,
    }
    publish_result = True
    persisted = None
    prepared = None
    try:
        if not job_id:
            raise BrowserCapabilityInputError(
                "browser capability job requires an identity"
            )
        hunt_id = uuid.UUID(str(job_data.get("hunt_id") or ""))
        action_id = uuid.UUID(str(job_data.get("action_id") or ""))
        reservation_id = str(uuid.UUID(
            str(job_data.get("budget_reservation_id") or "")
        ))
        queued_action_digest = str(
            job_data.get("action_digest") or ""
        ).lower()
        if not re.fullmatch(r"[0-9a-f]{64}", queued_action_digest):
            raise BrowserCapabilityInputError(
                "browser capability action digest is invalid"
            )
        capability_name = str(
            job_data.get("capability_name") or ""
        ).strip().lower()
        if not HUNT_ACTION_DISPATCHER.has_placement(
            capability_name, "worker_browser"
        ):
            raise BrowserCapabilityInputError(
                "capability is not a durable browser action"
            )
        capability_input = dict(job_data.get("capability_input") or {})
        worker_id = _worker_runtime_identity() or f"worker:{job_id[:8]}"

        async with db_pool.acquire() as conn:
            async with conn.transaction():
                run = await conn.fetchrow(
                    "SELECT * FROM hunt_runs WHERE id=$1 FOR UPDATE", hunt_id,
                )
                if not run:
                    raise BrowserCapabilityInputError(
                        "browser Hunt does not exist"
                    )
                action = await conn.fetchrow(
                    """SELECT id, capability_name, status FROM hunt_actions
                       WHERE id=$1 AND hunt_run_id=$2 FOR UPDATE""",
                    action_id,
                    hunt_id,
                )
                if (
                    not action
                    or str(action["capability_name"]) != capability_name
                ):
                    raise BrowserCapabilityInputError(
                        "browser action identity is invalid"
                    )
                stored = await store.load(conn, reservation_id, for_update=True)
                if (
                    stored is None
                    or stored.action_id != str(action_id)
                    or stored.record.owner_kind != "hunt"
                    or stored.record.owner_id != str(hunt_id)
                    or stored.record.capability_name != capability_name
                ):
                    raise ReservationConflict(
                        "browser reservation identity does not match the queued action"
                    )
                if stored.action_digest != queued_action_digest:
                    raise ReservationConflict(
                        "browser reservation action digest does not match the queue"
                    )
                if stored.record.terminal:
                    result = _worker_terminal_network_result(
                        stored,
                        job_id=job_id,
                        network_binding="playwright_host_resolver_and_route_guard",
                    )
                    return
                if stored.record.status == "running":
                    publish_result = False
                    result = {
                        "job_id": job_id,
                        "status": "running",
                        "error": "idempotent_redelivery_running",
                        "budget_reservation_id": reservation_id,
                        "durable_budget_settled": False,
                        "idempotent_redelivery": True,
                    }
                    return
                if (
                    stored.record.status != "reserved"
                    or str(action["status"]) != "reserved"
                ):
                    raise ReservationConflict(
                        "browser action is not dispatchable"
                    )
                context = _worker_json_object(run["context_pack"])
                hunt_policy = require_dispatchable(run, capability_name, "browser")
                target, target_url = _worker_hunt_web_target(run, context, hunt_policy)
                browser_adapter = browser_capability_adapter(capability_name)
                prepared = prepare_hunt_browser_action(capability_name,
                    target=target, base_url=target_url, args=capability_input,
                    context=context, policy=hunt_policy,
                )
                policy = browser_worker_policy(capability_name, policy=hunt_policy, target=target)
                await _revalidate_hunt_action_authority(
                    conn,
                    run=run,
                    target=target,
                    target_url=target_url,
                    policy=policy,
                    capability_name=capability_name,
                )
                expected_input_digest = str(
                    job_data.get("expected_input_digest") or ""
                ).lower()
                if prepared.input_digest != expected_input_digest:
                    raise BrowserCapabilityInputError(
                        "control-plane and worker browser input digests differ"
                    )
                expected_budget = {
                    str(key): int(value)
                    for key, value in dict(
                        job_data.get("expected_budget") or {}
                    ).items()
                }
                if dict(prepared.estimated_budget) != expected_budget:
                    raise BrowserCapabilityInputError(
                        "control-plane and worker browser budget estimates differ"
                    )
                limits = _worker_hunt_ledger_limits(
                    _worker_json_object(run["budget_json"])
                )
                requested_budget = {
                    key: int(value)
                    for key, value in prepared.estimated_budget.items()
                    if key in limits
                }
                requested_budget["agent_actions"] = 1
                spec = agent_tools.CAPABILITY_REGISTRY.require(capability_name)
                from hunt.service_binding import service_origin_changed
                if (spec.requires_active_approval or prepared.session_ref
                        or service_origin_changed(target, capability_input.get("origin"))):
                    requested_budget["active_actions"] = 1
                reserve_device_traffic(run, agent_tools.CAPABILITY_REGISTRY.require(capability_name), requested_budget)
                recomputed_digest = hunt_capability_action_digest(
                    hunt_id=hunt_id,
                    action_id=action_id,
                    capability_name=capability_name,
                    target_kind=str(run["target_kind"]),
                    target_id=run["device_target_id"] or run["target_id"],
                    capability_input=capability_input,
                    requested_budget=requested_budget,
                    scope_receipt_id=target.scope_receipt_id,
                    approval_receipt_id=policy.approval_receipt_id,
                )
                if (
                    recomputed_digest != queued_action_digest
                    or stored.action_digest != queued_action_digest
                    or dict(stored.record.requested) != requested_budget
                ):
                    raise ReservationConflict(
                        "browser queue payload does not match its durable action"
                    )
                lease_seconds = hunt_capability_lease_seconds(
                    requested_budget
                )
                running = stored.record.start(
                    worker_id=worker_id,
                    lease_seconds=lease_seconds,
                )
                persisted = await store.persist_transition(
                    conn,
                    previous=stored,
                    current=running,
                )
                updated = await conn.execute(
                    """UPDATE hunt_actions SET status='running', timeline_at=COALESCE(timeline_at, started_at), started_at=NOW()
                       WHERE id=$1 AND hunt_run_id=$2 AND status='reserved'""",
                    action_id,
                    hunt_id,
                )
                if not str(updated).endswith(" 1"):
                    raise ReservationConflict(
                        "browser action changed before worker dispatch"
                    )

        async def heartbeat_reservation() -> None:
            nonlocal persisted
            if persisted is None:
                raise ReservationStoreError(
                    "browser reservation persistence was not initialized"
                )
            async with db_pool.acquire() as heartbeat_conn:
                async with heartbeat_conn.transaction():
                    owner = await heartbeat_conn.fetchrow(
                        "SELECT status FROM hunt_runs WHERE id=$1 FOR UPDATE",
                        hunt_id,
                    )
                    if not owner or str(owner["status"]) not in {
                        "active", "awaiting_planner", "budget_exhausted",
                    }:
                        raise ReservationStoreError(
                            "Hunt stopped during browser execution"
                        )
                    latest = await store.load(
                        heartbeat_conn,
                        reservation_id,
                        for_update=True,
                    )
                    if (
                        latest is None
                        or latest.record.state_digest
                        != persisted.record.state_digest
                        or latest.record.worker_id != worker_id
                    ):
                        raise ReservationConflict(
                            "browser reservation changed before heartbeat"
                        )
                    heartbeat = latest.record.heartbeat(
                        worker_id=worker_id,
                        lease_seconds=lease_seconds,
                    )
                    persisted = await store.persist_transition(
                        heartbeat_conn,
                        previous=latest,
                        current=heartbeat,
                    )

        executable_browser_adapter = build_hunt_browser_adapter(db_pool, prepared=prepared, hunt_id=hunt_id, policy=policy)
        execution = await _dispatch_registered_hunt_adapter(
            hunt_id=str(hunt_id),
            action_id=str(action_id),
            specification=spec,
            target=target,
            capability_input=capability_input,
            requested_budget=persisted.record.requested,
            adapter=executable_browser_adapter,
            reservation_id=reservation_id,
            action_digest=queued_action_digest,
            heartbeat=heartbeat_reservation,
            cancelled=lambda: bool(redis_client.exists(cancel_key)),
            traffic_attribution=(_worker_json_object(run.get("policy_json")).get("traffic_attribution") is not False),
        )
        started_at = persisted.record.started_at or datetime.now(timezone.utc)
        finished_at = datetime.now(timezone.utc)
        action_status = (
            "completed" if execution.status == "success"
            else "partial" if execution.status == "partial"
            else "blocked" if execution.status == "blocked"
            else "cancelled" if execution.status == "cancelled"
            else "failed"
        )
        receipt_id = uuid.uuid4()
        observations = [
            dict(item) for item in execution.observations
        ][:5000]
        parser_errors = [str(item) for item in execution.errors][:20]
        receipt_input = dict(execution.redacted_execution)
        receipt_result = {
            "ok": execution.status == "success",
            "error": parser_errors[0] if parser_errors else None,
            "timed_out": execution.timed_out,
            "receipt_observations": observations,
        }
        async with db_pool.acquire() as conn:
            async with conn.transaction():
                locked = await conn.fetchrow(
                    "SELECT * FROM hunt_runs WHERE id=$1 FOR UPDATE", hunt_id,
                )
                if not locked:
                    raise ReservationStoreError(
                        "browser Hunt disappeared during settlement"
                    )
                latest = await store.load(
                    conn, reservation_id, for_update=True,
                )
                if (
                    latest is None
                    or persisted is None
                    or latest.record.state_digest
                    != persisted.record.state_digest
                    or latest.record.status != "running"
                    or latest.record.worker_id != worker_id
                ):
                    raise ReservationConflict(
                        "browser reservation changed before settlement"
                    )
                current_used = _worker_json_object(
                    locked["budget_used_json"]
                )
                current_ledger = {
                    key: int(current_used.get(key) or 0)
                    for key in _worker_hunt_ledger_limits(
                        _worker_json_object(locked["budget_json"])
                    )
                }
                actual = dict(execution.actual_budget)
                await settle_device_traffic(conn, locked, latest.record.requested, actual, status=action_status)
                terminal, capability_receipt = terminalize_hunt_capability(
                    latest.record,
                    action_digest=queued_action_digest,
                    capability_name=prepared.capability_name,
                    adapter_name=prepared.adapter_name,
                    adapter_version=prepared.adapter_version,
                    parser_version=execution.parser_version,
                    target_id=target.target_id,
                    target_kind=target.target_kind,
                    capability_input=receipt_input,
                    action_status=action_status,
                    actual_budget=actual,
                    worker_id=worker_id,
                    started_at=started_at.isoformat(),
                    finished_at=finished_at.isoformat(),
                    receipt_id=str(receipt_id),
                    scope_receipt_id=target.scope_receipt_id,
                    approval_receipt_id=policy.approval_receipt_id,
                    result=receipt_result,
                )
                reconciled = terminal.reconcile_consumed(current_ledger)
                await _record_hunt_network_tool_receipt(
                    conn,
                    receipt_id=receipt_id,
                    hunt_id=hunt_id,
                    action_id=action_id,
                    reservation_id=reservation_id,
                    action_digest=queued_action_digest,
                    target=target,
                    policy=policy,
                    prepared=prepared,
                    status=execution.status,
                    partial=execution.partial,
                    timed_out=execution.timed_out,
                    parser_errors=parser_errors,
                    record_count=len(observations),
                    reserved=latest.record.requested,
                    actual=actual,
                    used_after=reconciled,
                    started_at=started_at,
                    finished_at=finished_at,
                )
                persisted = await store.persist_terminal(
                    conn,
                    previous=latest,
                    terminal=terminal,
                    ledger_after_settlement=reconciled,
                    receipt=capability_receipt,
                )
                current_used.update(reconciled)
                await conn.execute(
                    "UPDATE hunt_runs SET budget_used_json=$2, updated_at=NOW() "
                    "WHERE id=$1",
                    hunt_id,
                    json.dumps(current_used),
                )
                action_result = {
                    "status": execution.status,
                    "ok": execution.status == "success",
                    "partial": execution.partial,
                    "timed_out": execution.timed_out,
                    "error": parser_errors[0] if parser_errors else None,
                    "record_count": len(observations),
                    "parser_errors": parser_errors,
                    "budget_consumed": dict(terminal.actual),
                    "budget_accounting": worker_hunt_budget_accounting(
                        latest.record.requested,
                        terminal.actual,
                        reconciled,
                        reservation_id=reservation_id,
                        settlement_status="succeeded",
                    ),
                    "budget_reservation_id": reservation_id,
                    "budget_reservation_state": terminal.status,
                    "receipt_id": str(receipt_id),
                }
                updated = await conn.execute(
                    """UPDATE hunt_actions
                       SET status=$2, result_summary=$3, receipt_id=$4,
                           completed_at=NOW()
                       WHERE id=$1 AND hunt_run_id=$5 AND status='running'""",
                    action_id,
                    action_status,
                    json.dumps(action_result),
                    receipt_id,
                    hunt_id,
                )
                if not str(updated).endswith(" 1"):
                    raise ReservationConflict(
                        "browser action changed before settlement"
                    )
        result = {
            "job_id": job_id,
            "status": execution.status,
            "ok": execution.status == "success",
            "error": parser_errors[0] if parser_errors else None,
            "started_at": started_at.isoformat(),
            "finished_at": finished_at.isoformat(),
            "partial": execution.partial,
            "timed_out": execution.timed_out,
            "typed_output": {
                "parser": execution.parser_version,
                "parser_status": (
                    "partial" if execution.partial
                    else "parsed" if execution.status == "success"
                    else "failed"
                ),
                "records": observations,
                "record_count": len(observations),
                "errors": parser_errors,
            },
            "budget_consumed": dict(terminal.actual),
            "used_after_reconciliation": dict(reconciled),
            "execution": dict(execution.redacted_execution),
            "input_digest": prepared.input_digest,
            "reservation_id": reservation_id,
            "budget_reservation_id": reservation_id,
            "budget_reservation_state": terminal.status,
            "receipt_id": str(receipt_id),
            "receipt": capability_receipt.public_dict(),
            "durable_budget_settled": True,
            "network_binding": "playwright_host_resolver_and_route_guard",
        }
    except asyncio.CancelledError:
        raise
    except HuntDispatchRejected as exc:  # refused before traffic: release the hold now (D39)
        result = await settle_rejected_dispatch(db_pool, job_data, exc, job_id=job_id)
    except (
        BrowserCapabilityInputError,
        ReservationConflict,
        ReservationStoreError,
        KeyError,
        TypeError,
        ValueError,
    ) as exc:
        result = {
            "job_id": job_id,
            "status": "failed",
            "error": f"contract:{str(exc)[:240]}",
            "durable_budget_settled": False,
        }
    except Exception as exc:  # noqa: BLE001 - stale running work recovers fail closed
        result = {
            "job_id": job_id,
            "status": "failed",
            "error": f"worker_fault:{type(exc).__name__}",
            "durable_budget_settled": False,
        }
    finally:
        if job_id and publish_result:
            redis_client.set(
                result_key,
                json.dumps(result, default=str, separators=(",", ":")),
                ex=_AGENT_TOOL_RESULT_TTL_SECONDS,
            )
            redis_client.hset(
                f"job:{job_id}",
                mapping={
                    "status": str(result.get("status") or "failed"),
                    "current_phase": "canonical_browser_capability_complete",
                    "error": str(result.get("error") or ""),
                },
            )
            redis_client.expire(
                f"job:{job_id}", _AGENT_TOOL_RESULT_TTL_SECONDS,
            )
            redis_client.delete(cancel_key)


async def process_canonical_network_capability_job(job_data: dict[str, Any]) -> None:
    """Execute one canonical network action under its durable Hunt reservation."""
    job_id = str(job_data.get("job_id") or "").strip()
    result_key = f"agent_tool_result:{job_id}"
    cancel_key = f"agent_tool_cancel:{job_id}"
    redis_client = get_redis()
    store = PostgresBudgetReservationStore()
    result: dict[str, Any] = {
        "job_id": job_id,
        "status": "failed",
        "error": "worker_fault",
        "durable_budget_settled": False,
    }
    publish_result = True
    persisted = None
    prepared = None
    try:
        if not job_id:
            raise CapabilityInputError("capability job requires an identity")
        hunt_id = uuid.UUID(str(job_data.get("hunt_id") or ""))
        action_id = uuid.UUID(str(job_data.get("action_id") or ""))
        reservation_id = str(uuid.UUID(str(job_data.get("budget_reservation_id") or "")))
        queued_action_digest = str(job_data.get("action_digest") or "").lower()
        if not re.fullmatch(r"[0-9a-f]{64}", queued_action_digest):
            raise CapabilityInputError("capability action digest is invalid")
        capability_name = str(job_data.get("capability_name") or "").strip().lower()
        if not HUNT_ACTION_DISPATCHER.has_placement(
            capability_name, "worker_network"
        ):
            raise CapabilityInputError("capability is not a durable network action")
        from hunt.ssh_routing import unseal_input
        capability_input = unseal_input(capability_name, dict(job_data.get("capability_input") or {}))
        worker_id = _worker_runtime_identity() or f"worker:{job_id[:8]}"

        async with db_pool.acquire() as conn:
            async with conn.transaction():
                run = await conn.fetchrow(
                    "SELECT * FROM hunt_runs WHERE id=$1 FOR UPDATE", hunt_id,
                )
                if not run:
                    raise CapabilityInputError("network Hunt does not exist")
                action = await conn.fetchrow(
                    """SELECT id, capability_name, status FROM hunt_actions
                       WHERE id=$1 AND hunt_run_id=$2 FOR UPDATE""",
                    action_id,
                    hunt_id,
                )
                if not action or str(action["capability_name"]) != capability_name:
                    raise CapabilityInputError("network action identity is invalid")
                stored = await store.load(conn, reservation_id, for_update=True)
                if (
                    stored is None
                    or stored.action_id != str(action_id)
                    or stored.record.owner_kind != "hunt"
                    or stored.record.owner_id != str(hunt_id)
                    or stored.record.capability_name != capability_name
                ):
                    raise ReservationConflict(
                        "network reservation identity does not match the queued action"
                    )
                if stored.action_digest != queued_action_digest:
                    raise ReservationConflict(
                        "network reservation action digest does not match the queue"
                    )
                if stored.record.terminal:
                    result = _worker_terminal_network_result(stored, job_id=job_id)
                    return
                if stored.record.status == "running":
                    publish_result = False
                    result = {
                        "job_id": job_id,
                        "status": "running",
                        "error": "idempotent_redelivery_running",
                        "budget_reservation_id": reservation_id,
                        "durable_budget_settled": False,
                        "idempotent_redelivery": True,
                    }
                    return
                if stored.record.status != "reserved" or str(action["status"]) != "reserved":
                    raise ReservationConflict("network action is not dispatchable")
                context = _worker_json_object(run["context_pack"])
                hunt_policy = require_dispatchable(run, capability_name, "network")
                target, target_url = _worker_hunt_web_target(run, context, hunt_policy)
                policy = ScanPolicy(
                    active_testing=bool(hunt_policy.get("active_testing")),
                    allow_state_changing_http=bool(hunt_policy.get("allow_state_changing_http")),
                    network_discovery=bool(hunt_policy.get("network_discovery")),
                    subdomain_discovery=capability_name == "subdomains.discover",
                    scope_receipt_id=target.scope_receipt_id,
                    approval_receipt_id=hunt_policy.get("approval_receipt_id"),
                )
                await _revalidate_hunt_action_authority(
                    conn,
                    run=run,
                    target=target,
                    target_url=target_url,
                    policy=policy,
                    capability_name=capability_name,
                )
                adapter = network_capability_adapter(capability_name)
                prepared = adapter.prepare(
                    target=target,
                    args=capability_input,
                    policy=policy,
                    **({'context':context} if capability_name in {'ssh.connect', 'ssh.exec', 'ssh.close'} else {}),
                )
                expected_input_digest = str(
                    job_data.get("expected_input_digest") or ""
                ).lower()
                if prepared.input_digest != expected_input_digest:
                    raise CapabilityInputError(
                        "control-plane and worker capability input digests differ"
                    )
                expected_budget = {
                    str(key): int(value)
                    for key, value in dict(job_data.get("expected_budget") or {}).items()
                }
                if dict(prepared.estimated_budget) != expected_budget:
                    raise CapabilityInputError(
                        "control-plane and worker budget estimates differ"
                    )
                limits = _worker_hunt_ledger_limits(
                    _worker_json_object(run["budget_json"])
                )
                requested_budget = {
                    key: int(value)
                    for key, value in prepared.estimated_budget.items()
                    if key in limits
                }
                requested_budget["agent_actions"] = 1
                if agent_tools.CAPABILITY_REGISTRY.require(
                    capability_name
                ).requires_active_approval:
                    requested_budget["active_actions"] = 1
                reserve_device_traffic(run, agent_tools.CAPABILITY_REGISTRY.require(capability_name), requested_budget)
                requested_budget, prepared, attempted = bound_distinct_usage(requested_budget, prepared, stored.record.requested, context)
                recomputed_digest = hunt_capability_action_digest(
                    hunt_id=hunt_id,
                    action_id=action_id,
                    capability_name=capability_name,
                    target_kind=str(run["target_kind"]),
                    target_id=run["device_target_id"] or run["target_id"],
                    capability_input=capability_input,
                    requested_budget=requested_budget,
                    scope_receipt_id=target.scope_receipt_id,
                    approval_receipt_id=policy.approval_receipt_id,
                )
                if (
                    recomputed_digest != queued_action_digest
                    or stored.action_digest != queued_action_digest
                    or dict(stored.record.requested) != requested_budget
                ):
                    raise ReservationConflict(
                        "network queue payload does not match its durable action"
                    )
                lease_seconds = hunt_capability_lease_seconds(requested_budget)
                running = stored.record.start(
                    worker_id=worker_id,
                    lease_seconds=lease_seconds,
                )
                persisted = await store.persist_transition(
                    conn,
                    previous=stored,
                    current=running,
                )
                updated = await conn.execute(
                    """UPDATE hunt_actions SET status='running', timeline_at=COALESCE(timeline_at, started_at), started_at=NOW()
                       WHERE id=$1 AND hunt_run_id=$2 AND status='reserved'""",
                    action_id,
                    hunt_id,
                )
                if not str(updated).endswith(" 1"):
                    raise ReservationConflict(
                        "network action changed before worker dispatch"
                    )

        async def heartbeat_reservation() -> None:
            nonlocal persisted
            if persisted is None:
                raise ReservationStoreError(
                    "network reservation persistence was not initialized"
                )
            async with db_pool.acquire() as heartbeat_conn:
                async with heartbeat_conn.transaction():
                    owner = await heartbeat_conn.fetchrow(
                        "SELECT status FROM hunt_runs WHERE id=$1 FOR UPDATE",
                        hunt_id,
                    )
                    if not owner or str(owner["status"]) not in {
                        "active", "awaiting_planner", "budget_exhausted"
                    }:
                        raise ReservationStoreError(
                            "Hunt stopped during network execution"
                        )
                    latest = await store.load(
                        heartbeat_conn,
                        reservation_id,
                        for_update=True,
                    )
                    if (
                        latest is None
                        or latest.record.state_digest != persisted.record.state_digest
                        or latest.record.worker_id != worker_id
                    ):
                        raise ReservationConflict(
                            "network reservation changed before heartbeat"
                        )
                    heartbeat = latest.record.heartbeat(
                        worker_id=worker_id,
                        lease_seconds=lease_seconds,
                    )
                    persisted = await store.persist_transition(
                        heartbeat_conn,
                        previous=latest,
                        current=heartbeat,
                    )

        started_at = persisted.record.started_at or datetime.now(timezone.utc)
        specification = agent_tools.CAPABILITY_REGISTRY.require(capability_name)
        from capabilities.network_execution import build_network_execution
        executable_network_adapter = build_network_execution(prepared=prepared,parser=adapter,
            pool=db_pool,run=run,target=target,policy=policy,target_url=target_url,
            revalidate=_revalidate_hunt_action_authority,capability_input=capability_input,
            redis=redis_client,action_id=action_id,worker_id=worker_id,command_runner=run_streaming,
            max_stdout_bytes=_AGENT_TOOL_OUTPUT_BYTES,max_stderr_bytes=min(_AGENT_TOOL_OUTPUT_BYTES, 20_000),command_usage=attempted.command_usage)
        execution = await _dispatch_registered_hunt_adapter(
            hunt_id=str(hunt_id),
            action_id=str(action_id),
            specification=specification,
            target=target,
            capability_input=capability_input,
            requested_budget=persisted.record.requested,
            adapter=executable_network_adapter,
            reservation_id=reservation_id,
            action_digest=queued_action_digest,
            heartbeat=heartbeat_reservation,
            cancelled=lambda: bool(redis_client.exists(cancel_key)),
            traffic_attribution=(_worker_json_object(run.get("policy_json")).get("traffic_attribution") is not False),
        )
        status = execution.status
        observations = [dict(item) for item in execution.observations]
        parser_errors = [str(item) for item in execution.errors]
        partial = execution.partial
        timed_out = execution.timed_out
        actual = dict(execution.actual_budget)
        error = (
            parser_errors[0]
            if parser_errors and status in {"failed", "cancelled"}
            else None
        )
        finished_at = datetime.now(timezone.utc)
        action_status = (
            "completed" if status == "success"
            else "partial" if status == "partial"
            else "cancelled" if status == "cancelled"
            else "failed"
        )
        receipt_id = uuid.uuid4()
        receipt_result = {
            "ok": status == "success",
            "error": error,
            "timed_out": timed_out,
            "receipt_observations": observations[:5000],
        }
        async with db_pool.acquire() as conn:
            async with conn.transaction():
                locked = await conn.fetchrow(
                    "SELECT * FROM hunt_runs WHERE id=$1 FOR UPDATE", hunt_id,
                )
                if not locked:
                    raise ReservationStoreError(
                        "network Hunt disappeared during settlement"
                    )
                latest = await store.load(conn, reservation_id, for_update=True)
                if (
                    latest is None
                    or persisted is None
                    or latest.record.state_digest != persisted.record.state_digest
                    or latest.record.status != "running"
                    or latest.record.worker_id != worker_id
                ):
                    raise ReservationConflict(
                        "network reservation changed before settlement"
                    )
                current_used = _worker_json_object(locked["budget_used_json"])
                current_ledger = {
                    key: int(current_used.get(key) or 0)
                    for key in _worker_hunt_ledger_limits(
                        _worker_json_object(locked["budget_json"])
                    )
                }
                await settle_device_traffic(conn, locked, latest.record.requested, actual, status=action_status,
                                            health_observed=False if capability_name in {"service.nse_check", "service.snmp.inspect", "ssh.exec", "ssh.close"} else None, capability_name=capability_name)
                terminal, capability_receipt = terminalize_hunt_capability(
                    latest.record,
                    action_digest=queued_action_digest,
                    capability_name=prepared.capability_name,
                    adapter_name=prepared.adapter_name,
                    adapter_version=prepared.adapter_version,
                    parser_version=execution.parser_version,
                    target_id=target.target_id,
                    target_kind=target.target_kind,
                    capability_input=execution.redacted_execution,
                    action_status=action_status,
                    actual_budget=actual,
                    worker_id=worker_id,
                    started_at=started_at.isoformat(),
                    finished_at=finished_at.isoformat(),
                    receipt_id=str(receipt_id),
                    scope_receipt_id=target.scope_receipt_id,
                    approval_receipt_id=policy.approval_receipt_id,
                    result=receipt_result,
                )
                reconciled = terminal.reconcile_consumed(current_ledger)
                await _record_hunt_network_tool_receipt(
                    conn,
                    receipt_id=receipt_id,
                    hunt_id=hunt_id,
                    action_id=action_id,
                    reservation_id=reservation_id,
                    action_digest=queued_action_digest,
                    target=target,
                    policy=policy,
                    prepared=prepared,
                    status=status,
                    partial=action_status == "partial",
                    timed_out=timed_out,
                    parser_errors=parser_errors,
                    record_count=len(observations),
                    reserved=latest.record.requested,
                    actual=actual,
                    used_after=reconciled,
                    started_at=started_at,
                    finished_at=finished_at,
                )
                persisted = await store.persist_terminal(
                    conn,
                    previous=latest,
                    terminal=terminal,
                    ledger_after_settlement=reconciled,
                    receipt=capability_receipt,
                )
                current_used.update(reconciled)
                await conn.execute(
                    "UPDATE hunt_runs SET budget_used_json=$2, updated_at=NOW() WHERE id=$1",
                    hunt_id,
                    json.dumps(current_used),
                )
                await record_attempted_usage(conn, hunt_id=hunt_id, run=locked, attempted=attempted, reserved=latest.record.requested, actual=terminal.actual, observations=observations)
                action_result = {
                    "status": status,
                    "ok": status == "success",
                    "partial": action_status == "partial",
                    "timed_out": timed_out,
                    "error": error,
                    "record_count": len(observations),
                    "parser_errors": parser_errors[:20],
                    "budget_consumed": dict(terminal.actual),
                    "budget_accounting": worker_hunt_budget_accounting(
                        latest.record.requested,
                        terminal.actual,
                        reconciled,
                        reservation_id=reservation_id,
                        settlement_status="succeeded",
                    ),
                    "budget_reservation_id": reservation_id,
                    "budget_reservation_state": terminal.status,
                    "receipt_id": str(receipt_id),
                }
                updated = await conn.execute(
                    """UPDATE hunt_actions
                       SET status=$2, result_summary=$3, receipt_id=$4,
                           completed_at=NOW()
                       WHERE id=$1 AND hunt_run_id=$5 AND status='running'""",
                    action_id,
                    action_status,
                    json.dumps(action_result),
                    receipt_id,
                    hunt_id,
                )
                if not str(updated).endswith(" 1"):
                    raise ReservationConflict(
                        "network action changed before settlement"
                    )
        public_receipt = capability_receipt.public_dict()
        result = {
            "job_id": job_id,
            "status": status,
            "ok": status == "success",
            "error": error,
            "started_at": started_at.isoformat(),
            "finished_at": finished_at.isoformat(),
            "partial": action_status == "partial",
            "timed_out": timed_out,
            "typed_output": {
                "parser": execution.parser_version,
                "parser_status": (
                    "partial" if action_status == "partial"
                    else "parsed" if status == "success" else "failed"
                ),
                "records": observations[:5000],
                "record_count": len(observations),
                "errors": parser_errors[:20],
            },
            "budget_consumed": dict(terminal.actual),
            "used_after_reconciliation": dict(reconciled),
            "execution": dict(execution.redacted_execution),
            "input_digest": prepared.input_digest,
            "reservation_id": reservation_id,
            "budget_reservation_id": reservation_id,
            "budget_reservation_state": terminal.status,
            "receipt_id": str(receipt_id),
            "receipt": public_receipt,
            "durable_budget_settled": True,
            "network_binding": "runtime_target_binding",
        }
    except asyncio.CancelledError:
        raise
    except HuntDispatchRejected as exc:  # refused before traffic: release the hold now (D39)
        result = await settle_rejected_dispatch(db_pool, job_data, exc, job_id=job_id)
    except (
        CapabilityInputError,
        ReservationConflict,
        ReservationStoreError,
        KeyError,
        TypeError,
        ValueError,
    ) as exc:
        result = {
            "job_id": job_id,
            "status": "failed",
            "error": f"contract:{str(exc)[:240]}",
            "durable_budget_settled": False,
        }
    except Exception as exc:  # noqa: BLE001 - leave running work to the fail-closed sweeper
        result = {
            "job_id": job_id,
            "status": "failed",
            "error": f"worker_fault:{type(exc).__name__}",
            "durable_budget_settled": False,
        }
    finally:
        if job_id and publish_result:
            redis_client.set(
                result_key,
                json.dumps(result, default=str, separators=(",", ":")),
                ex=_AGENT_TOOL_RESULT_TTL_SECONDS,
            )
            redis_client.hset(
                f"job:{job_id}",
                mapping={
                    "status": str(result.get("status") or "failed"),
                    "current_phase": "canonical_capability_complete",
                    "error": str(result.get("error") or ""),
                },
            )
            redis_client.expire(f"job:{job_id}", _AGENT_TOOL_RESULT_TTL_SECONDS)
            redis_client.delete(cancel_key)


async def process_canonical_http_capability_job(job_data: dict[str, Any]) -> None:
    """Execute one Hunt auth/session/HTTP action entirely on its leased worker."""
    job_id = str(job_data.get("job_id") or "").strip()
    result_key = f"agent_tool_result:{job_id}"
    cancel_key = f"agent_tool_cancel:{job_id}"
    redis_client = get_redis()
    reservation_store = PostgresBudgetReservationStore()
    session_store = PostgresAuthSessionStore()
    credential_stack = AsyncExitStack()
    execution_started = False
    worker_session = None
    secondary_worker_session = None
    private_session = None
    http_exchange = None
    result: dict[str, Any] = {
        "job_id": job_id,
        "status": "failed",
        "error": "worker_fault",
        "durable_budget_settled": False,
    }
    publish_result = True
    persisted = None
    try:
        if not job_id:
            raise CapabilityInputError("HTTP capability job requires an identity")
        hunt_id = uuid.UUID(str(job_data.get("hunt_id") or ""))
        action_id = uuid.UUID(str(job_data.get("action_id") or ""))
        reservation_id = str(uuid.UUID(
            str(job_data.get("budget_reservation_id") or "")
        ))
        queued_action_digest = str(job_data.get("action_digest") or "").lower()
        if not re.fullmatch(r"[0-9a-f]{64}", queued_action_digest):
            raise CapabilityInputError("HTTP capability action digest is invalid")
        capability_name = str(
            job_data.get("capability_name") or ""
        ).strip().lower()
        if not HUNT_ACTION_DISPATCHER.has_placement(
            capability_name, "worker_auth", "worker_http"
        ):
            raise CapabilityInputError(
                "capability is not a durable authentication or HTTP action"
            )
        capability_input = agent_tools.CAPABILITY_REGISTRY.validate_hunt_input(
            capability_name, dict(job_data.get("capability_input") or {}),
        )
        spec = agent_tools.CAPABILITY_REGISTRY.require(capability_name)
        from runtime.hunt_http_contract import redact_http_request_body
        worker_id = _worker_runtime_identity() or f"worker:{job_id[:8]}"

        async with db_pool.acquire() as conn:
            async with conn.transaction():
                run = await conn.fetchrow(
                    "SELECT * FROM hunt_runs WHERE id=$1 FOR UPDATE", hunt_id,
                )
                if not run:
                    raise CapabilityInputError("HTTP Hunt does not exist")
                action = await conn.fetchrow(
                    """SELECT id, capability_name, status, result_summary FROM hunt_actions
                       WHERE id=$1 AND hunt_run_id=$2 FOR UPDATE""",
                    action_id,
                    hunt_id,
                )
                if not action or str(action["capability_name"]) != capability_name:
                    raise CapabilityInputError("HTTP action identity is invalid")
                stored = await reservation_store.load(
                    conn, reservation_id, for_update=True,
                )
                if (
                    stored is None
                    or stored.action_id != str(action_id)
                    or stored.record.owner_kind != "hunt"
                    or stored.record.owner_id != str(hunt_id)
                    or stored.record.capability_name != capability_name
                ):
                    raise ReservationConflict(
                        "HTTP reservation identity does not match the queued action"
                    )
                if stored.action_digest != queued_action_digest:
                    raise ReservationConflict(
                        "HTTP reservation action digest does not match the queue"
                    )
                if stored.record.terminal:
                    result = _worker_terminal_network_result(
                        stored, job_id=job_id,
                        action_result=_worker_json_object(action["result_summary"]),
                    )
                    return
                if stored.record.status == "running":
                    publish_result = False
                    result = {
                        "job_id": job_id,
                        "status": "running",
                        "error": "idempotent_redelivery_running",
                        "budget_reservation_id": reservation_id,
                        "durable_budget_settled": False,
                        "idempotent_redelivery": True,
                    }
                    return
                if stored.record.status != "reserved" or str(action["status"]) != "reserved":
                    raise ReservationConflict("HTTP action is not dispatchable")
                context = _worker_json_object(run["context_pack"])
                hunt_policy = require_dispatchable(run, capability_name, "HTTP")
                target, target_url = _worker_hunt_web_target(
                    run, context, hunt_policy,
                )
                target = dispatch_http_target(target, capability_input.get("origin"), hunt_policy)
                policy = ScanPolicy(
                    active_testing=bool(hunt_policy.get("active_testing")),
                    allow_state_changing_http=bool(hunt_policy.get("allow_state_changing_http")),
                    network_discovery=bool(hunt_policy.get("network_discovery")),
                    subdomain_discovery=False,
                    scope_receipt_id=target.scope_receipt_id,
                    approval_receipt_id=hunt_policy.get("approval_receipt_id"),
                )
                expected_budget = {
                    str(key): int(value)
                    for key, value in dict(
                        job_data.get("expected_budget") or {}
                    ).items()
                }
                requested_budget = dict(stored.record.requested)
                writes_http = False
                if capability_name == "http.request":
                    writes_http = dispatch_http_request_authority(
                        capability_input, hunt_policy, requested_budget=requested_budget,
                    )
                if capability_name == "request.verify" and (refused := request_verify_dispatch_refusal(capability_input, hunt_policy)):
                    raise HuntDispatchRejected(f"Hunt action authority rejected at dispatch: {refused}")
                if expected_budget != requested_budget:
                    raise ReservationConflict(
                        "control-plane and worker HTTP budgets differ"
                    )
                recomputed_digest = hunt_capability_action_digest(
                    hunt_id=hunt_id,
                    action_id=action_id,
                    capability_name=capability_name,
                    target_kind=str(run["target_kind"]),
                    target_id=run["device_target_id"] or run["target_id"],
                    capability_input=capability_input,
                    requested_budget=requested_budget,
                    scope_receipt_id=target.scope_receipt_id,
                    approval_receipt_id=policy.approval_receipt_id,
                )
                if recomputed_digest != queued_action_digest:
                    raise ReservationConflict(
                        "HTTP queue payload does not match its durable action"
                    )
                await _revalidate_hunt_action_authority(
                    conn,
                    run=run,
                    target=target,
                    target_url=target_url,
                    policy=policy,
                    capability_name=capability_name,
                    capability_input=capability_input,
                )
                lease_seconds = hunt_capability_lease_seconds(requested_budget)
                running = stored.record.start(
                    worker_id=worker_id,
                    lease_seconds=lease_seconds,
                )
                persisted = await reservation_store.persist_transition(
                    conn, previous=stored, current=running,
                )
                updated = await conn.execute(
                    """UPDATE hunt_actions SET status='running', timeline_at=COALESCE(timeline_at, started_at), started_at=NOW()
                       WHERE id=$1 AND hunt_run_id=$2 AND status='reserved'""",
                    action_id,
                    hunt_id,
                )
                if not str(updated).endswith(" 1"):
                    raise ReservationConflict(
                        "HTTP action changed before worker dispatch"
                    )

        async def heartbeat_reservation() -> None:
            nonlocal persisted
            if persisted is None:
                raise ReservationStoreError(
                    "HTTP reservation persistence was not initialized"
                )
            async with db_pool.acquire() as heartbeat_conn:
                async with heartbeat_conn.transaction():
                    owner = await heartbeat_conn.fetchrow(
                        "SELECT status FROM hunt_runs WHERE id=$1 FOR UPDATE",
                        hunt_id,
                    )
                    if not owner or str(owner["status"]) not in {
                        "active", "awaiting_planner", "budget_exhausted",
                    }:
                        raise ReservationStoreError(
                            "Hunt stopped during HTTP execution"
                        )
                    latest = await reservation_store.load(
                        heartbeat_conn, reservation_id, for_update=True,
                    )
                    if (
                        latest is None
                        or latest.record.state_digest != persisted.record.state_digest
                        or latest.record.worker_id != worker_id
                    ):
                        raise ReservationConflict(
                            "HTTP reservation changed before heartbeat"
                        )
                    heartbeat = latest.record.heartbeat(
                        worker_id=worker_id,
                        lease_seconds=lease_seconds,
                    )
                    persisted = await reservation_store.persist_transition(
                        heartbeat_conn, previous=latest, current=heartbeat,
                    )

        session_metadata = None
        session_context_ref = None
        trusted_headers: dict[str, str] = {}
        principal_slot = "anonymous"
        # Not every Hunt capability performs HTTP. Keep an empty collection for those
        # branches so settlement never depends on a variable created only by http.request.
        archived_calls, _record_call = http_archive.hunt_run_call_recorder(
            run, action_id=action_id, capability_name=capability_name,
            adapter=str(spec.adapter), target_url=target_url,
        )

        if capability_name == "auth.session.establish":
            principal_slot = str(capability_input["as_principal"])
            session_context_ref = _worker_hunt_profile_context(
                context, principal_slot, capability="auth.session.establish",
            )
            conn = await credential_stack.enter_async_context(db_pool.acquire())
            authority = await validate_worker_credential_authority(
                conn,
                owner_kind="hunt",
                owner_id=str(hunt_id),
                target=target,
                approval_receipt_id=policy.approval_receipt_id,
                scope_receipt_id=target.scope_receipt_id,
                action_name="hunt.capability:auth.session.establish",
            )
            resolved = await credential_stack.enter_async_context(
                WorkerCredentialResolver().resolve(
                    conn,
                    profile_id=session_context_ref["profile_id"],
                    target=target,
                    capability="auth.session.establish",
                    authority=authority,
                )
            )
            if (
                resolved.profile.current_version
                != int(session_context_ref.get("profile_version") or 0)
                or resolved.profile.principal_slot != principal_slot
                or resolved.profile.auth_kind
                != str(session_context_ref.get("auth_kind") or "")
            ):
                raise CredentialResolutionError(
                    "managed Hunt principal changed after admission"
                )
            from hunt.service_binding import endpoint_target
            selected_base = capability_input.get("origin") or target_url
            target, endpoint_url = endpoint_target(
                target, resolved.interactive_http().endpoint_url, hunt_policy, base_url=selected_base,
            )
            credential = _worker_session_credential(
                resolved, session_context_ref, target=target,
            )
            from dataclasses import replace as replace_credential
            credential = replace_credential(credential, endpoint_url=endpoint_url)

            async def establish_session_operation() -> dict[str, Any]:
                nonlocal private_session
                private_session = await reuse_or_establish_session(
                    db_pool, credential, target=target, establish=establish_target_bound_http_session,
                )
                return private_session.execution_result()

            operation = establish_session_operation
            adapter_type = AuthSessionExecutionAdapter
            redacted_execution = {
                "as_principal": principal_slot,
                "profile_id": resolved.profile.profile_id,
                "profile_version": resolved.profile.current_version,
                "secret_values_visible": False,
            }
        elif capability_name == "auth.session.refresh":
            async with db_pool.acquire() as conn:
                session_metadata = await session_store.load_for_refresh(
                    conn,
                    session_ref=capability_input["session_ref"],
                    owner_kind="hunt",
                    owner_id=hunt_id,
                    target=target,
                )
            principal_slot = session_metadata.principal_slot
            session_context_ref = _worker_hunt_profile_context(
                context,
                principal_slot,
                capability="auth.session.refresh",
                profile_id=session_metadata.profile_id,
            )
            conn = await credential_stack.enter_async_context(db_pool.acquire())
            authority = await validate_worker_credential_authority(
                conn,
                owner_kind="hunt",
                owner_id=str(hunt_id),
                target=target,
                approval_receipt_id=policy.approval_receipt_id,
                scope_receipt_id=target.scope_receipt_id,
                action_name="hunt.capability:auth.session.refresh",
            )
            resolved = await credential_stack.enter_async_context(
                WorkerCredentialResolver().resolve(
                    conn,
                    profile_id=session_metadata.profile_id,
                    target=target,
                    capability="auth.session.refresh",
                    authority=authority,
                )
            )
            if (
                resolved.profile.current_version != session_metadata.profile_version
                or resolved.profile.principal_slot != session_metadata.principal_slot
                or resolved.profile.auth_kind != session_metadata.auth_kind
            ):
                raise CredentialResolutionError(
                    "authentication session profile changed before refresh"
                )
            from hunt.service_binding import endpoint_target
            selected_base = session_metadata.service_origin or target_url
            target, endpoint_url = endpoint_target(
                target, resolved.interactive_http().endpoint_url, hunt_policy, base_url=selected_base,
            )
            credential = _worker_session_credential(
                resolved, session_context_ref, target=target,
            )
            from dataclasses import replace as replace_credential
            credential = replace_credential(credential, endpoint_url=endpoint_url)

            async def refresh_session_operation() -> dict[str, Any]:
                nonlocal private_session
                private_session = await establish_target_bound_http_session(
                    credential,
                    target=target,
                    session_ref=session_metadata.session_ref,
                )
                return private_session.execution_result()

            operation = refresh_session_operation
            adapter_type = AuthSessionExecutionAdapter
            redacted_execution = {
                "session_ref": session_metadata.session_ref,
                "as_principal": principal_slot,
                "profile_id": session_metadata.profile_id,
                "profile_version": session_metadata.profile_version,
                "secret_values_visible": False,
            }
        elif capability_name == "auth.session.revoke":
            async with db_pool.acquire() as conn:
                session_metadata = await session_store.load_for_refresh(
                    conn,
                    session_ref=capability_input["session_ref"],
                    owner_kind="hunt",
                    owner_id=hunt_id,
                    target=target,
                )

            async def revoke_observation() -> dict[str, Any]:
                return {
                    "ok": True,
                    "status": "success",
                    "observation": {
                        "kind": "credential_session_revocation",
                        "session_ref": session_metadata.session_ref,
                        "principal_slot": session_metadata.principal_slot,
                        "profile_id": session_metadata.profile_id,
                        "status": "revoked",
                        "secret_values_visible": False,
                    },
                    "budget_consumed": {},
                }

            operation = revoke_observation
            adapter_type = AuthSessionExecutionAdapter
            redacted_execution = {
                "session_ref": session_metadata.session_ref,
                "secret_values_visible": False,
            }
        elif capability_name == "authz.verify":
            target, routes, authz_base, selected_route_origins = _resolve_worker_authz_routes(
                target, capability_input, hunt_policy, target_url,
            )
            primary_ref = str(capability_input.get("primary_session_ref") or "")
            secondary_ref = str(capability_input.get("secondary_session_ref") or "")
            uses_managed_principals = bool(capability_input.get("primary_principal"))
            uses_captured_logins = bool(capability_input.get("primary_bindings"))
            captured_distinction = None
            if uses_captured_logins:
                # Two logins this Hunt made itself; refused unless they are provably two accounts.
                # A captured cookie goes only to the origin that set it, so every route is on one
                # origin, and that origin is the one each binding is resolved (and checked) for.
                if len(set(selected_route_origins)) != 1:
                    raise AuthSessionStoreError(
                        "authz.verify with captured logins compares routes of one origin; send one call per origin")
                from hunt.authz_captured import resolve_captured_principals
                primary_headers, secondary_headers, captured_distinction = await resolve_captured_principals(
                    pool=db_pool, run=run, hunt_id=hunt_id, context=context, target=target, policy=policy,
                    hunt_policy=hunt_policy, target_url=selected_route_origins[0],
                    values={**capability_input, "origin": selected_route_origins[0]},
                    stack=credential_stack, session_store=session_store)
                primary_profile_id, secondary_profile_id = "captured:primary", "captured:secondary"
            elif not uses_managed_principals and primary_ref == secondary_ref:
                raise AuthSessionStoreError(
                    "authorization proof requires two distinct session references"
                )
            async with db_pool.acquire() as authority_conn:
                authority = None if uses_captured_logins else await validate_worker_credential_authority(
                    authority_conn,
                    owner_kind="hunt",
                    owner_id=str(hunt_id),
                    target=target,
                    approval_receipt_id=policy.approval_receipt_id,
                    scope_receipt_id=target.scope_receipt_id,
                    action_name="hunt.capability:authz.verify",
                )
                if uses_captured_logins:
                    pass
                elif uses_managed_principals:
                    from hunt.authz_credentials import resolve_hunt_authz_principals
                    principals = await resolve_hunt_authz_principals(
                        authority_conn, context=context, target=target,
                        authority=authority, credential_stack=credential_stack,
                    )
                    primary_profile_id = principals.primary_profile_id
                    secondary_profile_id = principals.secondary_profile_id
                    primary_headers = principals.primary_headers
                    secondary_headers = principals.secondary_headers
                else:
                    worker_session = await session_store.load_for_worker(
                        authority_conn,
                        session_ref=primary_ref,
                        owner_kind="hunt",
                        owner_id=hunt_id,
                        target=target,
                        capability="authz.verify",
                        selected_origins=selected_route_origins,
                    )
                    secondary_worker_session = await session_store.load_for_worker(
                        authority_conn,
                        session_ref=secondary_ref,
                        owner_kind="hunt",
                        owner_id=hunt_id,
                        target=target,
                        capability="authz.verify",
                        selected_origins=selected_route_origins,
                    )
                    primary_profile_id = worker_session.metadata.profile_id
                    secondary_profile_id = secondary_worker_session.metadata.profile_id
                    if (
                        worker_session.metadata.principal_slot != "primary"
                        or secondary_worker_session.metadata.principal_slot != "secondary"
                    ):
                        raise AuthSessionStoreError(
                            "authorization proof requires primary and secondary sessions"
                        )
                    primary_headers = worker_session.headers()
                    secondary_headers = secondary_worker_session.headers()
            if primary_profile_id == secondary_profile_id:
                raise AuthSessionStoreError(
                    "authorization proof requires distinct primary and secondary profiles"
                )
            planted = None
            if capability_input.get("mode") == "planted_object":
                # The value and its creator come from the server's records of the create request.
                from hunt.authz_planted import PlantedObjectRefused, planted_source
                async with db_pool.acquire() as planted_conn:
                    try:
                        planted = await planted_source(planted_conn, hunt_id=hunt_id, values=capability_input)
                    except PlantedObjectRefused as exc:
                        raise AuthSessionStoreError(f"planted_object: {exc}") from None

            async def execute_authz() -> dict[str, Any]:
                from capabilities.authz_modes import verify_function_authorization
                if planted is not None:
                    from capabilities.authz_planted import verify_planted_object
                    return await verify_planted_object(
                        authz_base, routes, target=target, primary_headers=primary_headers,
                        secondary_headers=secondary_headers, creator=planted[0],
                        planted_field=str(capability_input.get("planted_field") or ""),
                        planted_value=planted[1], transaction_recorder=_record_call)
                if capability_input.get("mode") == "function":
                    allow_write_authz = bool(
                        capability_input.get("allow_state_changing") is True
                        and hunt_policy.get("allow_state_changing_http") is True
                    )
                    return await verify_function_authorization(
                        authz_base,
                        routes,
                        target=target,
                        primary_headers=primary_headers,
                        secondary_headers=secondary_headers,
                        transaction_recorder=_record_call,
                        allow_state_changing=allow_write_authz,
                        json_body=capability_input.get("json_body"),
                    )
                return await verify_target_bound_object_authorization(
                    authz_base,
                    routes,
                    target=target,
                    primary_headers=primary_headers,
                    secondary_headers=secondary_headers,
                    transaction_recorder=_record_call,
                    **({"selected_object": True} if capability_input.get("mode") == "selected_object" else {}),
                )

            operation = execute_authz
            adapter_type = AuthzVerificationExecutionAdapter
            redacted_execution = {
                "primary_session_ref": primary_ref,
                "secondary_session_ref": secondary_ref,
                "primary_profile_id": primary_profile_id,
                "secondary_profile_id": secondary_profile_id,
                "credential_source": ("captured_logins" if uses_captured_logins
                                      else "managed_principals" if uses_managed_principals else "sessions"),
                **({"principal_distinction": captured_distinction} if captured_distinction else {}),
                "routes": [redact_url(item) for item in routes],
                "route_inventory_digest": authz_route_inventory_digest(routes),
                "route_count": len(routes),
                "principal_contexts_distinct": True,
                "secret_values_visible": False,
            }
        elif capability_name in {"artifact.inspect", "javascript.analyze"}:
            public_input = dict(capability_input)
            artifact_headers, artifact_bound, principal_slot = {}, [], "anonymous"
            if capability_name == "artifact.inspect":
                from hunt.artifact_identity import resolve_artifact_identity
                artifact_headers, artifact_bound, principal_slot = await resolve_artifact_identity(
                    pool=db_pool, run=run, hunt_id=hunt_id, context=context, target=target, policy=policy,
                    hunt_policy=hunt_policy, target_url=target_url, values=capability_input,
                    stack=credential_stack, session_store=session_store)

            async def execute_artifact() -> dict[str, Any]:
                if capability_name == "javascript.analyze":
                    return await analyze_target_javascript(
                        target_url, public_input, target=target, transaction_recorder=_record_call)
                from runtime.archive_body_masking import active_withheld_values
                if artifact_bound and (collector := active_withheld_values()) is not None:
                    collector.bind_known(artifact_bound)  # every echo of a bound cookie is withheld
                return await inspect_target_artifact(
                    target_url, public_input, target=target, transaction_recorder=_record_call,
                    trusted_headers=artifact_headers, principal_slot=principal_slot)

            operation = execute_artifact
            adapter_type = ArtifactInspectionExecutionAdapter
            redacted_execution = {
                **({"origin": redact_url(str(public_input["origin"]))} if public_input.get("origin") else {}),
                "path": redact_url(str(public_input.get("path") or "")),
                "offset": int(public_input.get("offset") or 0),
                "max_bytes": int(public_input.get("max_bytes") or 0) or None,
                "search_term_count": len(public_input.get("search_terms") or []),
                "as_principal": principal_slot,
                **({"session_ref": str(public_input["session_ref"])} if public_input.get("session_ref") else {}),
                **({"request_bindings": public_input["request_bindings"]} if public_input.get("request_bindings") else {}),
                "credential_headers_injected": bool(artifact_headers),
                "secret_values_visible": False,
            }
        elif capability_name == "request.verify":
            from hunt.request_verification import RequestVerificationExecutionAdapter, prepare_operation
            operation, redacted_execution, principal_slot = await prepare_operation(
                pool=db_pool, run=run, hunt_id=hunt_id, action_id=action_id, context=context, target=target,
                policy=policy, hunt_policy=hunt_policy, target_url=target_url, values=capability_input,
                stack=credential_stack, session_store=session_store, recorder=_record_call,
                requested_budget=persisted.record.requested)
            adapter_type = RequestVerificationExecutionAdapter
        else:
            supplied_session_ref = capability_input.get("session_ref")
            requested_principal = str(
                capability_input.get("as_principal") or "anonymous"
            ).strip().lower()
            if supplied_session_ref and requested_principal not in {
                "", "anonymous", "anon", "none",
            }:
                raise CredentialReferenceError(
                    "http.request accepts either session_ref or as_principal, not both"
                )
            if supplied_session_ref:
                async with db_pool.acquire() as authority_conn:
                    await validate_worker_credential_authority(
                        authority_conn,
                        owner_kind="hunt",
                        owner_id=str(hunt_id),
                        target=target,
                        approval_receipt_id=policy.approval_receipt_id,
                        scope_receipt_id=target.scope_receipt_id,
                        action_name=f"hunt.capability:{capability_name}",
                    )
                    worker_session = await session_store.load_for_worker(
                        authority_conn,
                        session_ref=supplied_session_ref,
                        owner_kind="hunt",
                        owner_id=hunt_id,
                        target=target,
                        capability="http.request",
                        selected_origins=(urllib.parse.urlunsplit(
                            (*urllib.parse.urlsplit(capability_input.get("origin") or target_url)[:2], "", "", ""),
                        ),),
                    )
                trusted_headers = worker_session.headers()
                principal_slot = worker_session.metadata.principal_slot
            elif requested_principal not in {"", "anonymous", "anon", "none"}:
                principal_slot = requested_principal
                conn = await credential_stack.enter_async_context(db_pool.acquire())
                authority = await validate_worker_credential_authority(
                    conn,
                    owner_kind="hunt",
                    owner_id=str(hunt_id),
                    target=target,
                    approval_receipt_id=policy.approval_receipt_id,
                    scope_receipt_id=target.scope_receipt_id,
                    action_name=f"hunt.capability:{capability_name}",
                )
                from hunt.http_principal import resolve_http_principal
                trusted_headers, worker_session = await resolve_http_principal(
                    conn, context=context, target=target, authority=authority,
                    hunt_id=hunt_id, principal=principal_slot, stack=credential_stack,
                    session_store=session_store, origin=urllib.parse.urlunsplit(
                        (*urllib.parse.urlsplit(capability_input.get("origin") or target_url)[:2], "", "", "")),
                )
            public_input = dict(capability_input)
            public_input.pop("session_ref", None)
            public_input.pop("as_principal", None)

            if capability_name == "http.concurrent_batch":
                from capabilities.http_batch import execute_concurrent_http_batch, expand_concurrent_batch_requests

                async def execute_batch(cancelled_fn: Any = None) -> dict[str, Any]:
                    return await execute_concurrent_http_batch(
                        target_url,
                        public_input,
                        target=target,
                        policy=hunt_policy,
                        trusted_headers=trusted_headers,
                        principal_slot=principal_slot,
                        transaction_recorder=_record_call,
                        timeout_seconds=min(30, max(1, int(spec.default_timeout_ms / 1000))),
                        cancelled=cancelled_fn,
                    )

                from capabilities.inline import HttpConcurrentBatchExecutionAdapter
                operation = execute_batch
                adapter_type = HttpConcurrentBatchExecutionAdapter
                batch_count = len(expand_concurrent_batch_requests(public_input))
                redacted_execution = _redact_receipt_value({
                    "request_count": batch_count,
                    "synchronized": public_input.get("synchronized", True) is not False,
                    "as_principal": principal_slot,
                    "session_ref": str(supplied_session_ref or "") or None,
                    "credential_headers_injected": bool(trusted_headers),
                    "secret_values_visible": False,
                })
            else:
                from functools import partial
                from capabilities.http_workflow import prepare_http_operation
                operation, http_exchange, workflow_headers = await prepare_http_operation(
                    pool=db_pool, run=run, context=context, policy=hunt_policy, action_id=action_id,
                    target=target, target_url=target_url, inputs=public_input, trusted_headers=trusted_headers,
                    principal_slot=principal_slot, requested_budget=persisted.record.requested,
                    timeout_seconds=min(60, max(1, int(spec.default_timeout_ms / 1000))), recorder=_record_call,
                    revalidate=partial(_revalidate_hunt_action_authority, run=run, target=target,
                        target_url=target_url, policy=policy, capability_name=capability_name,
                        capability_input=capability_input),
                )
                adapter_type = HttpRequestExecutionAdapter
                redacted_execution = _redact_receipt_value({
                    **redact_http_request_body(public_input),
                    "as_principal": principal_slot,
                    "session_ref": str(supplied_session_ref or "") or None,
                    "credential_headers_injected": workflow_headers,
                    "secret_values_visible": False,
                })

        from runtime.hunt_http_exchange import known_values_seed, settle_private_results, withholding_operation
        operation, withheld_values = withholding_operation(capability_name, action_id, operation, known_values_seed(db_pool, hunt_id, target))
        adapter = adapter_type(
            specification=spec,
            operation=operation,
            requested_budget=persisted.record.requested,
            redacted_execution=redacted_execution,
        )
        started_at = persisted.record.started_at or datetime.now(timezone.utc)
        execution_started = True
        execution = await _dispatch_registered_hunt_adapter(
            hunt_id=str(hunt_id),
            action_id=str(action_id),
            specification=spec,
            target=target,
            capability_input=capability_input,
            requested_budget=persisted.record.requested,
            adapter=adapter,
            reservation_id=reservation_id,
            action_digest=queued_action_digest,
            heartbeat=heartbeat_reservation,
            cancelled=lambda: bool(redis_client.exists(cancel_key)),
            traffic_attribution=(_worker_json_object(run.get("policy_json")).get("traffic_attribution") is not False),
        )
        status = execution.status
        observations = [dict(item) for item in execution.observations]
        from hunt.saved_logins import suggest_sign_in
        observations = await suggest_sign_in(db_pool, run, observations, capability_input.get("path")) if capability_name == "http.request" else observations
        parser_errors = [str(item) for item in execution.errors]
        partial = execution.partial
        timed_out = execution.timed_out
        actual = dict(execution.actual_budget)
        error = (
            parser_errors[0]
            if parser_errors and status in {"failed", "blocked", "cancelled"}
            else None
        )
        finished_at = datetime.now(timezone.utc)
        action_status = (
            "completed" if status == "success"
            else "partial" if status == "partial"
            else "cancelled" if status == "cancelled"
            else "failed"
        )
        receipt_id = uuid.uuid4()
        receipt_result = {
            "ok": status == "success",
            "error": error,
            "timed_out": timed_out,
            "receipt_observations": observations[:5_000],
        }
        settled_session = None
        async with db_pool.acquire() as conn:
            # Outside the settlement transaction: an archive failure must not poison the
            # transaction that reconciles the action's budget.
            await http_archive.archive_hunt_capture(conn, archived_calls, hunt_id, run["id"], RESULTS_DIR)
            async with conn.transaction():
                locked = await conn.fetchrow(
                    "SELECT * FROM hunt_runs WHERE id=$1 FOR UPDATE", hunt_id,
                )
                if not locked:
                    raise ReservationStoreError(
                        "HTTP Hunt disappeared during settlement"
                    )
                latest = await reservation_store.load(
                    conn, reservation_id, for_update=True,
                )
                if (
                    latest is None
                    or persisted is None
                    or latest.record.state_digest != persisted.record.state_digest
                    or latest.record.status != "running"
                    or latest.record.worker_id != worker_id
                ):
                    raise ReservationConflict(
                        "HTTP reservation changed before settlement"
                    )
                current_used = _worker_json_object(locked["budget_used_json"])
                current_ledger = {
                    key: int(current_used.get(key) or 0)
                    for key in _worker_hunt_ledger_limits(
                        _worker_json_object(locked["budget_json"])
                    )
                }
                await settle_device_traffic(conn, locked, latest.record.requested, actual, status=action_status)
                await settle_private_results(conn, run=locked, status=status, exchange=http_exchange, withheld=withheld_values, action_id=action_id, target=target, observations=observations, receipt_result=receipt_result)
                terminal, capability_receipt = terminalize_hunt_capability(
                    latest.record,
                    action_digest=queued_action_digest,
                    capability_name=capability_name,
                    adapter_name=spec.adapter,
                    adapter_version=spec.adapter_version,
                    parser_version=execution.parser_version,
                    target_id=target.target_id,
                    target_kind=target.target_kind,
                    capability_input=execution.redacted_execution,
                    action_status=action_status,
                    actual_budget=actual,
                    worker_id=worker_id,
                    started_at=started_at.isoformat(),
                    finished_at=finished_at.isoformat(),
                    receipt_id=str(receipt_id),
                    scope_receipt_id=target.scope_receipt_id,
                    approval_receipt_id=policy.approval_receipt_id,
                    result=receipt_result,
                )
                reconciled = terminal.reconcile_consumed(current_ledger)
                if status == "success" and capability_name == "auth.session.establish":
                    if private_session is None or session_context_ref is None:
                        raise AuthSessionStoreError(
                            "successful session action has no worker-private state"
                        )
                    settled_session = await session_store.create(
                        conn,
                        owner_kind="hunt",
                        owner_id=hunt_id,
                        target=target,
                        profile_id=private_session.profile_id,
                        profile_version=private_session.profile_version,
                        principal_slot=private_session.lane,
                        principal_label=private_session.principal,
                        auth_kind=private_session.auth_kind,
                        compatible_capabilities=private_session.compatible_capabilities,
                        headers=private_session.headers(),
                        established_at=private_session.established_at,
                        expires_at=private_session.expires_at,
                        refresh_after=private_session.refresh_after,
                        evidence_receipt_digest=private_session.evidence_receipt_digest,
                        source_action_id=action_id,
                        session_ref=private_session.session_ref,
                        service_origin=urllib.parse.urlunsplit((*urllib.parse.urlsplit(endpoint_url)[:2], "", "", "")),
                    )
                elif status == "success" and capability_name == "auth.session.refresh":
                    if private_session is None or session_metadata is None:
                        raise AuthSessionStoreError(
                            "successful refresh has no worker-private state"
                        )
                    settled_session = await session_store.refresh(
                        conn,
                        session_ref=session_metadata.session_ref,
                        owner_kind="hunt",
                        owner_id=hunt_id,
                        target=target,
                        expected_profile_version=session_metadata.profile_version,
                        headers=private_session.headers(),
                        established_at=private_session.established_at,
                        expires_at=private_session.expires_at,
                        refresh_after=private_session.refresh_after,
                        evidence_receipt_digest=private_session.evidence_receipt_digest,
                        source_action_id=action_id,
                    )
                elif status == "success" and capability_name == "auth.session.revoke":
                    settled_session = await session_store.revoke(
                        conn,
                        session_ref=session_metadata.session_ref,
                        owner_kind="hunt",
                        owner_id=hunt_id,
                        target=target,
                        reason="hunt_capability_revoked",
                    )
                receipt_prepared = SimpleNamespace(
                    capability_name=capability_name,
                    adapter_name=spec.adapter,
                    adapter_version=spec.adapter_version,
                    redacted_execution=execution.redacted_execution,
                )
                await _record_hunt_network_tool_receipt(
                    conn,
                    receipt_id=receipt_id,
                    hunt_id=hunt_id,
                    action_id=action_id,
                    reservation_id=reservation_id,
                    action_digest=queued_action_digest,
                    target=target,
                    policy=policy,
                    prepared=receipt_prepared,
                    status=status,
                    partial=partial,
                    timed_out=timed_out,
                    parser_errors=parser_errors,
                    record_count=len(observations),
                    reserved=latest.record.requested,
                    actual=actual,
                    used_after=reconciled,
                    started_at=started_at,
                    finished_at=finished_at,
                )
                if settled_session is not None and capability_name in {
                    "auth.session.establish", "auth.session.refresh",
                }:
                    await session_store.bind_evidence_receipt(
                        conn,
                        session_ref=settled_session.session_ref,
                        receipt_id=receipt_id,
                        evidence_receipt_digest=(
                            settled_session.evidence_receipt_digest
                        ),
                    )
                verified_finding_ids = await materialize_verified_hunt_findings(
                    conn, hunt_id, action_id, uuid.UUID(target.target_id), target_url,
                    capability_name, receipt_id, capability_input, observations,
                    target_kind=target.target_kind, capability_receipt=capability_receipt,
                    allowed_origins=target.allowed_origins,
                )
                persisted = await reservation_store.persist_terminal(
                    conn,
                    previous=latest,
                    terminal=terminal,
                    ledger_after_settlement=reconciled,
                    receipt=capability_receipt,
                )
                current_used.update(reconciled)
                await conn.execute(
                    "UPDATE hunt_runs SET budget_used_json=$2, updated_at=NOW() WHERE id=$1",
                    hunt_id,
                    json.dumps(current_used),
                )
                action_result = {
                    "verified_finding_ids": verified_finding_ids,
                    "status": status,
                    "ok": status == "success",
                    "error": error,
                    "partial": partial,
                    "timed_out": timed_out,
                    "record_count": len(observations),
                    "parser_errors": parser_errors[:20],
                    "budget_consumed": dict(terminal.actual),
                    "budget_accounting": worker_hunt_budget_accounting(
                        latest.record.requested,
                        terminal.actual,
                        reconciled,
                        reservation_id=reservation_id,
                        settlement_status="succeeded",
                    ),
                    "budget_reservation_id": reservation_id,
                    "budget_reservation_state": terminal.status,
                    "receipt_id": str(receipt_id),
                    "captures": http_exchange.public_result() if http_exchange else [],
                    "session": (
                        settled_session.public_dict()
                        if settled_session is not None else None
                    ),
                }
                updated = await conn.execute(
                    """UPDATE hunt_actions
                       SET status=$2, result_summary=$3, receipt_id=$4,
                           completed_at=NOW()
                       WHERE id=$1 AND hunt_run_id=$5 AND status='running'""",
                    action_id,
                    action_status,
                    json.dumps(action_result),
                    receipt_id,
                    hunt_id,
                )
                if not str(updated).endswith(" 1"):
                    raise ReservationConflict(
                        "HTTP action changed before settlement"
                    )
        result = {
            "verified_finding_ids": verified_finding_ids,
            "job_id": job_id,
            "status": status,
            "ok": status == "success",
            "error": error,
            "started_at": started_at.isoformat(),
            "finished_at": finished_at.isoformat(),
            "partial": partial,
            "timed_out": timed_out,
            "typed_output": {
                "parser": execution.parser_version,
                "parser_status": (
                    "partial" if partial
                    else "parsed" if status == "success" else "failed"
                ),
                "records": observations[:5_000],
                "record_count": len(observations),
                "errors": parser_errors[:20],
            },
            "budget_consumed": dict(terminal.actual),
            "used_after_reconciliation": dict(reconciled),
            "execution": dict(execution.redacted_execution),
            "reservation_id": reservation_id,
            "budget_reservation_id": reservation_id,
            "budget_reservation_state": terminal.status,
            "receipt_id": str(receipt_id),
            "receipt": capability_receipt.public_dict(),
            "captures": http_exchange.public_result() if http_exchange else [],
            "session": (
                settled_session.public_dict()
                if settled_session is not None else None
            ),
            "durable_budget_settled": True,
            "network_binding": "runtime_target_binding",
        }
    except asyncio.CancelledError:
        raise
    except HuntDispatchRejected as exc:  # refused before traffic: release the hold now (D39)
        result = await settle_rejected_dispatch(db_pool, job_data, exc, job_id=job_id)
    except (
        AuthSessionStoreError,
        CapabilityInputError,
        CredentialReferenceError,
        CredentialResolutionError,
        ReservationConflict,
        ReservationStoreError,
        KeyError,
        TypeError,
        ValueError,
    ) as exc:
        result = {
            "job_id": job_id,
            "status": "failed",
            "error": f"contract:{str(exc)[:240]}",
            "durable_budget_settled": False,
        }
    except Exception as exc:  # noqa: BLE001 - leave leased work to the sweeper
        result = {
            "job_id": job_id,
            "status": "failed",
            "error": f"worker_fault:{type(exc).__name__}",
            "durable_budget_settled": False,
        }
    finally:
        if worker_session is not None:
            worker_session.close()
        if secondary_worker_session is not None:
            secondary_worker_session.close()
        for header_set_name in ("primary_headers", "secondary_headers"):
            header_set = locals().get(header_set_name)
            if isinstance(header_set, dict):
                for name in list(header_set):
                    header_set[name] = ""
                header_set.clear()
        for name in list(trusted_headers if "trusted_headers" in locals() else {}):
            trusted_headers[name] = ""
        if "trusted_headers" in locals():
            trusted_headers.clear()
        if private_session is not None and hasattr(private_session, "close"):
            private_session.close()
        try:
            await credential_stack.aclose()
        except Exception:  # noqa: BLE001 - cleanup must not hide a durable result
            pass
        if persisted is not None and result.get("status") == "failed" and publish_result:
            from hunt.worker_failure import settle_worker_failure
            try:
                result = await settle_worker_failure(db_pool, reservation_store, persisted,
                    result=result, target=target, policy=policy, spec=spec,
                    execution_started=execution_started)
            except Exception as exc:
                print(f"[hunt] failure settlement failed: {type(exc).__name__}", flush=True)
        if job_id and publish_result:
            redis_client.set(
                result_key,
                json.dumps(result, default=str, separators=(",", ":")),
                ex=_AGENT_TOOL_RESULT_TTL_SECONDS,
            )
            redis_client.hset(
                f"job:{job_id}",
                mapping={
                    "status": str(result.get("status") or "failed"),
                    "current_phase": "canonical_http_capability_complete",
                    "error": str(result.get("error") or ""),
                },
            )
            redis_client.expire(
                f"job:{job_id}", _AGENT_TOOL_RESULT_TTL_SECONDS,
            )
            redis_client.delete(cancel_key)


async def process_job(job_data: dict):
    """Route job to appropriate handler."""
    if job_data.get("type") == asm_inventory.EXPLOIT_BATCH_JOB_TYPE:
        outer_payload = dict(job_data)
        canonical_payload = outer_payload.get("scan_job")
        if not isinstance(canonical_payload, Mapping):
            await _fail_execution_scope(
                outer_payload,
                "ASM endpoint batch has no canonical scan-job/v2 authority",
            )
            print(
                "[asm] refused endpoint batch without canonical Scan authority",
                flush=True,
            )
            return
        try:
            materialized = await _materialize_scan_job_v2(canonical_payload)
            if str(outer_payload.get("job_id") or "") != str(materialized["job_id"]):
                raise CanonicalScanJobMaterializationError(
                    "ASM endpoint batch job identity differs from scan-job/v2"
                )
            if str(outer_payload.get("scan_id") or "") != str(materialized["scan_id"]):
                raise CanonicalScanJobMaterializationError(
                    "ASM endpoint batch scan identity differs from scan-job/v2"
                )
            guard = materialized.get("options", {}).get("runtime_scope_guard")
            durable_target_id = str(
                guard.get("target_id") if isinstance(guard, Mapping) else ""
            )
            if str(outer_payload.get("target_id") or "") != durable_target_id:
                raise CanonicalScanJobMaterializationError(
                    "ASM endpoint batch target identity differs from scan-job/v2"
                )
            if str(outer_payload.get("campaign_id") or "") != str(
                materialized.get("campaign_id") or ""
            ):
                raise CanonicalScanJobMaterializationError(
                    "ASM endpoint batch campaign identity differs from durable Scan state"
                )
            claimed_ids = outer_payload.get("claimed_endpoint_ids")
            if not isinstance(claimed_ids, list) or len(claimed_ids) > 1000:
                raise CanonicalScanJobMaterializationError(
                    "ASM endpoint batch has an invalid claimed endpoint list"
                )
            claimed_ids = [str(uuid.UUID(str(item))) for item in claimed_ids]
        except (CanonicalScanJobMaterializationError, ValueError) as exc:
            await _fail_execution_scope(outer_payload, str(exc))
            print(f"[asm] refused endpoint batch: {exc}", flush=True)
            return
        job_data = {
            **materialized,
            "type": asm_inventory.EXPLOIT_BATCH_JOB_TYPE,
            "target_id": durable_target_id,
            "batch_size": outer_payload.get("batch_size"),
            "stale_days": outer_payload.get("stale_days"),
            "exploit_depth": outer_payload.get("exploit_depth"),
            "check_family": outer_payload.get("check_family"),
            "endpoint_filter": outer_payload.get("endpoint_filter"),
            "domain_rate_reserved": outer_payload.get("domain_rate_reserved"),
            "domain_rate_hold_id": outer_payload.get("domain_rate_hold_id"),
            "claimed_endpoint_ids": claimed_ids,
            "triggered_by": outer_payload.get("triggered_by"),
            _RESEARCH_DISPATCH_CORRELATION_KEY: outer_payload.get(
                _RESEARCH_DISPATCH_CORRELATION_KEY
            ),
            "_canonical_asm_queue_payload": outer_payload,
        }
    if job_data.get("schema_version") == SCAN_JOB_SCHEMA:
        canonical_payload = dict(job_data)
        try:
            job_data = await _materialize_scan_job_v2(canonical_payload)
        except CanonicalScanJobMaterializationError as exc:
            await _fail_execution_scope(canonical_payload, str(exc))
            print(f"[scan-job/v2] refused queued work: {exc}", flush=True)
            return
    if str(os.environ.get("SHAKERSCAN_NODE_ID") or "").strip():
        try:
            if not await _revalidate_job_execution_scope(job_data):
                print("[scope] terminal or parent-cancelled queued work skipped", flush=True)
                return
        except ExecutionScopeError as exc:
            await _fail_execution_scope(job_data, str(exc))
            print(f"[scope] refused queued work: {exc}", flush=True)
            return
    if not await _fleet_node_accepts_work():
        source_queue = str(
            job_data.get("_base_queue_name")
            or (RETEST_QUEUE_NAME if job_data.get('type') == 'finding_retest' else QUEUE_NAME)
        )
        enqueue_job(get_redis(), source_queue, _safe_requeue_payload(job_data))
        print("[fleet] node is draining or unavailable; requeued leased work", flush=True)
        await asyncio.sleep(1)
        return
    placement = placement_from_payload(job_data)
    if placement and not worker_matches_placement(_worker_placement_labels(), placement):
        source_queue = str(
            job_data.get("_base_queue_name")
            or (RETEST_QUEUE_NAME if job_data.get('type') == 'finding_retest' else QUEUE_NAME)
        )
        enqueue_job(get_redis(), source_queue, _safe_requeue_payload(job_data))
        print(
            f"[fleet] placement changed after lease; requeued for {placement}",
            flush=True,
        )
        await asyncio.sleep(1)
        return
    # Fail-closed: refuse to run a scan on a build-stale worker (see helper).
    if await _refuse_stale_job_if_needed(job_data):
        return
    job_type = job_data.get('type', 'scan')
    try:
        if not job_data.get("_broker_result_id") and job_type != 'scan':
            await _attribute_job_execution(job_data)
        elif not job_data.get("_broker_result_id"):
            # Standalone Scan attribution must happen only after its durable
            # pending/queued claim succeeds. A reclaimed duplicate must not
            # overwrite the worker that owned the original execution.
            job_data = dict(job_data)
            job_data["_deferred_execution_attribution"] = True
    except RuntimeError as exc:
        # A node can be revoked between lease and dispatch. Preserve the user's
        # work while the control-plane reconciler removes that peer.
        source_queue = str(
            job_data.get("_base_queue_name")
            or (RETEST_QUEUE_NAME if job_data.get('type') == 'finding_retest' else QUEUE_NAME)
        )
        enqueue_job(get_redis(), source_queue, _safe_requeue_payload(job_data))
        print(f"[fleet] refused job on this node and requeued it: {exc}", flush=True)
        await asyncio.sleep(2)
        return
    try:
        # Holds taken on a root domain's hourly test ledger are settled however the job ends.
        with domain_rate.settlement_scope(get_redis):
            if job_type == 'discovery':
                await process_discovery_job(job_data)
            elif job_type == 'agent_scanner_tool':
                await process_agent_scanner_tool_job(job_data)
            elif job_type == 'authentication_validation':
                from authenticated_assurance.worker import process_validation_job
                await process_validation_job(job_data, pool=db_pool, worker_id=_worker_runtime_identity(), build_fingerprint=_worker_build_fingerprint())
            elif job_type == 'canonical_scanner_capability':
                await process_canonical_scanner_capability_job(job_data)
            elif job_type == 'request_collection_replay':
                await process_request_collection_replay_job(job_data)
            elif job_type == 'canonical_browser_capability':
                await process_canonical_browser_capability_job(job_data)
            elif job_type == 'canonical_http_capability':
                await process_canonical_http_capability_job(job_data)
            elif job_type == 'canonical_network_capability':
                await process_canonical_network_capability_job(job_data)
            elif job_type == 'finding_retest':
                await process_finding_retest_job(job_data)
            elif job_type == parallel_scan.PLAN_JOB_TYPE:
                await process_scan_plan_job(job_data)
            elif job_type == parallel_scan.SHARD_JOB_TYPE:
                await process_scan_shard_job(job_data)
            elif job_type == parallel_scan.MERGE_JOB_TYPE:
                await _dispatch_parallel_merge(job_data)
            elif job_type == asm_inventory.EXPLOIT_BATCH_JOB_TYPE:
                await process_exploit_batch_job(job_data)
            else:
                await process_scan_job(job_data)
    except ExecutionScopeError as exc:
        # Deterministic authority/compiler failures cannot succeed on another
        # delivery. Terminalize them once with the actionable reason instead of
        # retrying the same immutable job until the queue hides the root cause.
        await _fail_execution_scope(
            job_data,
            str(exc),
            phase="execution_contract_failed",
        )
        print(f"[execution-contract] refused queued work: {exc}", flush=True)
        return
    await _finish_broker_result_ingest(job_data)


def _mark_worker_processing_lease(
    r,
    job_data: dict[str, Any],
    source_queue: str,
    lease: QueueLease | None = None,
) -> None:
    """Stamp a short-lived proof that this worker leased the job from Redis.

    The Stream message remains pending before the durable DB row is claimed.
    The API orphan reconciler accepts this lease timestamp only for a brief grace
    window, so a worker crash cannot leave a stale ``status=queued`` hash looking
    like durable work for the hash's full one-day TTL.
    """
    job_id = str(job_data.get("job_id") or "").strip()
    if not job_id:
        return
    is_retest = source_queue == RETEST_QUEUE_NAME or job_data.get("type") == "finding_retest"
    key = f"retest_job:{job_id}" if is_retest else f"job:{job_id}"
    mapping = {
        "processing_lease_at": utc_now_iso(),
        "processing_queue": source_queue,
    }
    if lease is not None:
        mapping.update({
            "queue_message_id": lease.message_id or "legacy-list",
            "queue_delivery_attempts": str(lease.delivery_attempts),
            "queue_reclaimed": "true" if lease.reclaimed else "false",
            "queue_consumer": _worker_runtime_identity(),
        })
    r.hset(key, mapping=mapping)
    r.expire(key, 86400)


async def _fail_exhausted_queue_delivery(job_data: dict[str, Any], attempts: int) -> None:
    if job_data.get("type") == parallel_scan.MERGE_JOB_TYPE:
        # A merge carries a parent id rather than a scan id. Without settling
        # that row, every sweep would recreate the exhausted delivery.
        parent_id = uuid.UUID(str(job_data["parent_scan_id"]))
        async with db_pool.acquire() as conn, conn.transaction():
            if not await conn.fetchval("SELECT pg_try_advisory_xact_lock(hashtextextended($1, 0))",
                                       f"parallel-merge:{parent_id}"):
                raise RuntimeError("Parallel parent aggregation is still in progress")
            row = await conn.fetchrow("""
                UPDATE scans SET status='failed', progress=100, completed_at=NOW(),
                    current_phase='queue_delivery_failed', error_message=$2
                WHERE id=$1 AND scan_role='parent' AND status='running'
                RETURNING job_id
            """, parent_id, f"Result aggregation exhausted after {attempts} deliveries")
        if row:
            key = f"job:{row['job_id'] or parent_id}"
            get_redis().hset(key, mapping={"status": "failed", "progress": "100",
                                         "current_phase": "queue_delivery_failed"})
            get_redis().expire(key, 86400)
        return
    job_id = str(job_data.get("job_id") or "unknown")
    message = f"Queue delivery exhausted after {attempts} attempts"
    try:
        last_error = _redis_scalar_text(
            get_redis().hget(f"job:{job_id}", "last_delivery_error")
        ).strip()
    except Exception:
        last_error = ""
    if last_error:
        message = f"{message}. Last error: {last_error[:500]}"
    scan_id = str(job_data.get("scan_id") or "").strip()
    verification_id = str(job_data.get("verification_id") or "").strip()
    async with db_pool.acquire() as conn:
        if scan_id:
            try:
                await conn.execute(
                    """
                    UPDATE scans
                    SET status='failed', progress=100, current_phase='queue_delivery_failed',
                        error_message=$2, completed_at=NOW()
                    WHERE id=$1 AND status NOT IN ('completed','failed','cancelled')
                    """,
                    uuid.UUID(scan_id),
                    message,
                )
            except ValueError:
                pass
        if verification_id:
            try:
                await conn.execute(
                    """
                    UPDATE finding_verifications
                    SET status='failed', result_status='error', verdict='error',
                        error_message=$2, completed_at=NOW(), retryable=false,
                        attempts_exhausted=true
                    WHERE id=$1 AND status IN ('queued','running')
                    """,
                    uuid.UUID(verification_id),
                    message,
                )
            except ValueError:
                pass
    key = f"retest_job:{job_id}" if job_data.get("type") == "finding_retest" else f"job:{job_id}"
    redis_client = get_redis()
    redis_client.hset(key, mapping={
        "status": "failed",
        "current_phase": "queue_delivery_failed",
        "error": message,
        "delivery_attempts": str(attempts),
    })
    redis_client.expire(key, 86400)
    _release_parallel_shard_slot(
        redis_client,
        str(job_data.get("parent_scan_id") or "") or None,
        job_id,
    )


async def _guard_queue_lease(
    redis_client: Any,
    lease: QueueLease,
    consumer_name: str,
    work_task: asyncio.Task,
    lost: asyncio.Event,
) -> None:
    """Keep Stream ownership alive and stop execution if fencing authority is lost."""
    if lease.legacy:
        return
    loop = asyncio.get_running_loop()
    failures = 0
    while not work_task.done():
        await asyncio.sleep(QUEUE_LEASE_HEARTBEAT_SECONDS)
        if work_task.done():
            return
        try:
            owned = await loop.run_in_executor(
                None,
                lambda: heartbeat_lease(redis_client, lease, consumer_name),
            )
            if not owned:
                print(
                    f"[queue] lease {lease.message_id} is no longer owned; cancelling stale execution",
                    flush=True,
                )
                lost.set()
                work_task.cancel()
                return
            failures = 0
        except Exception as exc:
            failures += 1
            print(
                f"[queue] lease heartbeat failed ({failures}/{QUEUE_LEASE_HEARTBEAT_FAILURE_LIMIT}): {exc}",
                flush=True,
            )
            if failures >= QUEUE_LEASE_HEARTBEAT_FAILURE_LIMIT:
                print("[queue] fencing authority unavailable; cancelling execution fail-closed", flush=True)
                lost.set()
                work_task.cancel()
                return


# Queue jobs whose result the API waits for (hunt/interaction_router.py): it counts the call's own
# time from when the work starts, not from enqueue, so a call that waited for a slot keeps it.
_API_AWAITED_JOB_TYPES = frozenset({
    "canonical_scanner_capability", "canonical_browser_capability",
    "canonical_network_capability", "canonical_http_capability",
})


def _mark_work_started(redis_client: Any, job_data: dict[str, Any]) -> None:
    """Stamp when a leased Hunt capability job's work starts, after any wait for a long slot.

    Scheduling metadata only: the job's durable reservation still decides whether it may run."""
    job_id = str(job_data.get("job_id") or "").strip()
    if redis_client is None or not job_id or job_data.get("type") not in _API_AWAITED_JOB_TYPES:
        return
    try:
        redis_client.hset(f"job:{job_id}", mapping={"work_started_at": utc_now_iso()})
    except Exception as exc:
        print(f"[worker] work start metadata error: {type(exc).__name__}", flush=True)


def _record_origin_pace(redis_client: Any, job: dict[str, Any], pace: Any) -> None:
    """Write the job's wait for its target-origin pace beside its other timings."""
    if redis_client is None or not pace.requests:
        return
    try:
        redis_client.hset(f"job:{job.get('job_id')}", mapping={
            "origin_pace_wait_ms": str(int(pace.waited_seconds * 1000)),
            "origin_pace_requests": str(pace.requests),
            "origin_pace_rate": str(pace.rate),
        })
    except Exception:  # noqa: BLE001 - timings never fail a job
        pass


def _leased_work(job_data: dict[str, Any], redis_client: Any = None) -> Any:
    """The work one leased job runs. On the agent-tool worker a long action first takes one of
    the long slots, so a short call never waits behind long actions; it waits inside the leased
    execution, under the lease's heartbeat (hunt/agent_job_concurrency.py)."""
    async def work(job: dict[str, Any]) -> Any:
        _mark_work_started(redis_client, job)
        if not job.get("hunt_id"):
            return await process_job(job)
        # Hunt work shares one request rate per target origin with every other sender there.
        from hunt.budget_pace import wire_requests_per_second
        from runtime import origin_pace
        with origin_pace.activate(redis_client, wire_requests_per_second()) as pace:
            try:
                return await process_job(job)
            finally:
                _record_origin_pace(redis_client, job, pace)

    if AGENT_TOOL_ONLY_WORKER:
        from hunt.agent_job_concurrency import in_lane
        return in_lane(job_data, work)
    return work(job_data)


async def _run_job_under_lease(redis_client: Any, lease: QueueLease, job_data: dict[str, Any]) -> None:
    consumer_name = _worker_runtime_identity()
    if lease.delivery_attempts > QUEUE_MAX_DELIVERY_ATTEMPTS:
        await _fail_exhausted_queue_delivery(job_data, lease.delivery_attempts)
        if not lease.legacy:
            loop = asyncio.get_running_loop()
            await loop.run_in_executor(None, lambda: acknowledge_lease(redis_client, lease))
        return

    marker: Path | None = None
    try:
        marker = _fleet_busy_marker(job_data)
        if lease.legacy:
            await _leased_work(job_data, redis_client)
            return

        token = _reclaimed_delivery.set(lease.reclaimed)
        try:
            work_task = asyncio.create_task(_leased_work(job_data, redis_client))
        finally:
            _reclaimed_delivery.reset(token)
        lost = asyncio.Event()
        guard_task = asyncio.create_task(_guard_queue_lease(redis_client, lease, consumer_name, work_task, lost))
        try:
            try:
                await work_task
            except asyncio.CancelledError:
                # Losing one delivery must not shut down the worker loop.
                if not lost.is_set() or asyncio.current_task().cancelling():
                    raise
            if lost.is_set():
                return
            loop = asyncio.get_running_loop()
            acknowledged = await loop.run_in_executor(
                None,
                lambda: acknowledge_lease(redis_client, lease),
            )
            if not acknowledged:
                raise RuntimeError(f"completed queue message {lease.message_id} was not acknowledged")
        except Exception as exc:
            try:
                detail = " ".join(str(exc).split())[:500]
                redis_client.hset(
                    f"job:{str(job_data.get('job_id') or 'unknown')}",
                    mapping={
                        "last_delivery_error": detail,
                        "last_delivery_error_type": type(exc).__name__,
                        "last_delivery_attempt": str(lease.delivery_attempts),
                    },
                )
            except Exception:
                pass
            raise
        finally:
            guard_task.cancel()
            await asyncio.gather(guard_task, return_exceptions=True)
    finally:
        _clear_fleet_busy_marker(marker)


DISCOVERED_SECRET_SWEEP_INTERVAL_SECONDS = 3_600


DISCOVERED_SECRET_DERIVE_BATCHES = 5


async def sweep_discovered_secrets() -> dict[str, int]:
    """Run the bounded discovered-secret maintenance in its owning domain."""
    from hunt.discovered_secrets import sweep_metadata
    return await sweep_metadata(db_pool, batches=DISCOVERED_SECRET_DERIVE_BATCHES)


async def sweep_stale_budget_reservations() -> dict[str, int]:
    """Recover expired durable holds without allowing uncertain traffic refunds.

    Runs as its own task (``loop_leader.run_led_loop``), on the one worker that leads it, whatever
    job that worker is executing; the other workers skip the tick."""
    async with db_pool.acquire() as conn:
        async with conn.transaction():
            events = await recover_stale_reservations(
                conn,
                now=datetime.now(timezone.utc),
                limit=BUDGET_RESERVATION_SWEEP_BATCH_SIZE,
            )
    repaired_scan_actions = await repair_settled_reservation_actions(db_pool, get_redis())
    summary = {
        "recovered": len(events),
        "released": sum(event.terminal_status == "released" for event in events),
        "failed_uncertain": sum(event.execution_uncertain for event in events),
        "scan_actions_repaired": repaired_scan_actions,
    }
    if events or repaired_scan_actions:
        print(
            "[watchdog] stale budget reservations recovered: "
            f"released={summary['released']}, "
            f"failed_uncertain={summary['failed_uncertain']}, "
            f"scan_actions_repaired={summary['scan_actions_repaired']}",
            flush=True,
        )
    return summary


async def async_main():
    """Async main worker loop - uses single event loop for database pool."""
    print("Initializing worker...", flush=True)

    # Initialize database pool (bound to this event loop)
    await init_db()

    r = get_redis()
    device_queue_enabled = str(os.environ.get("DEVICE_SCAN_WORKER_ENABLED", "false")).strip().lower() in {"1", "true", "yes", "on"}
    base_queue_keys = base_worker_queue_keys(
        device_only=DEVICE_ONLY_WORKER,
        agent_tool_only=AGENT_TOOL_ONLY_WORKER,
        device_queue_enabled=device_queue_enabled,
        scan_queue=QUEUE_NAME,
        retest_queue=RETEST_QUEUE_NAME,
        broker_queue=BROKER_INGEST_QUEUE_NAME,
        device_queue=DEVICE_QUEUE_NAME,
        agent_tool_queue=AGENT_TOOL_QUEUE_NAME,
    )
    from hunt.ssh_worker_lifecycle import start_ssh_sessions
    from hunt import agent_job_concurrency
    ssh_task = start_ssh_sessions(r, db_pool, _worker_runtime_identity(),
        base_queue_keys, AGENT_TOOL_QUEUE_NAME, AGENT_TOOL_ONLY_WORKER)
    queue_keys = list(base_queue_keys)
    print(
        f"Worker started, listening on queues: {', '.join(queue_keys)} "
        f"(retest max parallel: {RETEST_MAX_PARALLEL})",
        flush=True,
    )

    loop = asyncio.get_event_loop()
    build_report_task = asyncio.create_task(worker_queue_policy_module.heartbeat_worker_build_report(
        report_worker_build_fingerprint, interval_seconds=WORKER_BUILD_REPORT_INTERVAL_SECONDS,
    ))
    # Advisory locks keep a connection checked out. Use a separate, lazy
    # one-slot pool so a leader keeps all action connections available.
    leadership_pool = await asyncpg.create_pool(
        DATABASE_URL, min_size=0, max_size=1,
        max_inactive_connection_lifetime=15,
        **statement_timeout_pool_options(_int_env("DB_STATEMENT_TIMEOUT_MS", 60000)),
    )
    reservation_sweep_task = asyncio.create_task(loop_leader.run_led_loop(
        leadership_pool, "sweep_stale_budget_reservations", sweep_stale_budget_reservations,
        interval=BUDGET_RESERVATION_SWEEP_INTERVAL_SECONDS, timeout=BUDGET_RESERVATION_SWEEP_TICK_TIMEOUT,
    )) if BUDGET_RESERVATION_SWEEP_INTERVAL_SECONDS > 0 else None

    async def _run_stale_retest_sweep() -> None:
        await reap_stale_retests()
        await requeue_circuit_recovered_retests()

    retest_sweep_task = asyncio.create_task(loop_leader.run_led_loop(
        leadership_pool, "reap_stale_retests", _run_stale_retest_sweep,
        interval=RETEST_STALE_CHECK_INTERVAL_SECONDS,
        timeout=max(30.0, float(RETEST_STALE_CHECK_INTERVAL_SECONDS)),
    )) if RETEST_STALE_CHECK_INTERVAL_SECONDS > 0 else None
    secret_sweep_task = asyncio.create_task(loop_leader.run_led_loop(
        leadership_pool, "sweep_discovered_secrets", sweep_discovered_secrets,
        interval=DISCOVERED_SECRET_SWEEP_INTERVAL_SECONDS,
        timeout=max(30.0, float(DISCOVERED_SECRET_SWEEP_INTERVAL_SECONDS)),
    )) if DISCOVERED_SECRET_SWEEP_INTERVAL_SECONDS > 0 else None

    try:
        while True:
            try:
                if not await _fleet_node_accepts_work():
                    await asyncio.sleep(min(5, WORKER_QUEUE_BLOCK_SECONDS))
                    continue

                # Lease a Stream message. Legacy list entries are drained only
                # as an upgrade bridge; all new work is explicitly acked.
                queue_keys = _worker_lease_queue_keys(r, base_queue_keys)
                consumer_name = _worker_runtime_identity()
                # Short Hunt calls first, from their own lane: a backlog of long actions never
                # stops them being leased (hunt/agent_job_concurrency.py).
                lease = await agent_job_concurrency.lease_by_lane(
                    lambda keys: lease_job(
                        r,
                        keys,
                        consumer_name=consumer_name,
                        block_ms=WORKER_QUEUE_BLOCK_SECONDS * 1000,
                        visibility_timeout_ms=QUEUE_VISIBILITY_TIMEOUT_SECONDS * 1000,
                        # The short lane is probed first and only the last route long-polls: at
                        # the default two-second probe a short Hunt call waited 1.7 s (median) on
                        # an idle worker, which bounded every Hunt at its call latency.
                        probe_interval_ms=(AGENT_TOOL_SHORT_LANE_PROBE_MS if AGENT_TOOL_ONLY_WORKER else None),
                    ),
                    queue_keys,
                    base_queue=AGENT_TOOL_QUEUE_NAME,
                    enabled=AGENT_TOOL_ONLY_WORKER,
                )
                if lease is None:
                    continue  # Timeout, continue polling

                source_queue = lease.queue_name
                try:
                    job_data = json.loads(lease.payload)
                    if not isinstance(job_data, dict):
                        raise ValueError("queue payload is not an object")
                except (TypeError, ValueError, json.JSONDecodeError) as payload_error:
                    print(f"[queue] discarding malformed message {lease.message_id}: {payload_error}", flush=True)
                    if not lease.legacy:
                        await loop.run_in_executor(None, lambda: acknowledge_lease(r, lease))
                    continue
                try:
                    _mark_worker_processing_lease(r, job_data, source_queue, lease)
                except Exception as lease_err:
                    # This marker is recovery metadata, never authority to run.
                    # The durable DB claim in each handler remains authoritative.
                    print(f"[worker] processing lease metadata error: {lease_err}", flush=True)
                await agent_job_concurrency.dispatch(r, lease, job_data, execute=_run_job_under_lease, enabled=AGENT_TOOL_ONLY_WORKER)
            except asyncio.CancelledError:
                # Graceful shutdown requested (SIGTERM/SIGINT)
                print("Worker received shutdown signal, exiting...", flush=True)
                raise
            except Exception as e:
                print(f"Error processing job: {e}", flush=True)
                import traceback
                traceback.print_exc()
    except asyncio.CancelledError:
        # Clean shutdown
        pass
    finally:
        if ssh_task is not None:
            await agent_job_concurrency.close()
            ssh_task.cancel()
            await worker_queue_policy_module.finish_cancelled_task(ssh_task)
        build_report_task.cancel()
        await worker_queue_policy_module.finish_cancelled_task(build_report_task)
        if reservation_sweep_task is not None:
            reservation_sweep_task.cancel()
            await worker_queue_policy_module.finish_cancelled_task(reservation_sweep_task)
        if retest_sweep_task is not None:
            retest_sweep_task.cancel()
            await worker_queue_policy_module.finish_cancelled_task(retest_sweep_task)
        if secret_sweep_task is not None:
            secret_sweep_task.cancel()
            await worker_queue_policy_module.finish_cancelled_task(secret_sweep_task)
        # A clean container replacement should disappear from lightweight fleet identity
        # immediately. Crash/kill remnants still age out server-side, while graceful rebuilds do
        # not leave a transient false mismatch in the sidebar.
        try:
            r.hdel(WORKER_BUILD_REGISTRY_KEY, _worker_build_hostname())
        except Exception:
            pass
        # Release the advisory-lock session before closing its pool.
        await loop_leader.leadership_for(leadership_pool).close()
        await leadership_pool.close()
        if db_pool:
            await db_pool.close()
        print("Worker shutdown complete", flush=True)


@functools.lru_cache(maxsize=1)
def _worker_build_fingerprint() -> str | None:
    """Source-tree checksum of this worker's runtime (keyed by basename so it
    matches the API's host-checkout fingerprint when the code is current)."""
    return release_build_fingerprint(hash_source_files(runtime_file_map(), require_all=True))


def _worker_runtime_identity() -> str:
    import socket as _socket
    configured = str(os.environ.get("WORKER_ID") or "").strip()
    hostname = str(os.environ.get("HOSTNAME") or _socket.gethostname() or "").strip()
    if configured and hostname and hostname not in configured:
        return f"{configured}:{hostname[:12]}"
    return configured or hostname


def _worker_lease_queue_keys(redis_client: Any, base_queue_keys: list[str]) -> list[str]:
    """The queues this worker polls: its role's base queues and the placement routes it matches.

    A routed job (``node_scope``/``node_id``/region and similar constraints) sits on its own route;
    a worker whose labels do not satisfy that placement never reads the route, so remote-scoped or
    node-pinned work waits for a matching fleet node instead of running here.
    """
    return [
        *base_queue_keys,
        *qualified_route_queues(
            redis_client, base_queue_keys, worker_labels=_worker_placement_labels(),
        ),
    ]


@functools.lru_cache(maxsize=1)
def _worker_placement_labels() -> dict[str, Any]:
    raw = str(os.environ.get("SHAKERSCAN_NODE_LABELS_JSON") or "").strip()
    try:
        labels = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        labels = {}
    if not isinstance(labels, dict):
        labels = {}
    labels = dict(labels)
    node_id = str(os.environ.get("SHAKERSCAN_NODE_ID") or "").strip().lower()
    # The control plane is a real execution location even though it is not an
    # enrolled remote node. A stable reserved identity lets users explicitly
    # keep a scan local while preserving the same routed-queue machinery and
    # failover between all local worker replicas.
    labels["node_id"] = node_id or "local"
    labels.setdefault("transport", "fleet" if node_id else "local")
    labels.setdefault("node_scope", "remote" if node_id else "local")
    detected_tools = {
        tool for tool, command in DEFAULT_WORKER_TOOL_COMMANDS.items() if shutil.which(command)
    }
    configured_tools = labels.get("tools") or labels.get("capabilities") or []
    if isinstance(configured_tools, str):
        configured_tools = [configured_tools]
    labels["tools"] = sorted(
        detected_tools
        | {str(item).strip().lower() for item in configured_tools if str(item).strip()}
    )
    configured_profiles = labels.get("budget_profiles") or list(SCAN_BUDGET_PROFILES)
    if isinstance(configured_profiles, str):
        configured_profiles = [configured_profiles]
    labels["budget_profiles"] = sorted(
        {
            str(item).strip().lower()
            for item in configured_profiles
            if str(item).strip()
        }
    )
    return labels


def _worker_build_hostname() -> str:
    return _worker_runtime_identity()


def _worker_build_report_payload() -> tuple[str, str]:
    hostname = _worker_build_hostname()
    tool_commands = worker_tool_commands(DEFAULT_WORKER_TOOL_COMMANDS)
    if AGENT_TOOL_ONLY_WORKER:
        tool_commands.update({
            str(spec.process_tool_name): str(spec.binary or spec.process_tool_name)
            for spec in agent_tools.CAPABILITY_REGISTRY.external_tools()
            if spec.process_tool_name
        })
    payload = json.dumps({
        "build_fingerprint": _worker_build_fingerprint(),
        "scanner_version": published_scanner_version(_published_scanner_version()),
        "node_id": os.environ.get("SHAKERSCAN_NODE_ID") or os.environ.get("FLEET_NODE_ID") or None,
        "worker_kind": worker_role(device_only=DEVICE_ONLY_WORKER, agent_tool_only=AGENT_TOOL_ONLY_WORKER)[0],
        "tools": sorted(
            tool for tool, command in tool_commands.items() if shutil.which(command)
        ),
        "reported_at": utc_now_iso(),
    })
    return hostname, payload


def _write_worker_build_report(redis_client) -> str:
    hostname, payload = _worker_build_report_payload()
    redis_client.hset(WORKER_BUILD_REGISTRY_KEY, hostname, payload)
    return hostname


def report_worker_build_fingerprint() -> None:
    """Register build identity in the product-specific worker registry.

    Device-only workers deliberately never enter the Web DAST registry, so adding
    connected-device capacity cannot make the ordinary fleet look larger, stale,
    or partially reported.
    """
    try:
        hostname = _write_worker_build_report(get_redis())
        print(f"[worker] registered build fingerprint for {hostname}", flush=True)
    except Exception as e:
        print(f"[worker] build fingerprint report failed: {e}", file=sys.stderr, flush=True)


def main():
    """Entry point - runs async main in single event loop."""
    deployment_policy.require_valid_destination_settings()  # before any job is claimed
    # Blocking preflight subprocesses run before the event loop: no stalled tasks/healthchecks.
    run_worker_preflight()
    report_worker_build_fingerprint()
    asyncio.run(async_main())


if __name__ == '__main__':
    main()
