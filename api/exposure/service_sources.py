"""The evidence a target's service inventory is read from: the retained Scan and device-service
rows, their budgets, and the validated projection of each. Shared by the per-target inventory
(``service_store``) and the batched estate rank (``service_rank``)."""
from __future__ import annotations

from typing import Any

from .service_components import web_identity
from .service_inventory import object_value

MAX_SOURCES = 12
MAX_SOURCE_BYTES = 2 * 1024 * 1024
MAX_SERVICES = 500
MAX_FINDINGS = 300

SCAN_SOURCES_SQL = """
SELECT a.action_id,a.capability_name,a.action_digest,a.result_digest,a.result_json,
       a.status,a.worker_id,a.finished_at,s.id AS scan_id
FROM scan_capability_actions a JOIN scans s ON s.id=a.scan_id
WHERE s.target_id=$1 AND s.device_target_id IS NULL
  AND (a.capability_name IN ('ports.discover','service.fingerprint','web.probe','web.identify')
       OR (a.capability_name='http.request' AND a.action_id='baseline.http'))
  AND a.status IN ('success','partial','timed_out','failed','cancelled')
ORDER BY a.finished_at DESC NULLS LAST,a.scan_id,a.action_id
LIMIT $2
"""
DEVICE_SOURCES_SQL = """
SELECT ds.id,ds.scan_id,ds.transport,ds.port,ds.state,ds.service_name,ds.product,
       ds.version,ds.cpe,ds.encrypted,ds.web_origin,ds.first_seen_at,ds.last_seen_at,
       ds.metadata_json->>'address' AS observed_address,
       ds.metadata_json->>'detection_method' AS detection_method,
       ds.metadata_json->'identity' AS protocol_identity,
       ds.metadata_json->>'distribution' AS distribution,
       ds.metadata_json->>'extra_info' AS extra_info,
       ds.metadata_json->'field_sources' AS field_sources,
       s.target_url AS scanned_locator,s.created_at AS scan_created_at,s.status AS scan_status,
       CASE WHEN s.target_url=d.primary_locator AND s.created_at >= $2
            THEN d.locator_generation ELSE NULL END AS observation_generation
FROM device_services ds JOIN device_targets d ON d.id=ds.device_target_id
LEFT JOIN scans s ON s.id=ds.scan_id AND s.device_target_id=ds.device_target_id
WHERE ds.device_target_id=$1
ORDER BY ds.transport,ds.port,ds.id LIMIT $3
"""


def _adapter_identity(value: Any) -> dict[str, Any]:
    identity = object_value(value)
    if identity.get("status") != "identified":
        return {}
    return {key: identity.get(key) for key in (
        "protocol", "version_reported", "version_basis", "authentication", "authentication_proof",
    )}


def device_source(row: dict[str, Any]) -> dict[str, Any]:
    """One ``DEVICE_SOURCES_SQL`` row as an inventory source."""
    adapter = object_value(row.get("protocol_identity"))
    return {
        "ref": f"device-service:{row['id']}", "scan_id": str(row["scan_id"]) if row.get("scan_id") else None,
        "observed_at": row["last_seen_at"], "status": row.get("scan_status") or "unknown",
        "locator_generation": row.get("observation_generation"),
        "observations": [{
            **{key: row.get(key) for key in ("transport", "port", "state", "service_name", "product", "version", "cpe", "encrypted", "web_origin", "detection_method")},
            # The protocol adapter's separate claims (protocol, reported build string,
            # authentication and its proof); the inventory allowlists them again.
            **_adapter_identity(adapter),
            "adapter_claim": adapter if adapter.get("status") == "identified" else {},
            "field_sources": object_value(row.get("field_sources")),
            # Rows saved before the distribution was named keep Nmap's text for it.
            "distribution": row.get("distribution") or web_identity.distribution_of(row.get("extra_info")),
            "kind": "device_service", "address": row.get("observed_address") or row.get("scanned_locator"),
        }],
    }


def findings_sql(owner: str, proof_expr: str = "NULL::text") -> str:
    """A target's active findings ($1 the target, $2 the row budget), most consequential first.
    ``owner`` is a server-selected column name, never user-supplied SQL."""
    if owner not in ("target_id", "device_target_id"):
        raise ValueError("unknown finding owner column")
    return f"""SELECT f.id,f.{owner},f.url,f.title,f.severity,f.status,f.last_verification_verdict,
                   {proof_expr} AS proof_state,
                   jsonb_build_object('service_id',f.evidence->>'service_id',
                     'pinned_address',f.evidence->>'pinned_address','connect_address',f.evidence->>'connect_address') AS evidence
            FROM findings f WHERE f.{owner}=$1 AND f.status='active'
            ORDER BY CASE f.severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END,
                     f.last_seen_at DESC, f.id LIMIT $2"""


async def validated_scan_source(conn: Any, row: dict[str, Any]) -> dict[str, Any] | None:
    """Use the canonical result and manifest validators, not unchecked JSON."""
    try:
        from runtime.observation_store import PostgresObservationManifestStore, ObservationStoreError
        from scan.capability_result import CapabilityResultReference
    except ModuleNotFoundError:
        from ..runtime.observation_store import PostgresObservationManifestStore, ObservationStoreError
        from ..scan.capability_result import CapabilityResultReference
    payload = object_value(row.get("result_json"))
    if not payload:
        return None
    try:
        result = CapabilityResultReference.from_dict(payload)
        if (result.action_id != row["action_id"] or result.capability_name != row["capability_name"]
                or result.action_digest != row["action_digest"] or result.result_digest != row["result_digest"]
                or result.status.value != row["status"]):
            raise ValueError("action result identity mismatch")
        reference = result.observation_manifest_ref
        if reference is None:
            return None
        if reference.size_bytes > MAX_SOURCE_BYTES or reference.count > MAX_SERVICES * 4:
            raise ValueError("source exceeds service-view read budget")
        observations = await PostgresObservationManifestStore().load(
            conn, reference=reference, scan_id=str(row["scan_id"]), action_id=row["action_id"],
        )
        if observations is None:
            raise ValueError("source manifest unavailable")
        allowed = {
            "ports.discover": {"open_port"}, "service.fingerprint": {"open_port", "service"},
            "web.probe": {"http_fingerprint"}, "http.request": {"http_observation"},
            "web.identify": {"http_component"},
        }[row["capability_name"]]
        return {
            "ref": f"scan:{row['scan_id']}:{row['action_id']}",
            "scan_id": str(row["scan_id"]), "action_id": row["action_id"],
            "sha256": reference.sha256, "observed_at": row.get("finished_at"),
            "status": row["status"], "vantage": row.get("worker_id"),
            "observations": [item for item in observations if item.get("kind") in allowed],
        }
    except (ValueError, TypeError, KeyError, ObservationStoreError) as exc:
        # Preserve a stable reason without publishing private payloads or SQL.
        raise ValueError("service_source_invalid_or_over_budget") from exc
