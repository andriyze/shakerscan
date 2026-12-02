"""Search the HTTP calls already archived for a target, across its Scans and Hunts.

A Hunt's own archive export (``GET /hunts/{id}/http-transactions``) shows that Hunt's calls. This
is the target-wide read a planner uses before sending anything: which routes were already called,
by which run, with which method, principal slot and status, so an answer that already exists is
cited instead of fetched again.

It returns references and call metadata only. The URL is the masked origin and path the archive
search matches on (``search_url``: no userinfo, query or fragment); headers and bodies never
travel here. Calls archived before that column existed have no URL and are left out of a path
search. Calls of a Hunt whose entries an operator retracted are left out, like the rest of what
that Hunt wrote. Nothing here grants authority or is proof.
"""
from __future__ import annotations

import uuid
from typing import Any, Mapping

from .knowledge_dependencies import asset_scope

try:
    from runtime.http_archive_search import search_pattern
except ModuleNotFoundError:  # package import layout
    from ..runtime.http_archive_search import search_pattern

MAX_ROWS = 200
FILTERS = ("path_contains", "method", "status_code", "status_class", "capability", "plane", "principal_slot", "by")
STATUS_CLASSES = ("1xx", "2xx", "3xx", "4xx", "5xx")
PLANES = ("scan", "hunt")


class TrafficQueryError(ValueError):
    """A filter this search does not take, or a value outside its bounds."""


def _text(filters: Mapping[str, Any], key: str, maximum: int = 200) -> str | None:
    value = filters.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise TrafficQueryError(f"{key} is a non-empty string of at most {maximum} characters")
    return value.strip()


async def target_traffic(conn: Any, target_id: Any, *, filters: Mapping[str, Any] | None = None,
                         limit: int = 100, current_hunt_id: Any = None) -> dict[str, Any]:
    """Archived calls to this target's asset, newest first, as one bounded page."""
    supplied = dict(filters or {})
    unknown = set(supplied) - set(FILTERS)
    if unknown:
        raise TrafficQueryError("Unsupported traffic filters: " + ", ".join(sorted(unknown)))
    target = uuid.UUID(str(target_id))
    params: list[Any] = [target]
    where = [f"({asset_scope('t.target_id')} OR {asset_scope('t.device_target_id')})",
             "t.plane IN ('scan','hunt')",
             """NOT EXISTS (SELECT 1 FROM hunt_runs r WHERE r.id = t.hunt_run_id
                           AND COALESCE(r.notes,'[]'::jsonb) @> '[{"kind":"entries_retracted"}]'::jsonb)"""]

    def bind(value: Any) -> str:
        params.append(value)
        return f"${len(params)}"

    path = _text(supplied, "path_contains")
    if path is not None:
        where.append(f"t.search_url ILIKE {bind(search_pattern(path))} ESCAPE '\\'")
    method = _text(supplied, "method", 16)
    if method is not None:
        where.append(f"upper(t.method) = {bind(method.upper())}")
    capability = _text(supplied, "capability", 80)
    if capability is not None:
        where.append(f"t.capability_name = {bind(capability)}")
    slot = _text(supplied, "principal_slot", 40)
    if slot is not None:
        where.append(f"t.principal_slot = {bind(slot)}")
    plane = _text(supplied, "plane", 8)
    if plane is not None:
        if plane not in PLANES:
            raise TrafficQueryError("plane is one of " + ", ".join(PLANES))
        where.append(f"t.plane = {bind(plane)}")
    status = supplied.get("status_code")
    if status is not None:
        if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
            raise TrafficQueryError("status_code is an integer from 100 to 599")
        where.append(f"t.status_code = {bind(status)}")
    status_class = _text(supplied, "status_class", 3)
    if status_class is not None:
        if status_class not in STATUS_CLASSES:
            raise TrafficQueryError("status_class is one of " + ", ".join(STATUS_CLASSES))
        low = int(status_class[0]) * 100
        where.append(f"t.status_code >= {bind(low)} AND t.status_code < {bind(low + 100)}")
    by = _text(supplied, "by", 16)
    if by is not None:
        if by not in {"this_hunt", "other_runs"} or current_hunt_id is None:
            raise TrafficQueryError("by is this_hunt or other_runs")
        mine = bind(uuid.UUID(str(current_hunt_id)))
        where.append(f"t.hunt_run_id = {mine}" if by == "this_hunt"
                     else f"t.hunt_run_id IS DISTINCT FROM {mine}")
    bound = max(1, min(int(limit), MAX_ROWS))
    rows = await conn.fetch(
        f"""SELECT t.id, t.plane, t.scan_id, t.hunt_run_id, t.hunt_action_id, t.capability_name,
                   t.principal_slot, t.method, t.search_url, t.status_code, t.response_body_bytes,
                   t.elapsed_ms, t.error IS NOT NULL AS errored, t.truncated,
                   COALESCE(t.started_at, t.created_at) AS at
            FROM http_transactions t
            WHERE {' AND '.join(where)}
            ORDER BY COALESCE(t.started_at, t.created_at) DESC, t.id DESC
            LIMIT {bound + 1}""", *params)
    mine_id = str(current_hunt_id) if current_hunt_id is not None else None
    page = [{
        "transaction_id": str(row["id"]), "plane": row["plane"],
        "scan_id": str(row["scan_id"]) if row["scan_id"] else None,
        "hunt_id": str(row["hunt_run_id"]) if row["hunt_run_id"] else None,
        "action_id": str(row["hunt_action_id"]) if row["hunt_action_id"] else None,
        "by_this_hunt": bool(mine_id and row["hunt_run_id"] and str(row["hunt_run_id"]) == mine_id),
        "capability": row["capability_name"], "principal_slot": row["principal_slot"],
        "method": row["method"], "url": row["search_url"], "status_code": row["status_code"],
        "response_body_bytes": row["response_body_bytes"], "elapsed_ms": row["elapsed_ms"],
        "errored": row["errored"], "truncated": row["truncated"],
        "at": row["at"].isoformat() if row["at"] else None,
    } for row in rows[:bound]]
    return {"kind": "traffic", "supported": True, "rows": page, "count": len(page),
            "has_more": len(rows) > bound, "next_cursor": None, "is_proof": False,
            "note": ("Call metadata only: the URL is the masked origin and path. A run's own archive "
                     "export holds the redacted exchange; narrow the filters to see older calls.")}


MAX_TRAFFIC_BODY_EXCERPT_CHARS = 8_192
# The body of a call a private workflow or a Hunt collection replay made: its response captures
# and header bindings can hold PINs or tokens under any name, so like the archive's masked export
# this read never shows it.
PRIVATE_WORKFLOW = "private_workflow"


class TrafficBodyUnavailable(TrafficQueryError):
    """The archive's masked-export redaction could not be loaded, so no body is shown at all."""


def _archive_redaction() -> Any:
    """The masked export's own redaction: the projection that decides what a masked view withholds,
    the payload masking the export workers run, and the whole-document withholding of the run's
    known secrets. Without every one of them nothing is shown (fail closed), never an unmasked body.
    """
    import types
    try:
        try:
            from runtime import http_archive_reader as reader
            from runtime.archive_body_masking import withhold_in_document
            from runtime.archive_export_worker import (
                MASKING_FAILED,
                encode_payload,
                masked_body_text,
            )
            from runtime.hunt_http_exchange import hunt_saved_login_secrets
            from runtime.scan_archive_secrets import hunt_credential_secrets
        except ModuleNotFoundError:  # package import layout
            from ..runtime import http_archive_reader as reader
            from ..runtime.archive_body_masking import withhold_in_document
            from ..runtime.archive_export_worker import (
                MASKING_FAILED,
                encode_payload,
                masked_body_text,
            )
            from ..runtime.hunt_http_exchange import hunt_saved_login_secrets
            from ..runtime.scan_archive_secrets import hunt_credential_secrets
    except Exception as exc:
        raise TrafficBodyUnavailable(
            "traffic_body is unavailable: the archive redaction could not be loaded") from exc
    return types.SimpleNamespace(
        reader=reader, withhold_in_document=withhold_in_document, MASKING_FAILED=MASKING_FAILED,
        encode_payload=encode_payload, masked_body_text=masked_body_text,
        hunt_saved_login_secrets=hunt_saved_login_secrets, hunt_credential_secrets=hunt_credential_secrets,
    )


async def target_traffic_body(
    conn: Any,
    target_id: Any,
    *,
    filters: Mapping[str, Any] | None = None,
    current_hunt_id: Any = None,
) -> dict[str, Any]:
    """One archived call of this Hunt: its response headers and a bounded body excerpt, masked
    exactly as the Hunt's masked archive export (``GET /hunts/{id}/http-transactions``) masks them.

    Like that export, a call is read only by the run that owns it: a Scan's or another Hunt's
    call is not read by bare id (``read_transaction_payloads`` refuses the same). A body the
    archive holds but cannot show is reported (``payload_unavailable``, ``payload_omitted``),
    never shown as empty.
    """
    supplied = dict(filters or {})
    unknown = set(supplied) - {"transaction_id"}
    if unknown:
        raise TrafficQueryError("Unsupported traffic_body filters: " + ", ".join(sorted(unknown)))
    raw_tx = supplied.get("transaction_id")
    if not isinstance(raw_tx, str) or not raw_tx.strip():
        raise TrafficQueryError("traffic_body requires filter.transaction_id (UUID)")
    try:
        tx_uuid = uuid.UUID(raw_tx.strip())
    except ValueError as exc:
        raise TrafficQueryError("transaction_id must be a UUID") from exc
    if current_hunt_id is None:
        raise TrafficQueryError("traffic_body reads a call of the asking Hunt only")
    hunt = uuid.UUID(str(current_hunt_id))
    redaction = _archive_redaction()
    reader = redaction.reader

    target = uuid.UUID(str(target_id))
    row = await conn.fetchrow(
        f"""SELECT t.id, t.plane, t.hunt_run_id, t.capability_name, t.method, t.search_url,
                   t.status_code, t.metadata_json,
                   t.response_body_sha256, t.response_body_bytes, t.truncated,
                   sh.content AS response_headers,
                   sh.storage_uri AS response_headers_storage_uri,
                   sh.content_sha256 AS response_headers_content_sha256,
                   sh.size_bytes AS response_headers_size_bytes,
                   sb.content AS response_body,
                   sb.storage_uri AS response_body_storage_uri,
                   sb.content_sha256 AS response_body_content_sha256,
                   sb.size_bytes AS response_body_size_bytes
            FROM http_transactions t
            LEFT JOIN evidence_objects sh ON sh.id = t.response_headers_object_id
            LEFT JOIN evidence_objects sb ON sb.id = t.response_body_object_id
            WHERE t.id = $1
              AND t.hunt_run_id = $3
              AND ({asset_scope('t.target_id', '$2')} OR {asset_scope('t.device_target_id', '$2')})
              AND t.plane IN ('scan','hunt')
              AND NOT EXISTS (SELECT 1 FROM hunt_runs r WHERE r.id = t.hunt_run_id
                              AND COALESCE(r.notes,'[]'::jsonb) @> '[{{"kind":"entries_retracted"}}]'::jsonb)""",
        tx_uuid,
        target,
        hunt,
    )
    if not row or str(row["hunt_run_id"]) != str(hunt):
        raise TrafficQueryError("archived transaction not found among this Hunt's calls")

    record = dict(row)
    fields = ("response_headers", "response_body")
    import os
    from pathlib import Path
    # A browse page's read budget: an externally stored payload is read within it, and one past
    # it is reported as omitted, as the masked export does.
    loaded, omitted, _used = await reader._load_external_payloads(
        [record], fields,
        results_dir=Path(os.environ.get("RESULTS_DIR") or "/results"),
        budget=reader.export_read_budget("redacted", light=True),
    )
    unavailable: set[str] = set()
    omitted_fields = reader._reveal_payloads(record, fields, loaded, omitted, unavailable)
    headers_raw = record.get("response_headers")
    body_raw = record.get("response_body")
    # The export's projection: key-name and free-text redaction of the call, and whether its
    # bodies and header values are withheld (a private workflow, a Hunt collection replay).
    item, bodies, private = reader._project_without_payloads(record, redaction="redacted")
    reasons: dict[str, str] = {key: reader.EXTERNAL_READ_BUDGET for key in omitted_fields}

    headers: Any = {}
    if "response_headers" not in unavailable and "response_headers" not in reasons:
        headers, _size, reason = redaction.encode_payload("headers", headers_raw, True, private)
        if reason is not None:
            headers, reasons["response_headers"] = {}, reason
    excerpt, excerpt_truncated = "", False
    if not bodies["response_body"]:
        reasons["response_body"] = PRIVATE_WORKFLOW
    elif "response_body" not in unavailable and "response_body" not in reasons and body_raw is not None:
        try:
            text, reason = redaction.masked_body_text(body_raw)
        except Exception:
            text, reason = None, redaction.MASKING_FAILED
        if reason is not None:
            reasons["response_body"] = reason
        elif text is not None:
            excerpt_truncated = len(text) > MAX_TRAFFIC_BODY_EXCERPT_CHARS
            excerpt = text[:MAX_TRAFFIC_BODY_EXCERPT_CHARS]
    result = {
        "transaction_id": str(item["id"]),
        "plane": item.get("plane"),
        "method": item.get("method"),
        "url": item.get("search_url"),
        "status_code": item.get("status_code"),
        "response_headers": headers or {},
        "response_body_excerpt": excerpt,
        "response_body_bytes": item.get("response_body_bytes"),
        "truncated": bool(item.get("truncated") or excerpt_truncated),
        "redacted": True,
        # Payloads this call recorded that cannot be read or decrypted here, and those left out
        # (and why): an empty excerpt beside either is not an empty body.
        "payload_unavailable": sorted(unavailable),
        "payload_omitted": sorted(reasons),
        "payload_omitted_reasons": dict(sorted(reasons.items())),
    }
    # The Hunt's own known secrets (saved logins, credential profiles) echoed anywhere, as the
    # masked export withholds them over its whole document.
    import json
    secrets = [*await redaction.hunt_saved_login_secrets(conn, hunt),
               *await redaction.hunt_credential_secrets(conn, hunt)]
    if secrets:
        rendered = json.dumps(result, ensure_ascii=False, default=str).encode("utf-8")
        result = json.loads(redaction.withhold_in_document(rendered, secrets))
    return {
        "kind": "traffic_body", "supported": True, "count": 1, "rows": [result],
        "has_more": False, "next_cursor": None, "is_proof": False,
    }


__all__ = ["FILTERS", "MAX_ROWS", "TrafficBodyUnavailable", "TrafficQueryError", "target_traffic",
           "target_traffic_body"]
