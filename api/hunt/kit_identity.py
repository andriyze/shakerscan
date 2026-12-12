"""Optional authenticated client claims. These never grant authority."""
from contextvars import ContextVar
import hashlib
import hmac
import os
from pathlib import Path
import re
import time

from fastapi import HTTPException

current_kit = ContextVar("current_hunt_kit", default=None)


def verify_kit(header: str | None, body: bytes) -> dict | None:
    if header is None:
        return None
    failure = HTTPException(403, "Invalid or expired Hunt kit signature")
    match = re.fullmatch(
        r"v1:([A-Za-z0-9._+-]{1,80}):([A-Za-z0-9._+-]{1,80}):([a-f0-9]{64}):"
        r"([0-9]{10}):([a-f0-9]{32}):([a-f0-9]{64})", header)
    if not match:
        raise failure
    version, client, digest, issued, nonce, signature = match.groups()
    if abs(time.time() - int(issued)) > 120:
        raise failure
    path = os.getenv("SHAKERSCAN_KIT_KEY_FILE")
    if not path:
        raise failure
    try:
        key = bytes.fromhex(Path(path).read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        raise failure from None
    message = b"POST /hunts\n" + header.rsplit(":", 1)[0].encode("ascii") + b"\n" + body
    if len(key) != 32 or not hmac.compare_digest(hmac.digest(key, message, hashlib.sha256).hex(), signature):
        raise failure
    return {"version": version, "client_version": client, "sha256": digest,
            "authentication": "hmac-sha256", "nonce": nonce, "issued_at": int(issued)}


async def reject_replay(conn, identity):
    if identity is None:
        return
    nonce = identity["nonce"]
    await conn.execute("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))", "hunt.kit:" + nonce)
    if await conn.fetchval("""SELECT EXISTS (
        SELECT 1 FROM hunt_runs WHERE created_at >= NOW() - interval '10 minutes'
        AND context_pack #>> '{start_manifest,client_kit,nonce}' = $1
    )""", nonce):
        raise HTTPException(409, "Hunt kit signature already used")
