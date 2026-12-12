"""Sign the packaged kit identity and exact start body for a configured server."""
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import time


def start_headers(base_url, body, sources, client_version):
    key_file = os.getenv("SHAKERSCAN_KIT_KEY_FILE")
    if not key_file or base_url.rstrip("/") != os.getenv("SHAKERSCAN_KIT_SERVER", "").rstrip("/"):
        return {}
    key = bytes.fromhex(Path(key_file).read_text(encoding="ascii").strip())
    if len(key) != 32:
        raise ValueError("Hunt kit signing key must be 32 bytes encoded as hex")
    digest = hashlib.sha256()
    for name, path in sorted(sources.items()):
        paths = sorted(path.rglob("*")) if path.is_dir() else [path]
        for file in paths:
            if file.is_file() and not file.is_symlink():
                label = name if file == path else name + "/" + file.relative_to(path).as_posix()
                digest.update(label.encode("utf-8") + b"\0" + hashlib.sha256(file.read_bytes()).digest())
    version = sources["VERSION"].read_text(encoding="utf-8").strip()
    claim = f"v1:{version}:{client_version}:{digest.hexdigest()}:{int(time.time())}:{secrets.token_hex(16)}"
    message = b"POST /hunts\n" + claim.encode("ascii") + b"\n" + body
    return {"X-ShakerScan-Kit": claim + ":" + hmac.digest(key, message, "sha256").hex()}
