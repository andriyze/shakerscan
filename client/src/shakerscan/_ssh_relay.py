"""SSH tunnels, authenticated model relay, and read-only ~/.ssh/config discovery.

Allows operators to:
- Discover non-wildcard aliases from ~/.ssh/config read-only (`shakerscan ssh hosts`).
- Open an encrypted local port forward (`ssh -N -L`) to a remote ShakerScan engine
  instead of exposing plaintext `--lan` HTTP (`shakerscan ssh tunnel`).
- Keep the provider key local and grant a trusted remote client temporary access
  to a limited set of model requests. The provider and the SSH server must be trusted.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

from ._vendored import helper
from .cli import ClientError, _shown

_MAX_SSH_CONFIG_BYTES = 512 * 1024
_MAX_RELAY_BODY_BYTES = 16 * 1024 * 1024
_MAX_RELAY_CONNECTIONS = 8
_RELAY_READ_TIMEOUT = 15
_FORBIDDEN_HOST_CHARS = re.compile(r"[\s\x00-\x1f\x7f'\"\\`;$|&<>]")
_VALID_USER = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_VALID_ENV_VAR = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
# Only these fixed suffixes can be appended to the operator's upstream URL.
# A custom provider endpoint can instead be named in full and reached at /relay.
_MODEL_PATHS = {
    "GET": {"", "/models"},
    "HEAD": {"", "/models"},
    "POST": {"", "/chat/completions", "/completions", "/embeddings", "/messages", "/responses"},
}


@dataclass(frozen=True)
class SshConfigHost:
    alias: str
    host_name: str = ""
    user: str = ""
    port: int = 22
    identity_file: str = ""
    proxy_jump: str = ""


def validate_host_token(host: str) -> str:
    clean = str(host or "").strip()
    if not clean or len(clean) > 253 or clean.startswith("-") or _FORBIDDEN_HOST_CHARS.search(clean):
        raise ClientError("Enter a valid SSH hostname, IP address, or ~/.ssh/config alias.")
    return clean


def validate_optional_user(user: str | None) -> str:
    clean = str(user or "").strip()
    if not clean:
        return ""
    if clean.startswith("-") or not _VALID_USER.fullmatch(clean):
        raise ClientError("SSH username may only contain letters, digits, ., _, and -.")
    return clean


def validate_port(port: int | str | None, *, default: int = 22, allow_zero: bool = False) -> int:
    if port is None or port == "":
        return default
    try:
        num = int(port)
    except (TypeError, ValueError) as exc:
        raise ClientError("Port must be an integer between 1 and 65535.") from exc
    minimum = 0 if allow_zero else 1
    if num < minimum or num > 65535:
        raise ClientError(f"Port must be between {minimum} and 65535.")
    return num


def validate_proxy_jump(proxy_jump: str | None) -> str:
    clean = str(proxy_jump or "").strip()
    if not clean:
        return ""
    if len(clean) > 256 or clean.startswith("-") or _FORBIDDEN_HOST_CHARS.search(clean):
        raise ClientError("ProxyJump must be a valid [user@]host[:port] comma-separated chain.")
    return clean


def expand_local_path(raw_path: str | None, home_dir: Path | None = None) -> str:
    clean = str(raw_path or "").strip()
    if not clean:
        return ""
    if "\0" in clean or "\r" in clean or "\n" in clean:
        raise ClientError("File path contains invalid characters.")
    home = home_dir or Path.home()
    if clean == "~":
        return str(home)
    if clean.startswith("~/"):
        return str((home / clean[2:]).resolve())
    return str(Path(clean).resolve())


def discover_ssh_config_hosts(home_dir: Path | None = None) -> list[SshConfigHost]:
    """Read non-wildcard Host aliases from ~/.ssh/config safely without executing anything."""
    home = home_dir or Path.home()
    config_path = home / ".ssh" / "config"
    try:
        st = os.lstat(config_path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_SSH_CONFIG_BYTES:
            return []
        content = config_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    raw_entries: list[dict[str, Any]] = []
    current: list[dict[str, Any]] | None = None
    for raw_line in content.splitlines():
        line = re.sub(r"#.*$", "", raw_line).strip()
        if not line:
            continue
        match = re.match(r"^([A-Za-z][A-Za-z0-9]*)\s*(?:=\s*|\s+)(.+)$", line)
        if not match:
            continue
        key = match.group(1).lower()
        value = match.group(2).strip()
        if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
            value = value[1:-1]
        if key in {"host", "match"}:
            if current:
                raw_entries.extend(current)
            if key == "match":
                # Conditional settings cannot safely be inferred from the config text.
                current = None
                continue
            aliases = [
                alias for alias in value.split()
                if alias and not re.search(r"[*?!]", alias) and not alias.startswith("-")
            ]
            current = [
                {"alias": alias, "host_name": "", "user": "", "port": 22, "identity_file": "", "proxy_jump": ""}
                for alias in aliases
            ]
        elif current:
            for item in current:
                if key == "hostname":
                    item["host_name"] = value
                elif key == "user":
                    item["user"] = value
                elif key == "port" and re.fullmatch("[0-9]{1,5}", value):
                    port_val = int(value)
                    if 1 <= port_val <= 65535:
                        item["port"] = port_val
                elif key == "identityfile" and not item["identity_file"]:
                    item["identity_file"] = value
                elif key == "proxyjump":
                    item["proxy_jump"] = value
    if current:
        raw_entries.extend(current)

    seen: set[str] = set()
    result: list[SshConfigHost] = []
    for entry in raw_entries:
        alias = entry["alias"]
        if alias in seen:
            continue
        seen.add(alias)
        result.append(SshConfigHost(**entry))
    return result


def validate_upstream_url(raw_url: str) -> str:
    clean = str(raw_url or "").strip()
    try:
        parsed = urlsplit(clean)
        port = parsed.port
    except ValueError:
        raise ClientError("Malformed upstream URL or port.") from None
    if (
        not parsed.scheme
        or not parsed.hostname
        or parsed.username is not None
        or parsed.query
        or parsed.fragment
        or port == 0
        or re.search(r"[^\x21-\x7e]|[\\?#]", clean)
        or "%" in parsed.netloc
        or re.search(r"%2[ef]|%5c", parsed.path, re.I)
        or any(part in (".", "..") for part in parsed.path.split("/"))
    ):
        raise ClientError("Enter a valid https:// (or loopback http://) upstream URL without query strings or credentials.")
    if parsed.scheme == "http":
        is_loopback = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
        if not is_loopback:
            try:
                is_loopback = ipaddress.ip_address(parsed.hostname).is_loopback
            except ValueError:
                is_loopback = False
        if not is_loopback:
            raise ClientError("Plaintext http:// upstream relay targets are restricted to loopback (127.0.0.1 / localhost).")
    elif parsed.scheme != "https":
        raise ClientError("Upstream relay URL must use https:// (or loopback http://).")
    return clean


def build_ssh_args(
    *,
    host: str,
    user: str | None = None,
    port: int | None = None,
    identity_file: str | None = None,
    proxy_jump: str | None = None,
    strict_host_key: bool = False,
    local_forward: tuple[int, int] | None = None,
    remote_forward: tuple[int, int] | None = None,
    use_control_master: bool = False,
    home_dir: Path | None = None,
) -> list[str]:
    clean_host = validate_host_token(host)
    clean_user = validate_optional_user(user)
    clean_port = validate_port(port, default=22) if port is not None else None
    clean_jump = validate_proxy_jump(proxy_jump)
    expanded_identity = expand_local_path(identity_file, home_dir=home_dir) if identity_file else ""
    if expanded_identity and not Path(expanded_identity).is_file():
        raise ClientError(f"SSH identity key file not found at {expanded_identity}.")

    args = [
        "-N",
        "-o", "BatchMode=yes",
        "-o", "ExitOnForwardFailure=yes",
        "-o", "ServerAliveInterval=30",
        "-o", "ServerAliveCountMax=3",
        # Always require a trusted host. A configured master may have authenticated
        # under different settings or may outlive the local credential relay.
        "-o", "StrictHostKeyChecking=yes",
        "-o", "ControlMaster=no",
        "-o", "ControlPath=none",
        "-o", "ControlPersist=no",
        "-o", "ForwardAgent=no",
        "-o", "PermitLocalCommand=no",
        "-o", "ForkAfterAuthentication=no",
    ]
    if clean_port is not None:
        args.extend(["-p", str(clean_port)])
    if expanded_identity:
        args.extend(["-i", expanded_identity, "-o", "IdentitiesOnly=yes"])
    if clean_jump:
        args.extend(["-J", clean_jump])
    if local_forward is not None:
        local_port, remote_port = local_forward
        lp = validate_port(local_port)
        rp = validate_port(remote_port)
        args.extend(["-L", f"127.0.0.1:{lp}:127.0.0.1:{rp}"])
    if remote_forward is not None:
        remote_port, local_port = remote_forward
        rp = validate_port(remote_port)
        lp = validate_port(local_port)
        args.extend(["-R", f"127.0.0.1:{rp}:127.0.0.1:{lp}"])

    destination = f"{clean_user}@{clean_host}" if clean_user else clean_host
    args.extend(["--", destination])
    return args


def _extract_client_token(headers: Mapping[str, str]) -> str:
    auth = headers.get("Authorization") or headers.get("authorization") or ""
    match = re.match(r"^Bearer\s+(\S+)$", auth.strip(), re.IGNORECASE)
    if match:
        return match.group(1)
    api_key = headers.get("x-api-key") or headers.get("X-API-Key") or ""
    return api_key.strip()


class _BoundedServer(ThreadingHTTPServer):
    """Bound total buffers and idle time even before relay authentication."""

    def __init__(self, *args: Any) -> None:
        self._slots = threading.BoundedSemaphore(_MAX_RELAY_CONNECTIONS)
        super().__init__(*args)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            request.settimeout(_RELAY_READ_TIMEOUT)
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def handle_error(self, request, client_address):
        # HTTP exceptions may embed credentials or arbitrary peer-controlled text.
        sys.stderr.write("ShakerScan relay closed an invalid request.\n")


def _credential_values(headers: Mapping[str, str]) -> tuple[str, ...]:
    values = []
    for name, value in headers.items():
        if name.lower() == "authorization" and value.startswith("Bearer "):
            secret = value[7:]
        elif name.lower() == "x-api-key":
            secret = value
        else:
            raise ClientError("Unsupported relay authentication header.")
        if not re.fullmatch(r"[\x21-\x7e]{1,8192}", secret):
            raise ClientError("Provider key must be a single line of visible ASCII characters.")
        values.append(secret)
    return tuple(values)


def _safe_reply(payload: bytes, media: str, protected: tuple[str, ...]) -> bool:
    """Check for literal or JSON-escaped credentials before sending any reply bytes."""
    if media not in {"application/json", "text/event-stream", "text/plain"}:
        return False
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        return False
    if any(value in text for value in protected):
        return False
    # Credentials are visible ASCII. Decode their possible JSON escapes in place
    # in the text, including SSE data and duplicate fields a JSON parser would drop.
    if "\\" in text:
        decoded = re.sub(
            r'\\(?:u00([0-9a-fA-F]{2})|(["\\/]))',
            lambda m: chr(int(m[1], 16)) if m[1] else m[2],
            text,
        )
        return not any(value in decoded for value in protected)
    return True


class LoopbackRelayServer:
    """Local HTTP relay with a per-session token and a fixed upstream."""

    def __init__(
        self,
        upstream_base_url: str,
        *,
        upstream_headers: Mapping[str, str] | None = None,
        timeout_seconds: float = 120.0,
    ) -> None:
        self.upstream_base_url = validate_upstream_url(upstream_base_url)
        self._parsed = urlsplit(self.upstream_base_url)
        self._upstream_headers = {str(k): str(v) for k, v in (upstream_headers or {}).items() if v}
        self._credentials = _credential_values(self._upstream_headers)
        self._timeout = float(timeout_seconds)
        self.relay_token = secrets.token_hex(32)
        self._lock = threading.Lock()
        self._stats: dict[str, Any] = {
            "requests": 0,
            "rejected_auth": 0,
            "bytes_in": 0,
            "bytes_out": 0,
            "last_status": None,
        }
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def local_port(self) -> int:
        if self._server is None:
            return 0
        return int(self._server.server_address[1])

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._stats)

    def _bump(self, key: str, delta: int = 1) -> None:
        with self._lock:
            self._stats[key] = int(self._stats[key]) + delta

    def _set_status(self, code: int) -> None:
        with self._lock:
            self._stats["last_status"] = code

    def start(self) -> int:
        relay = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _handle_proxy(self) -> None:
                self.close_connection = True
                provided = _extract_client_token(self.headers)
                auth_count = len(self.headers.get_all("Authorization", [])) + len(self.headers.get_all("x-api-key", []))
                if auth_count != 1 or not provided.isascii() or not hmac.compare_digest(relay.relay_token, provided):
                    relay._bump("rejected_auth")
                    self._send_json(401, {"error": {"message": "Unauthorized relay request"}})
                    return

                if self.command not in _MODEL_PATHS:
                    self._send_json(405, {"error": {"message": "Unsupported relay method"}})
                    return
                suffix = self.path.removeprefix("/relay")
                if suffix == "/":
                    suffix = ""
                if not self.path.startswith("/relay") or suffix not in _MODEL_PATHS[self.command]:
                    self._send_json(404, {"error": {"message": "Unknown relay route"}})
                    return

                base_path = relay._parsed.path or "/"
                target_path = base_path.rstrip("/") + suffix if suffix else base_path

                lengths = self.headers.get_all("Content-Length", [])
                if ("Transfer-Encoding" in self.headers or "Content-Encoding" in self.headers
                        or len(lengths) > 1 or (lengths and not re.fullmatch(r"[0-9]{1,20}", lengths[0]))):
                    self._send_json(400, {"error": {"message": "Unsupported request framing"}})
                    return
                content_length = int(lengths[0]) if lengths else 0
                if content_length > _MAX_RELAY_BODY_BYTES:
                    self._send_json(413, {"error": {"message": "Relay request body exceeds limit"}})
                    return
                if self.command != "POST" and content_length:
                    self._send_json(400, {"error": {"message": "Unexpected request body"}})
                    return
                if self.command == "POST" and self.headers.get_content_type() != "application/json":
                    self._send_json(415, {"error": {"message": "Relay accepts JSON requests only"}})
                    return
                body = self.rfile.read(content_length) if content_length > 0 else b""
                if len(body) != content_length:
                    self._send_json(400, {"error": {"message": "Incomplete request body"}})
                    return
                relay._bump("requests")
                relay._bump("bytes_in", len(body))

                out_headers = {"Accept-Encoding": "identity", "Content-Type": "application/json"}
                for key in ("Accept", "Anthropic-Version"):
                    value = self.headers.get(key)
                    if value and re.fullmatch(r"[ -~]{1,1024}", value) and relay.relay_token not in value:
                        out_headers[key] = value
                out_headers.update(relay._upstream_headers)

                conn: http.client.HTTPConnection | None = None
                try:
                    host = relay._parsed.hostname or "127.0.0.1"
                    if relay._parsed.scheme == "https":
                        port = relay._parsed.port or 443
                        conn = http.client.HTTPSConnection(
                            host, port, timeout=relay._timeout, context=ssl.create_default_context(),
                        )
                    else:
                        port = relay._parsed.port or 80
                        conn = http.client.HTTPConnection(host, port, timeout=relay._timeout)
                    conn.request(self.command, target_path, body=body or None, headers=out_headers)
                    upstream_res = conn.getresponse()
                    relay._set_status(upstream_res.status)
                    if not 200 <= upstream_res.status < 300:
                        # Never forward provider error details, sessions or redirects.
                        status = upstream_res.status if 400 <= upstream_res.status <= 599 else 502
                        self._send_json(status, {"error": {"message": "Provider rejected the relay request"}})
                        return
                    if upstream_res.getheader("Content-Encoding", "identity").lower() != "identity":
                        raise ValueError("opaque response")
                    media = upstream_res.headers.get_content_type()
                    if media.endswith("+json"):
                        media = "application/json"
                    payload = upstream_res.read(_MAX_RELAY_BODY_BYTES + 1)
                    if len(payload) > _MAX_RELAY_BODY_BYTES or upstream_res.length:
                        raise ValueError("oversized or incomplete response")
                    if not _safe_reply(payload, media, (*relay._credentials, relay.relay_token)):
                        raise ValueError("unsafe provider reply")
                    relay._bump("bytes_out", len(payload))

                    self.send_response(upstream_res.status)
                    self.send_header("Content-Type", media)
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(payload)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if payload:
                        self.wfile.write(payload)
                except (OSError, ValueError, http.client.HTTPException):
                    relay._set_status(502)
                    self._send_json(502, {"error": {"message": "Upstream relay failed"}})
                finally:
                    if conn is not None:
                        conn.close()

            def _send_json(self, status_code: int, payload: Mapping[str, Any]) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(status_code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(raw)

            do_GET = _handle_proxy
            do_POST = _handle_proxy
            do_PUT = _handle_proxy
            do_PATCH = _handle_proxy
            do_DELETE = _handle_proxy
            do_HEAD = _handle_proxy

        self._server = _BoundedServer(("127.0.0.1", 0), _Handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.local_port

    def close(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


def _pick_ephemeral_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _find_ssh_binary() -> str:
    binary = shutil.which("ssh")
    if not binary:
        raise ClientError("OpenSSH client (`ssh`) was not found on PATH.")
    return binary


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shakerscan ssh",
        description="SSH tunnels, authenticated model relay, and ~/.ssh/config host discovery.",
    )
    sub = parser.add_subparsers(dest="ssh_action", metavar="action")

    hosts = sub.add_parser("hosts", help="list non-wildcard host aliases discovered from ~/.ssh/config")
    hosts.add_argument("--json", action="store_true", help="emit machine-readable JSON")

    def add_common_ssh_args(cmd: argparse.ArgumentParser) -> None:
        cmd.epilog = ("Live sessions require your own terminal and a verified host key. "
                      "Each session uses a new SSH connection.")
        cmd.add_argument("host", help="SSH hostname, IP address, or ~/.ssh/config alias")
        cmd.add_argument("--user", help="SSH username")
        cmd.add_argument("--port", type=int, help="SSH server port")
        cmd.add_argument("--identity", help="path to SSH identity key")
        cmd.add_argument("--proxy-jump", help="ProxyJump bastion chain")
        cmd.add_argument("--strict-host-key", action="store_true", help="require a known host key (always on)")
        cmd.add_argument("--dry-run", action="store_true", help="print the ssh invocation without connecting")

    tunnel = sub.add_parser(
        "tunnel",
        help="open an encrypted local port forward (ssh -L) to a remote ShakerScan engine",
    )
    add_common_ssh_args(tunnel)
    tunnel.add_argument("--local-port", type=int, default=8080, help="local loopback port (default 8080)")
    tunnel.add_argument("--remote-port", type=int, default=8080, help="remote engine loopback port (default 8080)")

    relay = sub.add_parser(
        "relay",
        help="start an authenticated local model relay for a trusted SSH host",
        description=(
            "A private local file holds the temporary bearer token while the relay runs. "
            "Verify the remote listener is bound to loopback before sharing the token. "
            "A token holder can use the configured provider and incur charges. "
            "Use /relay for the configured endpoint, or append /models for discovery or "
            "/chat/completions, /completions, /embeddings, /messages or /responses for JSON POST. "
            "No query strings. Responses are buffered and limited to 16 MiB."
        ),
    )
    add_common_ssh_args(relay)
    relay.add_argument("--upstream-url", required=True, help="upstream HTTPS (or loopback HTTP) API/LLM base URL")
    relay.add_argument(
        "--api-key-env",
        help="name of a local environment variable holding the upstream API key (never sent to the remote host)",
    )
    relay.add_argument(
        "--auth-header",
        choices=("bearer", "x-api-key"),
        default="bearer",
        help="upstream authentication header format (default: bearer)",
    )
    relay.add_argument(
        "--remote-port",
        type=int,
        default=0,
        help="requested remote loopback port (default: random high port, availability unverified)",
    )
    return parser


def _cmd_hosts(args: argparse.Namespace) -> int:
    hosts = discover_ssh_config_hosts()
    if args.json:
        sys.stdout.write(json.dumps({"hosts": [asdict(h) for h in hosts]}, indent=2) + "\n")
        return 0
    if not hosts:
        sys.stdout.write("No non-wildcard host aliases found in ~/.ssh/config.\n")
        return 0
    for h in hosts:
        target = f"{h.user}@{h.host_name or h.alias}" if h.user else (h.host_name or h.alias)
        extras = []
        if h.port != 22:
            extras.append(f"port={h.port}")
        if h.proxy_jump:
            extras.append(f"via {h.proxy_jump}")
        if h.identity_file:
            extras.append(f"key={h.identity_file}")
        suffix = f" ({', '.join(extras)})" if extras else ""
        sys.stdout.write(_shown(f"{h.alias:24s} {target}{suffix}") + "\n")
    return 0


def _cmd_tunnel(args: argparse.Namespace) -> int:
    local_port = validate_port(args.local_port)
    remote_port = validate_port(args.remote_port)
    ssh_args = build_ssh_args(
        host=args.host,
        user=args.user,
        port=args.port,
        identity_file=args.identity,
        proxy_jump=args.proxy_jump,
        strict_host_key=bool(args.strict_host_key),
        local_forward=(local_port, remote_port),
    )
    if args.dry_run:
        sys.stdout.write(json.dumps({
            "mode": "tunnel",
            "local_url": f"http://127.0.0.1:{local_port}",
            "argv": ["ssh", *ssh_args],
        }, indent=2) + "\n")
        return 0

    ssh_bin = _find_ssh_binary()
    sys.stdout.write(
        f"Opening SSH tunnel to {_shown(args.host)}: http://127.0.0.1:{local_port} -> 127.0.0.1:{remote_port}\n"
        f"Use: shakerscan doctor --url http://127.0.0.1:{local_port}\n"
        "Press Ctrl+C to close the tunnel.\n"
    )
    sys.stdout.flush()
    proc = subprocess.Popen([ssh_bin, *ssh_args])
    try:
        return proc.wait()
    except KeyboardInterrupt:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        return 0


def _cmd_relay(args: argparse.Namespace) -> int:
    upstream_url = validate_upstream_url(args.upstream_url)
    upstream_headers: dict[str, str] = {}
    if args.api_key_env:
        if not _VALID_ENV_VAR.fullmatch(args.api_key_env):
            raise ClientError("Invalid environment variable name for --api-key-env.")
        secret = os.environ.get(args.api_key_env, "")
        if not secret:
            raise ClientError(f"Environment variable {args.api_key_env} is unset or empty.")
        if args.auth_header == "x-api-key":
            upstream_headers["x-api-key"] = secret
        else:
            upstream_headers["Authorization"] = f"Bearer {secret}"
        _credential_values(upstream_headers)

    remote_port = validate_port(args.remote_port, default=0, allow_zero=True)
    if remote_port == 0:
        remote_port = 49152 + secrets.randbelow(15000)

    if args.dry_run:
        preview_local = _pick_ephemeral_port()
        ssh_args = build_ssh_args(
            host=args.host,
            user=args.user,
            port=args.port,
            identity_file=args.identity,
            proxy_jump=args.proxy_jump,
            strict_host_key=bool(args.strict_host_key),
            remote_forward=(remote_port, preview_local),
            use_control_master=False,
        )
        sys.stdout.write(json.dumps({
            "mode": "relay",
            "upstream_url": upstream_url,
            "remote_relay_url": f"http://127.0.0.1:{remote_port}/relay",
            "auth_header": args.auth_header,
            "secret_configured": bool(upstream_headers),
            "argv": ["ssh", *ssh_args],
        }, indent=2) + "\n")
        return 0

    ssh_bin = _find_ssh_binary()
    server = LoopbackRelayServer(upstream_url, upstream_headers=upstream_headers)
    local_port = server.start()
    try:
        ssh_args = build_ssh_args(
            host=args.host,
            user=args.user,
            port=args.port,
            identity_file=args.identity,
            proxy_jump=args.proxy_jump,
            strict_host_key=bool(args.strict_host_key),
            remote_forward=(remote_port, local_port),
            use_control_master=False,
        )
        env = os.environ.copy()
        if args.api_key_env:
            env = {name: value for name, value in env.items()
                   if name.upper() != args.api_key_env.upper() and value != secret}
        proc = subprocess.Popen([ssh_bin, *ssh_args], env=env)
        try:
            if proc.poll() is not None:
                return proc.wait()
            with tempfile.TemporaryDirectory(prefix="shakerscan-relay-") as directory:
                token_file = Path(directory) / "token"
                fd = os.open(token_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(fd, "w", encoding="ascii") as stream:
                    stream.write(server.relay_token + "\n")
                sys.stdout.write(
                    f"Requested SSH forwarding on {_shown(args.host)} at http://127.0.0.1:{remote_port}/relay\n"
                    "Forwarding is unconfirmed. Verify the remote listener is private and bound to loopback "
                    "before sharing the session token. Its holder can use your provider account.\n"
                    f"Private local session token file: {_shown(token_file)}\n"
                    "Press Ctrl+C to stop the relay and remove the file.\n"
                )
                sys.stdout.flush()
                return proc.wait()
        except KeyboardInterrupt:
            return 0
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
    finally:
        server.close()


def main(argv: Sequence[str]) -> int:
    parser = _build_parser()
    args = parser.parse_args(list(argv))
    if not args.ssh_action:
        parser.print_help()
        return 0
    if args.ssh_action == "hosts":
        return _cmd_hosts(args)
    if not args.dry_run and not helper("_hunt_approve").person_at_terminal(sys.stdin, sys.stdout):
        sys.stderr.write("shakerscan: start SSH sessions in your own terminal, outside an agent.\n")
        return 3
    try:
        if args.ssh_action == "tunnel":
            return _cmd_tunnel(args)
        if args.ssh_action == "relay":
            return _cmd_relay(args)
    except OSError:
        raise ClientError("Could not start the SSH session or open its private local file.") from None
    parser.print_help()
    return 2
