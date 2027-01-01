"""Zero-secret SSH tunnels, loopback LLM/API relay, and ~/.ssh/config discovery.

Allows operators to:
- Discover non-wildcard aliases from ~/.ssh/config read-only (`shakerscan ssh hosts`).
- Open an encrypted local port forward (`ssh -N -L`) to a remote ShakerScan engine
  instead of exposing plaintext `--lan` HTTP (`shakerscan ssh tunnel`).
- Expose a local single-session loopback HTTP relay over `ssh -N -R` so API keys
  never touch a remote jump box or offensive VM (`shakerscan ssh relay`).
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import hashlib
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

from .cli import ClientError

_MAX_SSH_CONFIG_BYTES = 512 * 1024
_MAX_RELAY_BODY_BYTES = 16 * 1024 * 1024
_FORBIDDEN_HOST_CHARS = re.compile(r"[\s\x00-\x1f\x7f'\"\\`;$|&<>]")
_VALID_USER = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_VALID_ENV_VAR = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_HOP_BY_HOP_HEADERS = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "authorization",
    "x-api-key",
})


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
        if key == "host":
            if current:
                raw_entries.extend(current)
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
                elif key == "port" and value.isdigit():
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
    clean = str(raw_url or "").strip().rstrip("/")
    parsed = urlsplit(clean)
    if (
        not parsed.scheme
        or not parsed.hostname
        or parsed.username is not None
        or parsed.query
        or parsed.fragment
        or any(ch.isspace() for ch in clean)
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


def _short_control_dir(state_key: str = "shakerscan-ssh") -> Path:
    """Use a short /tmp control directory so macOS sun_path (<=104 bytes) never overflows."""
    digest = hashlib.sha256(state_key.encode("utf-8")).hexdigest()[:8]
    base = Path("/tmp") if os.name != "nt" and Path("/tmp").is_dir() else Path(tempfile.gettempdir())
    control_dir = base / f"ss-{digest}"
    control_dir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(control_dir, 0o700)
    return control_dir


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
        "-o", f"StrictHostKeyChecking={'yes' if strict_host_key else 'accept-new'}",
    ]
    if use_control_master and remote_forward is None:
        ctrl = _short_control_dir()
        args.extend([
            "-o", "ControlMaster=auto",
            "-o", "ControlPersist=5m",
            "-o", f"ControlPath={ctrl / '%C'}",
        ])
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


class LoopbackRelayServer:
    """Local-only (127.0.0.1:0) HTTP relay authenticated by a 256-bit single-session token.

    Real upstream credentials are injected exclusively on the local side and never cross
    to the remote SSH host.
    """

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
                provided = _extract_client_token(self.headers)
                if not provided or not hmac.compare_digest(relay.relay_token, provided):
                    relay._bump("rejected_auth")
                    self._send_json(401, {"error": {"message": "Unauthorized relay request"}})
                    return

                raw_path = self.path or "/"
                if raw_path != "/relay" and not raw_path.startswith("/relay/") and not raw_path.startswith("/relay?"):
                    self._send_json(404, {"error": {"message": "Unknown relay route"}})
                    return

                relay._bump("requests")
                suffix = raw_path[len("/relay"):] or "/"
                base_path = relay._parsed.path.rstrip("/")
                target_path = f"{base_path}{suffix if suffix.startswith('/') or suffix.startswith('?') else '/' + suffix}"

                content_length = int(self.headers.get("Content-Length") or 0)
                if content_length < 0 or content_length > _MAX_RELAY_BODY_BYTES:
                    self._send_json(413, {"error": {"message": "Relay request body exceeds limit"}})
                    return
                body = self.rfile.read(content_length) if content_length > 0 else b""
                relay._bump("bytes_in", len(body))

                out_headers: dict[str, str] = {}
                for key, value in self.headers.items():
                    if key.lower() in _HOP_BY_HOP_HEADERS:
                        continue
                    out_headers[key] = value
                out_headers["Accept-Encoding"] = "identity"
                out_headers["Host"] = relay._parsed.netloc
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
                    payload = upstream_res.read()
                    relay._bump("bytes_out", len(payload))

                    self.send_response(upstream_res.status)
                    for key, value in upstream_res.getheaders():
                        lower = key.lower()
                        if lower in _HOP_BY_HOP_HEADERS or lower == "content-length":
                            continue
                        self.send_header(key, value)
                    self.send_header("Content-Length", str(len(payload)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if payload:
                        self.wfile.write(payload)
                except OSError as exc:
                    relay._set_status(502)
                    self._send_json(502, {"error": {"message": f"Upstream relay failed: {type(exc).__name__}"}})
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
                self.wfile.write(raw)

            do_GET = _handle_proxy
            do_POST = _handle_proxy
            do_PUT = _handle_proxy
            do_PATCH = _handle_proxy
            do_DELETE = _handle_proxy
            do_HEAD = _handle_proxy

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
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
        description="Zero-secret SSH tunnels, loopback API/LLM relay, and ~/.ssh/config host discovery.",
    )
    sub = parser.add_subparsers(dest="ssh_action", metavar="action")

    hosts = sub.add_parser("hosts", help="list non-wildcard host aliases discovered from ~/.ssh/config")
    hosts.add_argument("--json", action="store_true", help="emit machine-readable JSON")

    def add_common_ssh_args(cmd: argparse.ArgumentParser) -> None:
        cmd.add_argument("host", help="SSH hostname, IP address, or ~/.ssh/config alias")
        cmd.add_argument("--user", help="SSH username")
        cmd.add_argument("--port", type=int, help="SSH server port")
        cmd.add_argument("--identity", help="path to SSH identity key")
        cmd.add_argument("--proxy-jump", help="ProxyJump bastion chain")
        cmd.add_argument("--strict-host-key", action="store_true", help="require pre-existing known_hosts entry")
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
        help="start a zero-secret local loopback HTTP relay and forward it to a remote VM via ssh -R",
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
        help="remote loopback port on the SSH host (default: pick a free high port)",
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
        sys.stdout.write(f"{h.alias:24s} {target}{suffix}\n")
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
        use_control_master=True,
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
        f"Opening SSH tunnel to {args.host}: http://127.0.0.1:{local_port} -> 127.0.0.1:{remote_port}\n"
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
        return 0


def _cmd_relay(args: argparse.Namespace) -> int:
    upstream_url = validate_upstream_url(args.upstream_url)
    upstream_headers: dict[str, str] = {}
    if args.api_key_env:
        if not _VALID_ENV_VAR.fullmatch(args.api_key_env):
            raise ClientError("Invalid environment variable name for --api-key-env.")
        secret = os.environ.get(args.api_key_env, "").strip()
        if not secret:
            raise ClientError(f"Environment variable {args.api_key_env} is unset or empty.")
        if args.auth_header == "x-api-key":
            upstream_headers["x-api-key"] = secret
        else:
            upstream_headers["Authorization"] = f"Bearer {secret}"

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
        sys.stdout.write(
            f"Zero-secret loopback relay active for {args.host}\n"
            f"  Remote URL:   http://127.0.0.1:{remote_port}/relay\n"
            f"  Relay token:  {server.relay_token}\n"
            "Real upstream credentials remain strictly on this machine. Press Ctrl+C to stop.\n"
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
            return 0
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
    if args.ssh_action == "tunnel":
        return _cmd_tunnel(args)
    if args.ssh_action == "relay":
        return _cmd_relay(args)
    parser.print_help()
    return 2
