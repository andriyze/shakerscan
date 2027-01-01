"""The ``shakerscan`` command: MCP adapter and Hunt CLI for a ShakerScan instance.

One command name, two install channels. The engine installer (``curl -fsSL
https://install.shakerscan.com | sh``) puts a launcher named ``shakerscan`` on the PATH that
runs the local engine and also exposes ``mcp`` and ``hunt``. This package installs the same
command name as a client-only build: ``mcp``, ``hunt``, ``doctor`` and ``version`` talk to any
ShakerScan instance without Docker, and every other subcommand is handed to a local engine
install when one exists (``SHAKERSCAN_HOME``, default ``~/.shakerscan``).

The adapter and the product CLI are the runtime's own ``scripts/shakerscan_mcp.py`` and
``scripts/v2_cli.py``, vendored at build time, so a client and a ``scanner.sh`` of the same
release run identical code; the tools an agent sees come from the instance's live contracts.
"""

from __future__ import annotations

import argparse
import getpass
import ipaddress
import json
import math
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping, Sequence
from pathlib import Path

from . import __version__
from . import _workspace
from ._vendored import helper, kit_sources, load

INSTALL_ONE_LINER = "curl -fsSL https://install.shakerscan.com | sh"
CLIENT_COMMANDS = (
    "connect", "disconnect", "agent", "catalog", "api", "scan", "evidence", "check", "mcp", "hunt", "approve",
    "deny", "knowledge", "secrets", "credentials", "targets", "locations", "workspaces", "workspace", "record",
    "ssh", "doctor", "version",
)
AGENTS = ("codex", "claude", "opencode", "pi", "omp", "agy")
CONNECT_PATH = "/_enterprise/connect/"
ENV_CONFIG_DIR = "SHAKERSCAN_CONFIG_DIR"
DEFAULT_API_URL = "http://127.0.0.1:8080"
PUBLIC_API_URL = "https://pub.shakerscan.com"
ENV_HOME = "SHAKERSCAN_HOME"
ENV_URL = "SHAKERSCAN_API_URL"
ENV_TOKEN = "SHAKERSCAN_API_TOKEN"
ENV_TOKEN_FILE = "SHAKERSCAN_API_TOKEN_FILE"
ENV_WORKSPACE = "SHAKERSCAN_WORKSPACE"
ENV_TENANT = "SHAKERSCAN_TENANT"
ENV_HUNT_ALLOW = "SHAKERSCAN_HUNT_ALLOW"
ENV_PREAUTH = "SHAKERSCAN_PREAUTHORIZATION_ID"
ENV_AGENT_ORIGIN = "SHAKERSCAN_AGENT_ORIGIN"
ENV_OMP_SESSION = "SHAKERSCAN_OMP_SESSION"
LAUNCH_BOUND_ENV = {key: "" for key in (ENV_HUNT_ALLOW, ENV_PREAUTH)}
OSS_MCP_ENV = {key: "" for key in (ENV_TOKEN, ENV_TOKEN_FILE, ENV_WORKSPACE, ENV_TENANT)}
ENV_ALLOW_REMOTE = "SHAKERSCAN_MCP_ALLOW_REMOTE_API"
ENV_TIMEOUT = "SHAKERSCAN_MCP_TIMEOUT_SECONDS"
_TRUE = {"1", "true", "yes", "on"}
_IMAGE_TAG = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


class ClientError(Exception):
    """A configuration problem the operator can fix; reported without a traceback."""

    # 3: a command that asks the person, refused because this is no person's terminal (nothing
    # ran); every other problem exits 2.
    exit_code = 2


def build_source() -> str | None:
    """The source commit a packaged client was built from (``_build.json``), or None.

    D15: two builds of one released version (a ``git+…@<commit>`` install, say) used to look
    identical; ``version``, ``doctor`` and the MCP ``serverInfo`` name the commit."""
    try:
        data = json.loads((Path(__file__).resolve().parent / "_build.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    commit = str(data.get("source_commit") or "") if isinstance(data, dict) else ""
    return commit[:12] if re.fullmatch(r"[0-9a-f]{7,40}", commit) else None


def client_version() -> str:
    source = build_source()
    return f"{__version__} (source {source})" if source else __version__


# --- the saved profile -----------------------------------------------------------------------


def config_dir(environ: Mapping[str, str] | None = None) -> Path:
    """``$SHAKERSCAN_CONFIG_DIR`` or ``~/.config/shakerscan``: the saved instance and its token."""
    environ = os.environ if environ is None else environ
    return Path(environ.get(ENV_CONFIG_DIR) or (Path.home() / ".config" / "shakerscan"))


ENV_STATE_DIR = "SHAKERSCAN_STATE_DIR"
ENV_DATA_DIR = "SHAKERSCAN_DATA_DIR"


def _client_dir(kind: str, environ: Mapping[str, str] | None = None) -> Path:
    """The client's ``state`` or ``data`` directory, first match wins:

    1. ``$SHAKERSCAN_STATE_DIR`` / ``$SHAKERSCAN_DATA_DIR`` (must be absolute, and not ``/``);
    2. with ``$SHAKERSCAN_CONFIG_DIR`` set (an isolated profile), beside it:
       ``<config dir>.state`` / ``<config dir>.data``, so the profile stays isolated and the agent
       workspace stays outside the directory that holds the token;
    3. ``$XDG_STATE_HOME/shakerscan`` / ``$XDG_DATA_HOME/shakerscan`` (ignored unless absolute,
       as the XDG specification says);
    4. ``~/.local/state/shakerscan`` / ``~/.local/share/shakerscan`` (macOS too, as for
       ``config_dir``).
    The profile comes before XDG: ``XDG_STATE_HOME``/``XDG_DATA_HOME`` are set once for the whole
    user session, so with them first every profile shared one default agent workspace (whose
    MCP configuration names the instance of whichever profile launched last) and one set of
    workspace records.
    A value that cannot be used is a ClientError naming the variable to set."""
    environ = os.environ if environ is None else environ
    explicit, xdg, fallback = {
        "state": (ENV_STATE_DIR, "XDG_STATE_HOME", (".local", "state")),
        "data": (ENV_DATA_DIR, "XDG_DATA_HOME", (".local", "share")),
    }[kind]
    value = environ.get(explicit) or ""
    if value:
        if not Path(value).is_absolute():
            raise ClientError(f"{explicit} must be an absolute path, not {value!r}")
        if not Path(os.path.normpath(value)).name:
            raise ClientError(f"{explicit}={value} cannot hold the client's {kind}; set {explicit} to an absolute "
                              "directory other than /")
        return Path(value)
    if environ.get(ENV_CONFIG_DIR):
        isolated = config_dir(environ)
        if not isolated.is_absolute() or not isolated.name or isolated.name in {".", ".."}:
            raise ClientError(
                f"{ENV_CONFIG_DIR}={environ[ENV_CONFIG_DIR]} has no usable sibling for the client's {kind} "
                f"directory; set {explicit} to an absolute directory"
            )
        return isolated.with_name(f"{isolated.name}.{kind}")
    value = environ.get(xdg) or ""
    if value and Path(value).is_absolute():
        return Path(value) / "shakerscan"
    return Path.home().joinpath(*fallback) / "shakerscan"


def _shared_xdg_dir(kind: str, environ: Mapping[str, str] | None = None) -> Path | None:
    """For an isolated profile (``SHAKERSCAN_CONFIG_DIR``) with no explicit state/data directory:
    the ``$XDG_STATE_HOME/shakerscan`` / ``$XDG_DATA_HOME/shakerscan`` directory it used before
    the profile won over XDG (shared by every profile of the session), when that variable is set
    and absolute; otherwise None."""
    environ = os.environ if environ is None else environ
    explicit, xdg = {"state": (ENV_STATE_DIR, "XDG_STATE_HOME"), "data": (ENV_DATA_DIR, "XDG_DATA_HOME")}[kind]
    value = environ.get(xdg) or ""
    if environ.get(explicit) or not environ.get(ENV_CONFIG_DIR) or not value or not Path(value).is_absolute():
        return None
    return Path(value) / "shakerscan"


def ensure_client_dir(kind: str, environ: Mapping[str, str] | None = None, child: str = "") -> Path:
    """The client's ``state`` or ``data`` directory (or ``child`` inside it), created
    (owner-only) if needed; one that cannot be created or written is a ClientError naming the
    variable to set."""
    path = _client_dir(kind, environ)
    variable = ENV_STATE_DIR if kind == "state" else ENV_DATA_DIR
    for directory in (path, path / child) if child else (path,):
        try:
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            if not os.access(directory, os.W_OK | os.X_OK):
                raise PermissionError(13, "Permission denied")
        except OSError as exc:
            raise ClientError(
                f"cannot use {directory} for the client's {kind} ({exc.strerror or exc}); set {variable} to a "
                "writable absolute directory"
            ) from exc
        # The client's own state directories; a directory the user named in $SHAKERSCAN_STATE_DIR
        # (which may be shared, or their home) keeps its mode, its records directory does not.
        if kind == "state" and (directory != path or not (environ if environ is not None else os.environ).get(variable)):
            _owner_only(directory)
    return path / child if child else path


def _owner_only(directory: Path) -> None:
    """Tighten a state directory an earlier client (or a umask) left open to others to 0700,
    only when this user owns it and it is not a symbolic link; anything else is left as it is."""
    getuid = getattr(os, "getuid", None)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if getuid is None or not nofollow:
        return
    try:
        fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | nofollow)
    except OSError:
        return  # a link, or not openable: left as it is
    try:
        status = os.fstat(fd)
        if stat.S_ISDIR(status.st_mode) and status.st_uid == getuid() and stat.S_IMODE(status.st_mode) & 0o077:
            os.fchmod(fd, 0o700)
    except OSError:
        pass  # usable as it is; the records inside are written owner-only regardless
    finally:
        os.close(fd)


def state_dir(environ: Mapping[str, str] | None = None) -> Path:
    """The client's records of agent workspaces (see ``_client_dir``), kept apart from the
    workspaces themselves and from the saved connection."""
    return _client_dir("state", environ)


def data_dir(environ: Mapping[str, str] | None = None) -> Path:
    """Where the default agent workspace lives (see ``_client_dir``)."""
    return _client_dir("data", environ)


def default_workspace(environ: Mapping[str, str] | None = None) -> Path:
    return data_dir(environ) / "agent"


def profile(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """The instance, optional browser origin and credential reference saved by connect."""
    try:
        data = json.loads((config_dir(environ) / "config.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {k: str(v) for k, v in data.items() if isinstance(v, str)} if isinstance(data, dict) else {}


def save_profile(
    url: str,
    token: str | None,
    environ: Mapping[str, str] | None = None,
    *,
    workspace: str | None = None,
    ui_url: str | None = None,
) -> Path:
    """Write the instance address and, when there is one, the token (owner-only).

    ``token=None`` saves an open-source engine reached by address (``shakerscan start --lan``
    on the server): no credential, so any token file from an earlier connection is removed
    rather than left to be sent to an engine that never issued it, and no Enterprise
    workspace is stored.
    """
    directory = config_dir(environ)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    token_path = directory / "token"
    record: dict[str, str] = {"url": url}
    if ui_url:
        record["ui_url"] = ui_url
    if token is None:
        token_path.unlink(missing_ok=True)
    else:
        tmp_path = directory / f".token.{os.getpid()}.tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(tmp_path, flags, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(token + "\n")
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, token_path)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise
        record["token_file"] = str(token_path)
        ws = str(workspace or "").strip()
        if ws:
            record["workspace"] = ws
    (directory / "config.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return directory


def save_profile_workspace(workspace: str | None, environ: Mapping[str, str] | None = None) -> Path:
    """Update only the ``workspace`` key in the saved profile (None or '' clears it)."""
    directory = config_dir(environ)
    cfg_path = directory / "config.json"
    record = profile(environ)
    if not record.get("url"):
        raise ClientError("no saved connection; run `shakerscan connect` first")
    ws = str(workspace or "").strip()
    if ws:
        record["workspace"] = ws
    else:
        record.pop("workspace", None)
    cfg_path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return directory


# --- connection ------------------------------------------------------------------------------


def _origin(url: str) -> tuple[str, str, int] | None:
    """``(scheme, host, effective port)``, or ``None`` when the URL is not an http(s) origin."""
    try:
        parts = urllib.parse.urlsplit(str(url or "").strip())
    except ValueError:
        return None
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    return parts.scheme, parts.hostname.lower().rstrip("."), port or (443 if parts.scheme == "https" else 80)


def same_origin(left: str, right: str) -> bool:
    """Whether two URLs name the same scheme, host and effective port.

    ``https://host`` and ``https://host:443`` are one origin; a different port, a
    different host, or a downgrade to http is a different one.
    """
    resolved = _origin(left)
    return resolved is not None and resolved == _origin(right)


def read_token(
    token_file: str | None,
    environ: Mapping[str, str] | None = None,
    saved: Mapping[str, str] | None = None,
) -> str | None:
    """The service token: ``--token-file``, then ``SHAKERSCAN_API_TOKEN_FILE``, then
    ``SHAKERSCAN_API_TOKEN``, then the saved profile's token file."""
    environ = os.environ if environ is None else environ
    path = token_file or environ.get(ENV_TOKEN_FILE) or ""
    if not path and not environ.get(ENV_TOKEN, "").strip() and saved and saved.get("token_file"):
        path = saved["token_file"]
    if path:
        try:
            token = Path(path).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ClientError(f"cannot read the token file {path}: {exc.strerror or exc}") from exc
        if not token:
            raise ClientError(f"the token file {path} is empty")
        return token
    return environ.get(ENV_TOKEN, "").strip() or None


def connection_environment(
    url: str | None,
    token_file: str | None,
    timeout: float | None,
    environ: Mapping[str, str] | None = None,
    *,
    workspace: str | None = None,
) -> dict[str, str]:
    """Environment overrides for the vendored adapter and CLI.

    An explicit ``--url`` is the operator's authorization to talk to that origin, so it also
    sets the adapter's remote-origin flag; a URL taken from the environment keeps the adapter's
    own rule (a non-loopback origin needs ``SHAKERSCAN_MCP_ALLOW_REMOTE_API=true``). The token
    travels only through the environment, never argv, so it does not show in process listings;
    the adapter and the CLI still refuse to send it over plain http.
    """
    environ = os.environ if environ is None else environ
    overrides: dict[str, str] = {}
    saved = profile(environ)
    if url:
        overrides[ENV_URL] = url
        overrides[ENV_ALLOW_REMOTE] = "true"
    elif not environ.get(ENV_URL) and saved.get("url"):
        # The saved instance: the operator connected to it deliberately.
        overrides[ENV_URL] = saved["url"]
        overrides[ENV_ALLOW_REMOTE] = "true"
    # The saved profile is one connection: its token belongs to its URL. Inherit it only
    # when the origin actually being addressed is the one that was connected to, so a
    # mistyped or agent-supplied URL cannot carry an existing credential elsewhere. An
    # explicit --token-file or SHAKERSCAN_API_TOKEN remains a deliberate override.
    effective_url = url or environ.get(ENV_URL) or saved.get("url") or ""
    bound = saved if saved.get("url") and same_origin(effective_url, saved["url"]) else None
    # A launcher's inherited token file isn't an explicit credential for a
    # different server. Pi may retain a user registration pinned before connect.
    launch_origin = environ.get(ENV_AGENT_ORIGIN)
    if (launch_origin and not token_file and (environ.get(ENV_TOKEN_FILE) or environ.get(ENV_TOKEN))
            and not same_origin(effective_url, launch_origin)):
        raise ClientError("The requested instance differs from this agent session. "
                          "Refresh the MCP registration or use the selected connection.")
    if (launch_origin and not token_file and environ.get(ENV_TOKEN_FILE)
            and environ.get(ENV_TOKEN_FILE) == saved.get("token_file") and not bound):
        raise ClientError("The connected instance changed. Restart the agent to use the new connection.")
    token = read_token(token_file, environ, bound)
    if token:
        overrides[ENV_TOKEN] = token
        ws = str(
            workspace
            or environ.get(ENV_WORKSPACE)
            or environ.get(ENV_TENANT)
            or (bound.get("workspace") if bound else "")
            or ""
        ).strip()
        if ws:
            overrides[ENV_WORKSPACE] = ws
    if timeout is not None:
        overrides[ENV_TIMEOUT] = str(timeout)
    return overrides


def positive_seconds(value: str) -> float:
    """argparse type for --timeout: a finite number of seconds greater than zero."""
    try:
        seconds = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a number of seconds") from None
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError("must be a positive number of seconds")
    return seconds


def apply_connection(args: argparse.Namespace) -> str:
    """Put the connection into the process environment and return the API origin in use."""
    ws_arg = getattr(args, "tenant", None)
    overrides = connection_environment(args.url, args.token_file, args.timeout, workspace=ws_arg)
    if ENV_WORKSPACE not in overrides and ENV_TOKEN not in overrides:
        # Talking to an unauthenticated / OSS engine: never carry a stale Enterprise workspace.
        os.environ.pop(ENV_WORKSPACE, None)
        os.environ.pop(ENV_TENANT, None)
    os.environ.update(overrides)
    os.environ.pop(ENV_TOKEN_FILE, None)
    return os.environ.get(ENV_URL) or DEFAULT_API_URL


# --- the local engine -----------------------------------------------------------------------


def engine_home(environ: Mapping[str, str] | None = None) -> Path:
    environ = os.environ if environ is None else environ
    return Path(environ.get(ENV_HOME) or (Path.home() / ".shakerscan"))


def engine_launcher(home: Path | None = None) -> Path | None:
    launcher = (home or engine_home()) / "scanner.sh"
    return launcher if launcher.is_file() else None


def engine_version(home: Path | None = None) -> str | None:
    """The installed engine release (``VERSION`` beside ``scanner.sh``), or None without one."""
    home = home or engine_home()
    if engine_launcher(home) is None:
        return None
    try:
        version = (home / "VERSION").read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return version or None


def is_loopback(url: str) -> bool:
    try:
        host = urllib.parse.urlsplit(url).hostname or ""
    except ValueError:
        return False
    return host.lower().rstrip(".") in LOOPBACK_HOSTS


def engine_environment(home: Path, environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """What the installer's launcher shim sets: ``SCANNER_IMAGE_TAG`` defaults to the installed
    release (``VERSION``) unless already set. The launcher applies the release image lock itself."""
    environ = os.environ if environ is None else environ
    env = dict(environ)
    if not env.get("SCANNER_IMAGE_TAG"):
        try:
            tag = (home / "VERSION").read_text(encoding="utf-8").strip()
        except OSError:
            tag = ""
        if tag and _IMAGE_TAG.fullmatch(tag):
            env["SCANNER_IMAGE_TAG"] = tag
    return env


def run_engine(argv: Sequence[str]) -> int:
    """Hand an engine subcommand to the local install, or explain how to get one."""
    home = engine_home()
    launcher = engine_launcher(home)
    if launcher is None:
        name = argv[0] if argv else "that command"
        sys.stderr.write(
            f"shakerscan: '{name}' runs the local ShakerScan engine, which this client build does not include\n"
            f"(client commands: {', '.join(CLIENT_COMMANDS)}).\n"
            f"Install the engine with:  {INSTALL_ONE_LINER}\n"
            f"Looked for {home / 'scanner.sh'}; set {ENV_HOME} if the engine lives elsewhere.\n"
        )
        return 2
    try:
        os.execve(str(launcher), [str(launcher), *argv], engine_environment(home))
    except OSError as exc:
        sys.stderr.write(f"shakerscan: cannot run {launcher}: {exc.strerror or exc}\n")
        return 2
    return 0  # unreachable: execve replaced the process


# --- connect -------------------------------------------------------------------------------


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


def fetch_connect_link(link: str, *, opener=None, timeout: float = 20.0) -> dict[str, str]:
    """Claim a one-time connect link: the instance hands out the token exactly once, over HTTPS."""
    parts = urllib.parse.urlsplit(link)
    if parts.scheme != "https" or not parts.hostname or CONNECT_PATH not in parts.path:
        raise ClientError("a connect link looks like https://<instance>/_enterprise/connect/<code> (https only)")
    opener = opener or urllib.request.build_opener(_NoRedirect())
    request = urllib.request.Request(link, headers={"Accept": "application/json", "User-Agent": f"shakerscan-client/{__version__}"})
    try:
        with opener.open(request, timeout=timeout) as response:
            body = response.read(65536)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise ClientError(
                "this connect link has expired or was already used; create a new token in the console"
            ) from exc
        if exc.code == 429:
            raise ClientError("too many connect attempts from this address; wait a few minutes") from exc
        raise ClientError(f"the instance answered HTTP {exc.code} to the connect link") from exc
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        reason = getattr(exc, "reason", exc)
        raise ClientError(_with_certificate_hint(f"cannot reach the instance: {reason}", reason)) from exc
    try:
        data = json.loads(body.decode("utf-8"))
    except ValueError as exc:
        raise ClientError("the connect link did not answer with JSON") from exc
    if not isinstance(data, dict) or not str(data.get("url", "")).startswith("https://") or not data.get("token"):
        raise ClientError("the connect link answered without an instance address and token")
    return {
        k: str(data[k])
        for k in ("url", "token", "role", "label", "workspace", "workspace_name", "tenant_id")
        if k in data and data[k] is not None and str(data[k]) != ""
    }


def client_executable() -> str:
    """The path Claude Code should spawn: this very command when it is on disk, else by name."""
    candidate = Path(sys.argv[0]) if sys.argv and sys.argv[0] else None
    if candidate and candidate.name == "shakerscan" and candidate.is_file() and os.access(candidate, os.X_OK):
        return str(candidate.resolve())
    return shutil.which("shakerscan") or "shakerscan"


def register_claude_code() -> int:
    """Register `shakerscan mcp` as a user-scoped MCP server in Claude Code, when it is installed."""
    claude = shutil.which("claude")
    argv = ["claude", "mcp", "add", "--scope", "user", "shakerscan", "--", client_executable(), "mcp"]
    if not claude:
        print("claude:    Claude Code is not on this PATH; register later with:\n           " + " ".join(argv))
        return 0
    result = subprocess.run([claude, *argv[1:]], capture_output=True, text=True, timeout=120, check=False)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip().splitlines()[-1:] or ["no output"]
        print(f"claude:    registration failed ({detail[0]}); run later: {' '.join(argv)}")
        return 1
    print("claude:    registered as MCP server 'shakerscan' (user scope); restart Claude Code to see it")
    return 0


def cmd_connect(args: argparse.Namespace) -> int:
    """Save an instance, then check it.

    Three shapes: an Enterprise connect link (token claimed once, over https); an https address
    with a token from a prompt or stdin; or an open-source engine's address with no token. A
    plain-http address is always the last kind, since a bearer token is never sent over http;
    an https engine without a login needs ``--no-token`` said explicitly.
    """
    target = str(args.target).strip()
    ui_url = getattr(args, "ui_url", None)
    if ui_url:
        ui_url = agent_origin(ui_url, option="--ui-url")
    token: str | None
    selected_workspace = str(getattr(args, "tenant", None) or "").strip() or None
    claimed_workspace_name: str | None = None
    if CONNECT_PATH in target:
        claimed = fetch_connect_link(target, timeout=float(args.timeout or 20.0))
        url, token = claimed["url"], claimed["token"]
        if not selected_workspace and claimed.get("workspace"):
            selected_workspace = claimed["workspace"]
            claimed_workspace_name = claimed.get("workspace_name")
        who = f" ({_shown(claimed.get('role', '?'))} token '{_shown(claimed.get('label', ''))}')"
    else:
        parts = urllib.parse.urlsplit(target)
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.path not in ("", "/") \
                or parts.query or parts.fragment or "@" in parts.netloc:
            raise ClientError(
                "give the instance address as https://scanner.example.com (Enterprise, a token is "
                "asked for), http://192.168.1.50:8080 (an open-source engine, no token), or a connect link"
            )
        url = f"{parts.scheme}://{parts.netloc}"
        if parts.scheme == "http" and args.token_stdin:
            # D16: a token given for an http:// address used to be dropped without a word, and
            # the profile saved as a tokenless engine. A token is never sent over plain http.
            raise ClientError(
                f"a token is never sent over plain http, so {url} cannot be saved with one: use the "
                f"instance's https:// address (shakerscan connect https://{parts.netloc}), or drop "
                "--token-stdin for an open-source engine that has no login. Nothing was saved."
            )
        if parts.scheme == "http" or args.no_token:
            token = None
            selected_workspace = None
            who = " (open-source engine reached by address; no token, no per-person identity)"
        else:
            token = sys.stdin.readline().strip() if args.token_stdin else getpass.getpass("Service token: ").strip()
            if not token:
                raise ClientError("no token given (an open-source engine over https needs --no-token)")
            who = ""
    if token is not None:
        verify_token(url, token, timeout=float(args.timeout or 20.0), workspace=selected_workspace)
    directory = save_profile(url, token, workspace=selected_workspace, ui_url=ui_url)
    if ui_url:
        print(f"ui url:    {_shown(ui_url)}")
    if token is None:
        print(f"saved:     {_shown(url)}{who}\n           address in {directory / 'config.json'}; no token file")
    else:
        ws_line = ""
        if selected_workspace:
            ws_shown = (
                f"{_shown(claimed_workspace_name)} ({_shown(selected_workspace)})"
                if claimed_workspace_name and claimed_workspace_name != selected_workspace
                else _shown(selected_workspace)
            )
            ws_line = f"\nworkspace: {ws_shown} (saved in {directory / 'config.json'})"
        print(
            f"saved:     {_shown(url)}{who}\n"
            f"           token in {directory / 'token'} (owner-only), address in {directory / 'config.json'}"
            f"{ws_line}"
        )
    for key in (ENV_URL, ENV_TOKEN, ENV_TOKEN_FILE, ENV_ALLOW_REMOTE, ENV_WORKSPACE, ENV_TENANT):
        os.environ.pop(key, None)
    code = cmd_doctor(argparse.Namespace(url=None, token_file=None, timeout=args.timeout, tenant=None))
    if args.claude:
        code = max(code, register_claude_code())
    if not args.claude:
        print("next:      shakerscan agent          (auto-detects codex, claude, opencode, pi, omp, then agy)")
        print("           shakerscan opencode       (or codex|claude|pi|omp|agy — shorthand for `shakerscan agent <name>`)")
        print("           claude mcp add --scope user shakerscan -- shakerscan mcp   (MCP only, any client)")
    else:
        print("next:      shakerscan agent claude   (the ShakerScan agent workspace against this instance)")
    return code


def verify_token(url: str, token: str, *, timeout: float = 20.0, workspace: str | None = None) -> None:
    """Refuse to save a token the instance does not accept (D16: a wrong token used to be saved,
    the profile then failed every command). Nothing is written unless the instance answers an
    authenticated request with this token."""
    mcp = load("_mcp")
    try:
        extra = {"workspace": workspace} if workspace else {}
        client = mcp.ArsenalClient(
            mcp.normalize_api_url(url, allow_remote=True),
            timeout_seconds=timeout,
            api_token=token,
            **extra,
        )
        client.request_json("GET", "/health")
    except (TypeError, ValueError) as exc:
        raise ClientError(f"{exc}; nothing was saved") from exc
    except mcp.MCPError as exc:
        status = getattr(exc, "http_status", None)
        if status == 401:
            raise ClientError(
                f"{url} refused this token (HTTP 401): check it, or create a new one in the console. "
                "Nothing was saved."
            ) from exc
        if status == 403 and workspace:
            raise ClientError(
                f"{url} refused workspace '{workspace}' for this token (HTTP 403): check the workspace "
                "slug or your membership in the console. Nothing was saved."
            ) from exc
        if status is not None and 400 <= status < 500:
            return  # past the token check; the route's own answer is doctor's to report
        raise ClientError(f"cannot check the token against {url}: {_with_reason(exc)}. Nothing was saved.") from exc


def cmd_disconnect(args: argparse.Namespace) -> int:  # noqa: ARG001
    directory = config_dir()
    removed = []
    for name in ("token", "config.json"):
        path = directory / name
        if path.exists():
            path.unlink()
            removed.append(str(path))
    print("removed:   " + (", ".join(removed) if removed else "nothing saved under " + str(directory)))
    return 0


# --- the agent workspace ---------------------------------------------------------------------


INSTANCE_NOTE = """# Connected ShakerScan instance

This workspace was prepared by `shakerscan agent` for **{url}** ({who}). There is no local engine
here: `./scanner.sh start`, `stop`, `scale`, `docker compose` and `/queue` do not apply. Talk to
the instance with `shakerscan api METHOD PATH [JSON]`, `shakerscan scan …`, `shakerscan hunt …`
and, in an agent with an MCP client, the MCP tools (server `shakerscan`); the credential is in a
file those commands read, never in the environment. Every action runs under that person's
identity and role and is audited. A route the instance keeps closed answers with a refusal that
names what is missing: report it and choose another path. The gateway serves only the routes the
product uses, so `GET /openapi.json` is refused here: read request shapes from `GET /hunts/contract`,
`GET /scan/contracts` and the MCP tool schemas. Kit version: ShakerScan {kit_version}.

"""

ENGINE_NOTE = """# Remote ShakerScan engine

This workspace was prepared by `shakerscan agent --url` for **{url}** ({who}). There is no local
engine here: `./scanner.sh start`, `stop`, `scale`, `docker compose` and `/queue` do not apply;
lifecycle commands run on the server. Talk to the engine with `shakerscan api METHOD PATH [JSON]`,
`shakerscan scan …`, `shakerscan hunt …` and, in an agent with an MCP client, the MCP tools
(server `shakerscan`). The engine has no login: there is no credential and no per-person identity,
so it must only be reachable on a network whose users you trust (`shakerscan start --lan` on the
server). Target authorization, budgets, credential admission and the deterministic proof rules
still apply on the server, and a closed route answers with a refusal that names what is missing.
Kit version: ShakerScan {kit_version}.

"""


def agent_origin(url: str, *, option: str = "--url") -> str:
    """Validate a command-line API or browser origin before storing or using it."""
    candidate = str(url or "").strip().rstrip("/")
    if not _origin(candidate) or any(ch.isspace() for ch in candidate):
        raise ClientError(f"{option} requires an HTTP or HTTPS origin with a valid port")
    parts = urllib.parse.urlsplit(candidate)
    if parts.port == 0 or parts.path not in {"", "/"} \
            or parts.query or parts.fragment or "@" in parts.netloc:
        raise ClientError(
            f"{option} requires an HTTP or HTTPS origin without a path or credentials"
        )
    return f"{parts.scheme}://{parts.netloc}"


def _retire_legacy_agent_guide(workspace: Path) -> None:
    """Remove stale guide precedence without losing operator edits or following links."""
    legacy = workspace / "CLAUDE.md"
    if not legacy.is_file() and not legacy.is_symlink():
        return
    fd, backup_name = tempfile.mkstemp(
        prefix=".shakerscan-retired-CLAUDE-", suffix=".bak", dir=workspace,
    )
    os.close(fd)
    backup = Path(backup_name)
    try:
        legacy.replace(backup)  # Moves the symlink itself, never its destination.
    except OSError:
        backup.unlink(missing_ok=True)
        raise


# `shakerscan agent --target ID [--saved-action ID]`: the page the operator started from (the
# managed UI prints this command with the target, and a saved action's id, filled in). Ids only,
# checked here, so nothing but an id reaches the workspace's instructions.
_AGENT_CONTEXT_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
START_CONTEXT_NOTE = """## Where this session starts

The operator started this session from target `{target}` in the ShakerScan UI. Read it first
(`shakerscan api GET /targets/{target}`) and work on it unless the operator says otherwise.
"""
SAVED_ACTION_NOTE = """They chose its saved action `{action}`: read it (`shakerscan api GET /targets/{target}/actions`,
the action with that id), then start a Hunt on this target that runs its steps through the Hunt
capability runtime. An action marked `agent_unconfirmed` is advisory: no operator confirmed it.
"""


def agent_start_context(target: str | None, saved_action: str | None) -> str:
    """The instructions note for ``agent --target/--saved-action``, or "" without a target."""
    if saved_action and not target:
        raise ClientError("--saved-action needs the --target it belongs to")
    if not target:
        return ""
    target_id, action_id = str(target).strip().lower(), str(saved_action or "").strip().lower()
    if not _AGENT_CONTEXT_ID.fullmatch(target_id) or (action_id and not _AGENT_CONTEXT_ID.fullmatch(action_id)):
        raise ClientError("--target and --saved-action take the ids the ShakerScan UI shows")
    note = START_CONTEXT_NOTE.format(target=target_id)
    if action_id:
        note += "\n" + SAVED_ACTION_NOTE.format(target=target_id, action=action_id)
    return note + "\n"


def _agent_bridges(
    servers: Mapping, discovered: Mapping[str, str], gateway: str | None, executable: str,
    previous: Sequence[str] = (),
) -> tuple[dict[str, str], set[str]]:
    """Reconcile only launcher-owned stdio bridges, even when discovery is unavailable.

    The client used the fixed enterprise name before recording workspace bridge names.
    Matching a generic `mcp --remote` argument pair could send our tenant to other tools.
    """
    from . import _mcp_install

    wanted = dict(discovered) if gateway else {}
    stale: set[str] = set()
    for name in {_mcp_install.REMOTE_SERVER, *previous, *wanted} & servers.keys():
        entry = servers[name]
        command = entry.get("command") if isinstance(entry, Mapping) else None
        args = entry.get("args") if isinstance(entry, Mapping) else None
        if isinstance(command, list) and command:  # OpenCode embeds argv in command.
            command, *args = command
        if not (
            isinstance(command, str)
            and (command == executable or Path(command).name.lower() in {"shakerscan", "shakerscan.exe"})
            and isinstance(args, list) and len(args) == 3 and args[:2] == ["mcp", "--remote"]
        ):
            if name in wanted:
                raise ClientError(f"MCP server {name!r} already exists and is not a ShakerScan bridge")
            continue
        endpoint = args[2]
        if name in wanted:
            continue
        if gateway and not discovered and not _mcp_install.plain_https_url(endpoint) and same_origin(gateway, endpoint):
            wanted[name] = endpoint
        else:
            # Blank environment values alone still allow a saved profile to reconnect.
            stale.add(name)
    return wanted, stale


def prepare_workspace(
    workspace: Path, url: str, who: str, executable: str, *, authenticated: bool = True,
    mcp_env: Mapping[str, str] | None = None, notes: list[str] | None = None,
    state_directory: Path | None = None, start_context: str = "",
    remote_servers: Mapping[str, str] | None = None,
    agy_skills: bool = False,
    omp_mcp: bool = False,
) -> list[str]:
    """Materialize the agent kit against the instance; return what was written.

    The agents' configuration files are merged, not rewritten, and nothing is written through a
    symbolic or hard link (``_workspace``). What the client knows about the workspace (the kit's
    files and hooks, the settings fingerprint) is kept in ``state_directory`` (default: the
    client's configuration directory), never in the workspace an agent can write. ``notes``
    receives one printable line per thing the person should know: what was kept, what changed
    since the last launch without the client, what was set aside.

    ``authenticated`` is the saved Enterprise connection (token in its file, per-person
    identity). Otherwise the workspace addresses an open-source engine by URL: the MCP
    registrations carry ``--url`` so the agent's own subprocesses reach it without any
    environment, and the note says what that means.

    ``remote_servers`` ({name: endpoint}): the deployment's own MCP servers, from its discovery
    document, registered beside the engine's as ``shakerscan mcp --remote ENDPOINT``.
    """
    notes = notes if notes is not None else []
    sources = kit_sources()
    mcp_args = ["mcp"] if authenticated else ["mcp", "--url", url]
    workspace.mkdir(parents=True, exist_ok=True)
    workspace = workspace.resolve()
    root = _workspace.Root(workspace)
    record = _workspace.state_path(state_directory or state_dir() / "workspaces", workspace)
    record_inside = _inside(record, workspace)
    if record_inside:
        notes.append(f"warning:   the client's record of this workspace ({record}) would be inside the workspace, "
                     "where the agent can edit it, so it is not used: changes to the agent settings since the last "
                     "launch are not checked. Run the agent in its own directory, not --here from your home.")
    if _inside(config_dir(), workspace):
        notes.append(f"warning:   this workspace contains the client's configuration directory {config_dir()}, which "
                     "holds the instance token: the agent can read it. Run the agent in its own directory.")
    try:
        _workspace.refuse_links(workspace)
        state = {} if record_inside else _workspace.load_state(record, workspace, notes)
        # Once a workspace has a native registration, refresh it on agent
        # switches too. An unrelated .omp directory remains entirely untouched.
        manage_omp = omp_mcp or state.get("managed_omp") is True
        if manage_omp:
            _workspace.refuse_omp_links(workspace)
        before = _workspace.fingerprint(_workspace.security_view(_workspace.quiet_configs(root, omp_mcp=manage_omp)))
        if isinstance(state.get("security"), Mapping):
            changed = _workspace.changes(state["security"], before)
            if changed:
                notes.append("changed:   since the last `shakerscan agent`, something other than shakerscan changed "
                             "these agent settings (check that you made them):")
                notes += [f"           {line}" for line in changed]
        written: list[str] = []
        # The release the kit was built from (the repository VERSION, vendored as _kit/VERSION),
        # and the client carrying it.
        release = ""
        version_file = sources.get("VERSION")
        if version_file is not None and version_file.is_file():
            release = version_file.read_text(encoding="utf-8").strip()
        kit_version = f"{release} (client {__version__})" if release else f"client {__version__}"
        template = INSTANCE_NOTE if authenticated else ENGINE_NOTE
        # Rewritten on every launch: a launch without --target leaves no earlier starting point.
        note = template.format(url=url, who=who, kit_version=kit_version) + start_context
        guide = (note + sources["AGENTS.md"].read_text(encoding="utf-8")).encode("utf-8")
        managed = _workspace.refresh_guides(root, sources["skills"], guide, state, notes=notes)
        kit_state = _workspace.refresh_claude_dir(sources[".claude"], root, notes, state)
        kit_state["managed_guides"] = managed
        written.extend(["skills/", ".claude/", "AGENTS.md"])
        if agy_skills:
            kit_state["managed_agy_skills"] = _workspace.refresh_agy_skills(
                root, sources["skills"], state, notes=notes,
            )
            written.append(".agents/skills/")
        elif isinstance(state.get("managed_agy_skills"), Mapping):
            kit_state["managed_agy_skills"] = dict(state["managed_agy_skills"])
        # `agent --allow`: the launch bounds reach the MCP server even where an agent starts it with
        # a reduced environment. Rewritten on every launch, so a launch without --allow clears them.
        env = dict(mcp_env or {})
        remote = dict(remote_servers or {})
        remote_ws_env = {"SHAKERSCAN_WORKSPACE": env["SHAKERSCAN_WORKSPACE"]} if env.get("SHAKERSCAN_WORKSPACE") else {}

        previous = state.get("managed_bridges", [])
        if not isinstance(previous, list) or not all(isinstance(name, str) for name in previous):
            previous = []

        def reconcile(config: dict, key: str) -> dict[str, str]:
            servers = config.get(key) if isinstance(config.get(key), dict) else {}
            bridges, stale = _agent_bridges(servers, remote, url if authenticated else None, executable, previous)
            for name in stale:
                del servers[name]
            return bridges

        existing_mcp = _workspace.read_config(root, ".mcp.json", notes)
        existing_opencode = _workspace.read_config(root, "opencode.json", notes)
        claude_bridges = reconcile(existing_mcp, "mcpServers")
        opencode_bridges = reconcile(existing_opencode, "mcp")
        omp_bridges: dict[str, str] = {}
        existing_omp: dict = {}
        if manage_omp:
            existing_omp = _workspace.read_config(root, ".omp/mcp.json", notes)
            omp_bridges = reconcile(existing_omp, "mcpServers")
            kit_state["managed_omp"] = True
        kit_state["managed_bridges"] = sorted(claude_bridges.keys() | opencode_bridges.keys() | omp_bridges.keys())
        config, kept = _workspace.merge_mcp_json(existing_mcp, {
            "command": executable, "args": mcp_args, **({"env": env} if env else {}),
        }, {name: {"command": executable, "args": ["mcp", "--remote", endpoint], **({"env": dict(remote_ws_env)} if remote_ws_env else {})}
            for name, endpoint in claude_bridges.items()})
        _workspace.write_config(root, ".mcp.json", config)
        notes += filter(None, [_workspace.kept_note(".mcp.json", kept, "mcpServers.shakerscan")])
        written.append(".mcp.json")
        # A running OpenCode service can predate the launcher's
        # environment. Explicitly clear inherited Enterprise credentials for the OSS server
        # process, clear stale workspace env vars when authenticated without a workspace
        # override, and clear any stale Hunt launch bounds unless this launch granted them via --allow.
        if not authenticated:
            env.update(OSS_MCP_ENV)
        elif "SHAKERSCAN_WORKSPACE" not in env:
            env["SHAKERSCAN_WORKSPACE"] = ""
            env["SHAKERSCAN_TENANT"] = ""
        for key, blank in LAUNCH_BOUND_ENV.items():
            env.setdefault(key, blank)
        env["SHAKERSCAN_MCP_EXPLICIT_START"] = "1"
        opencode_remote_env = (
            {"SHAKERSCAN_WORKSPACE": env["SHAKERSCAN_WORKSPACE"], "SHAKERSCAN_TENANT": ""}
            if authenticated and env.get("SHAKERSCAN_WORKSPACE")
            else ({"SHAKERSCAN_WORKSPACE": "", "SHAKERSCAN_TENANT": ""} if authenticated else dict(OSS_MCP_ENV))
        )
        if manage_omp:
            # Project-level .omp/mcp.json has highest precedence in OMP, preventing opencode.json
            # or a user-level ~/.omp/agent/mcp.json entry from shadowing this launch's instance.
            config, kept = _workspace.merge_mcp_json(existing_omp, {
                "type": "stdio", "command": executable, "args": mcp_args,
                "env": _omp_environment(url, env),
            }, {name: {"type": "stdio", "command": executable, "args": ["mcp", "--remote", endpoint],
                       "env": _omp_environment(url, opencode_remote_env)}
                for name, endpoint in omp_bridges.items()})
            _workspace.write_config(root, ".omp/mcp.json", config)
            notes += filter(None, [_workspace.kept_note(".omp/mcp.json", kept, "mcpServers.shakerscan")])
            written.append(".omp/mcp.json")
        config, kept = _workspace.merge_opencode_config(existing_opencode, {
            "type": "local", "command": [executable, *mcp_args], "enabled": True,
            **({"environment": env} if env else {}),
        }, {name: {"type": "local", "command": [executable, "mcp", "--remote", endpoint], "enabled": True,
                   **({"environment": dict(opencode_remote_env)} if opencode_remote_env else {})}
            for name, endpoint in opencode_bridges.items()})
        _workspace.write_config(root, "opencode.json", config)
        notes += filter(None, [_workspace.kept_note(
            "opencode.json", kept,
            "mcp.shakerscan and the ShakerScan bootstrap/Hunt skill instructions")])
        written.append("opencode.json")
        _retire_legacy_agent_guide(workspace)
        after = _workspace.fingerprint(_workspace.security_view(_workspace.quiet_configs(root, omp_mcp=manage_omp)))
    except _workspace.WorkspaceError as exc:
        raise ClientError(str(exc)) from exc
    if not record_inside:
        _workspace.save_state(record, workspace, {**kit_state, "security": after})
    return written


def _inside(path: Path, directory: Path) -> bool:
    """Whether ``path`` is ``directory`` or lies under it, links resolved."""
    try:
        resolved = path.resolve()
        base = directory.resolve()
    except OSError:
        return False
    return resolved == base or base in resolved.parents


def pi_arguments(workspace: Path) -> list[str]:
    """Pi's launch flags: the kit's canonical skills and its slash commands, named explicitly.

    Pi reads AGENTS.md regardless of project trust, but its project-local settings/resources under
    ``.pi/`` or ``.agents/`` are trust-gated. The launcher uses ``--no-approve`` so those
    unrelated project resources are not admitted, while explicit ``--skill`` and
    ``--prompt-template`` paths still load. For MCP tools in Pi, register user-scope MCP with
    ``shakerscan mcp install pi`` (``~/.pi/agent/mcp.json``); Pi can also reach the instance
    through ``shakerscan api|scan|hunt``. The flat ``skills/*.md`` compatibility stubs and
    the ``skills/web/`` methodology catalog stay out of its skill index. Paths are relative to
    the workspace, which is where the agent starts.
    """
    args: list[str] = ["--no-approve"]
    for skill in sorted((workspace / "skills").glob("*/SKILL.md")):
        args += ["--skill", skill.parent.relative_to(workspace).as_posix()]
    if (workspace / ".claude" / "commands").is_dir():
        args += ["--prompt-template", ".claude/commands"]
    return args


def omp_arguments(workspace: Path) -> list[str]:
    """OMP's launch flags: pass ShakerScan's canonical skills explicitly (excluding flat stubs
    and the ``skills/web/`` methodology catalog). OMP reads AGENTS.md and .omp/mcp.json from cwd."""
    args: list[str] = []
    for skill in sorted((workspace / "skills").glob("*/SKILL.md")):
        args += ["--skill", skill.parent.relative_to(workspace).as_posix()]
    return args


def _omp_environment(
    url: str | None, settings: Mapping[str, str] | None = None, *, environ: Mapping[str, str] | None = None,
) -> dict[str, str]:
    # OMP drops empty env values before overlaying the daemon environment.
    # A single nonempty record distinguishes an absent grant from an inherited one.
    session = {ENV_URL: url} if url is not None else {"connection": "profile"}
    # Separate client profiles can use different identities at the very same origin.
    # Override the daemon's profile even when this launch uses the default directory.
    env = {ENV_CONFIG_DIR: str(config_dir(environ).absolute())}
    if settings is not None:  # Launch settings belong only to managed workspaces.
        env["SHAKERSCAN_MCP_EXPLICIT_START"] = "1"
        for key in (ENV_WORKSPACE, ENV_HUNT_ALLOW, ENV_PREAUTH):
            if settings.get(key):
                session[key] = settings[key]
    env[ENV_OMP_SESSION] = json.dumps(session)
    return env


def _apply_omp_session(args: argparse.Namespace) -> None:
    raw = os.environ.pop(ENV_OMP_SESSION, None)
    if raw is None:
        return
    try:
        session = json.loads(raw)
        if not isinstance(session, dict) or not all(isinstance(v, str) for v in session.values()):
            raise ValueError
        url = None if session == {"connection": "profile"} else agent_origin(session[ENV_URL])
    except (KeyError, ValueError) as exc:
        raise ClientError("Invalid OMP registration. Refresh it with shakerscan omp.") from exc
    if url and args.url and not same_origin(args.url, url):
        raise ClientError("OMP registration points to another instance. Refresh it with shakerscan omp.")
    for key in (*OSS_MCP_ENV, *LAUNCH_BOUND_ENV, ENV_URL, ENV_AGENT_ORIGIN, ENV_ALLOW_REMOTE):
        os.environ.pop(key, None)
    if not url:
        # A permanent registration without --url follows future connections
        # in the selected profile, just as a direct `shakerscan mcp` does.
        return
    # Enterprise credentials are read anew by apply_connection, only for this origin.
    os.environ.update({ENV_URL: url, ENV_AGENT_ORIGIN: url, ENV_ALLOW_REMOTE: "true"})
    for key in (ENV_WORKSPACE, ENV_HUNT_ALLOW, ENV_PREAUTH):
        if session.get(key):
            os.environ[key] = session[key]


def agent_environment(
    url: str,
    token_file: str | None,
    agent: str,
    environ: Mapping[str, str] | None = None,
    *,
    tenant: str | None = None,
) -> dict[str, str]:
    """What the launcher exports, plus the connection: the token stays in its file.

    Without a token file (an open-source engine addressed by URL) no credential variable or
    Enterprise workspace variable is set at all, so stale settings cannot follow the agent
    to an engine that never issued them. Inherited Hunt launch bounds are also cleared so a
    subsequent launch without ``--allow`` never inherits earlier bounds.
    """
    env = dict(os.environ if environ is None else environ)
    env.pop(ENV_TOKEN, None)
    env.pop(ENV_TOKEN_FILE, None)
    env.pop(ENV_WORKSPACE, None)
    env.pop(ENV_TENANT, None)
    env.pop(ENV_HUNT_ALLOW, None)
    env.pop(ENV_PREAUTH, None)
    env.pop(ENV_OMP_SESSION, None)
    env.pop(ENV_AGENT_ORIGIN, None)
    if agent in ("pi", "omp"):
        env[ENV_AGENT_ORIGIN] = url
    env.update(
        {
            "SHAKERSCAN_API_BASE": url,
            "SHAKERSCAN_API_URL": url,
            "SHAKERSCAN_UI_BASE": scan_ui_url(url, environ),
            ENV_ALLOW_REMOTE: "true",
            "SHAKERSCAN_MANAGED_INSTANCE": "1",
            "SHAKERSCAN_AGENT_NAME": agent,
            "SHAKERSCAN_RESEARCH_PLANNER_MODE": "agent",
        }
    )
    if token_file:
        env[ENV_TOKEN_FILE] = token_file
        ws = str(tenant or "").strip()
        if ws:
            env[ENV_WORKSPACE] = ws
    return env


def resolve_agent_instance(args: argparse.Namespace, environ: Mapping[str, str] | None = None) -> tuple[str, str | None, str]:
    """Where ``shakerscan agent`` works: (url, token file or None, how to describe it).

    An explicit ``--url`` is an open-source engine reached by address (``shakerscan start
    --lan`` on the server), with no credential, unless it names the saved connection, which
    keeps its token. Otherwise the saved Enterprise connection, then ``SHAKERSCAN_API_URL`` from
    the environment as another unauthenticated engine.
    """
    environ = os.environ if environ is None else environ
    saved = profile(environ)
    engine = "an open-source engine reached by address; no credential, no per-person identity"
    if getattr(args, "url", None):
        url = agent_origin(args.url)
        if saved.get("url") and saved.get("token_file") and same_origin(url, saved["url"]):
            return saved["url"], saved["token_file"], "the connected person's identity and role"
        return url, None, engine
    if saved.get("url"):
        # `shakerscan connect`: an Enterprise instance with its token, or an open-source engine
        # saved by address with none.
        if saved.get("token_file"):
            return saved["url"], saved["token_file"], "the connected person's identity and role"
        return agent_origin(saved["url"]), None, engine
    if environ.get(ENV_URL):
        url = agent_origin(environ[ENV_URL])
        return url, None, "an open-source engine reached by address; no credential, no per-person identity"
    raise ClientError(
        "no instance to work against: run `shakerscan connect <link>` for an Enterprise instance "
        "(the console shows the link), or pass `--url http://<server>:8080` for an open-source "
        "engine started with `shakerscan start --lan`"
    )


_BOUND = re.compile(r"^[a-z][a-z._-]{1,40}:\S{1,480}$")


def launch_preauthorization(args: argparse.Namespace, url: str, token_file: str | None) -> dict[str, str]:
    """``agent --allow``: the person's start bounds for the agent's Hunts, as environment.

    On Enterprise the person steps up once here, before any agent process exists; the gateway's
    pre-authorization id then rides along with the bounds, and every Hunt the agent starts names
    it (the gateway records the bounds as the person's and never widens them). On an open-source
    engine the bounds are the local operator's, sent as given. Bounds the agent proposes itself
    stay a pending request for the person."""
    bounds = list(dict.fromkeys(str(item).strip() for item in getattr(args, "allow", None) or () if str(item).strip()))
    if not bounds:
        return {}
    bad = [bound for bound in bounds if not _BOUND.fullmatch(bound)]
    if bad:
        raise ClientError(f"--allow takes <kind>:<value>, such as budget.raise:2x or capability:state-changing, not {bad[0]!r}")
    env = {"SHAKERSCAN_HUNT_ALLOW": json.dumps(bounds)}
    if token_file is None:
        return env
    if args.no_launch:
        raise ClientError("--allow on an Enterprise instance steps up for the agent this command starts; drop --no-launch")
    v2 = load("_v2_cli")
    approval = v2._approval()
    token = read_token(token_file)
    try:
        granted = approval.preauthorize(
            v2._approval_send(v2.ApiClient(url, api_token=token, timeout=float(args.timeout or 60.0))),
            url, approval.Terminal(), bounds, use="agent_launch", account=args.account, method=args.method,
        )
    except approval.ApprovalError as exc:
        error = ClientError(f"{str(exc).rstrip('.')}. No agent was started.")
        if isinstance(exc, approval.NotAtTerminal):
            error.exit_code = approval.EXIT_NOT_AT_TERMINAL
        raise error from exc
    print(_shown(f"allowed:   {', '.join(bounds)} (pre-authorization {granted['id']}"
                 + (f", until {granted['expires_at']}" if granted.get("expires_at") else "") + ")"))
    return {**env, "SHAKERSCAN_PREAUTHORIZATION_ID": str(granted["id"])}


def deployment_servers(url: str, notes: list[str]) -> dict[str, str]:
    """The deployment's own MCP servers ({name: endpoint}) its discovery document names, to register
    beside the engine's; none when it publishes no document (an engine, or an older gateway)."""
    from . import _mcp_install

    try:
        offered = _mcp_install.discover(url, timeout=10.0)
    except _mcp_install.InstallError:
        return {}
    servers = {}
    for item in offered["servers"]:
        name = item["name"] or _mcp_install.REMOTE_SERVER
        if name != _mcp_install.SERVER and name not in servers:
            servers[name] = item["url"]
    if servers:
        notes.append("mcp:       the engine's server (shakerscan) and the deployment's own: " + ", ".join(servers))
    return servers


def launch_agent_windows(resolved: str, argv: list[str], env: Mapping[str, str], workspace: Path) -> int:
    """Windows has no exec: run the agent as a child and wait for it.

    CreateProcess does not apply PATHEXT, so the npm ``.cmd`` shims that Codex, Claude Code
    and OpenCode install are found only by the full path ``shutil.which`` resolved. Ctrl+C
    reaches every process on the console; the parent ignores it while the agent runs so the
    keypress belongs to the agent's session, not to this wrapper."""
    import signal

    previous = signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        completed = subprocess.run([resolved, *argv[1:]], env=dict(env), cwd=workspace, check=False)
    except FileNotFoundError:
        raise ClientError(f"{argv[0]} could not be started from {resolved}; reinstall it or check PATH") from None
    except OSError as exc:
        raise ClientError(f"{argv[0]} could not be started from {resolved}: {exc.strerror or exc}") from None
    finally:
        signal.signal(signal.SIGINT, previous)
    return int(completed.returncode)


def _register_codex(
    url: str, authenticated: bool, executable: str, env: Mapping[str, str], remote: Mapping[str, str],
) -> None:
    """Codex uses a separate global registry. Never launch after a failed sync."""
    def run(*args: str) -> str:
        try:
            result = subprocess.run(["codex", "mcp", *args], capture_output=True, text=True, timeout=120, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ClientError(f"codex mcp {args[0]} failed. No agent was started.") from exc
        if result.returncode:
            raise ClientError(f"codex mcp {args[0]} failed (exit {result.returncode}). No agent was started.")
        return result.stdout

    def add(name: str, settings: Mapping[str, str], *args: str) -> None:
        flags = [part for key, value in settings.items() for part in ("--env", f"{key}={value}")]
        run("add", name, *flags, "--", executable, "mcp", *args)
        print(f"codex:     MCP server '{name}' registered")

    try:
        entries = json.loads(run("list", "--json"))
        if not isinstance(entries, list):
            raise ValueError
        servers = {entry["name"]: entry["transport"] for entry in entries}
    except (TypeError, KeyError, ValueError) as exc:
        raise ClientError("Cannot read codex mcp list --json. No agent was started.") from exc
    bridges, stale = _agent_bridges(servers, remote, url if authenticated else None, executable)
    for name in sorted(stale):
        run("remove", name)
    add("shakerscan", env, *([] if authenticated else ["--url", url]))
    bridge_env = {ENV_WORKSPACE: env[ENV_WORKSPACE]} if env.get(ENV_WORKSPACE) else {}
    for name, endpoint in bridges.items():
        add(name, bridge_env, "--remote", endpoint)


def cmd_agent(args: argparse.Namespace) -> int:
    url, token_file, who = resolve_agent_instance(args)
    authenticated = token_file is not None
    saved = profile()
    active_tenant = (
        str(
            getattr(args, "tenant", None)
            or os.environ.get(ENV_WORKSPACE)
            or os.environ.get(ENV_TENANT)
            or (saved.get("workspace") if saved.get("url") and same_origin(url, saved["url"]) else "")
            or ""
        ).strip()
        if authenticated
        else ""
    )
    if authenticated and active_tenant:
        os.environ[ENV_WORKSPACE] = active_tenant
    start_context = agent_start_context(getattr(args, "target", None), getattr(args, "saved_action", None))
    agents = [args.agent] if args.agent else [a for a in AGENTS if shutil.which(a)]
    if args.agent and args.agent not in AGENTS:
        raise ClientError(f"unsupported agent '{args.agent}'; use one of {', '.join(AGENTS)}")
    if not agents and not args.no_launch:
        raise ClientError("no supported agent on this PATH; install Codex, Claude Code, OpenCode, Pi, OMP or Antigravity (agy), or pass --no-launch")
    agent = agents[0] if agents else None
    if agent is not None and not args.no_launch and not shutil.which(agent):
        # D44: before any step-up, so a launch that cannot start mints no pre-authorization.
        raise ClientError(f"{agent} is not on this PATH; install it, or pass --no-launch to prepare the "
                          "workspace. Nothing was pre-authorized and no agent was started.")
    allowed = launch_preauthorization(args, url, token_file)
    records = ensure_client_dir("state", child="workspaces")
    notes: list[str] = _workspace.migrate_records(config_dir() / "workspaces", records)
    if args.workspace:
        workspace = Path(args.workspace).expanduser().resolve()
    elif args.here:
        workspace = Path.cwd()
    else:
        workspace = ensure_client_dir("data") / "agent"
        notes += _workspace.migrate_default_workspace(config_dir() / "agent", workspace, records)
        shared_data = _shared_xdg_dir("data")
        if shared_data is not None:
            notes += _workspace.note_shared_default_workspace(shared_data / "agent", workspace)
    shared_state = _shared_xdg_dir("state")
    if shared_state is not None:
        # Before the profile won over XDG, its records were in the session's shared directory.
        notes += _workspace.adopt_shared_record(shared_state / "workspaces", records, workspace)
    executable = client_executable()
    remote = deployment_servers(url, notes) if authenticated else {}
    mcp_env = {**allowed, **({ENV_WORKSPACE: active_tenant} if active_tenant else {})}
    written = prepare_workspace(workspace, url, who, executable, authenticated=authenticated, mcp_env=mcp_env,
                                notes=notes, start_context=start_context, remote_servers=remote,
                                agy_skills=(agent == "agy"), omp_mcp=(agent == "omp"))
    tenant_suffix = f" [workspace: {_shown(active_tenant)}]" if active_tenant else ""
    print(f"workspace: {workspace} ({', '.join(written)})\ninstance:  {url} ({who}){tenant_suffix}")
    if start_context:
        print("start:     target " + str(args.target).strip().lower()
              + (f", saved action {str(args.saved_action).strip().lower()}" if args.saved_action else "")
              + " (in AGENTS.md)")
    for note in notes:
        print(note)
    if agent is None:
        # D18: with nothing installed, naming codex as the launch command sent people to an
        # agent they did not have.
        print("launch:    no supported agent is on this PATH. Install one of Codex, Claude Code, OpenCode, "
              f"Pi, OMP or Antigravity (agy), then run it in {workspace}, or run `shakerscan agent <name>` again")
        return 0
    if args.agent and not shutil.which(agent):
        print(f"note:      {agent} is not on this PATH yet; install it before launching")
    if agent == "codex" and shutil.which("codex"):
        _register_codex(url, authenticated, executable, mcp_env, remote)
    argv = [agent]
    if agent == "pi":
        argv += pi_arguments(workspace)
        print("pi:        skills and slash commands passed explicitly; for MCP tools run `shakerscan mcp install pi` (user scope), or use `shakerscan api|scan|hunt`")
    elif agent == "omp":
        argv += omp_arguments(workspace)
        print("omp:       AGENTS.md, .omp/mcp.json and canonical skills passed via --skill")
    elif agent == "agy":
        print("agy:       AGENTS.md and .agents/skills/ prepared; global MCP lives in ~/.gemini/config/mcp_config.json, CLI via `shakerscan api|scan|hunt`")
    command = shlex.join(argv)
    if args.no_launch:
        if agent in ("omp", "pi"):
            # Give manual launches the same origin and clean environment. Use a
            # subshell to avoid changing the caller's credentials or workspace.
            clean = " ".join((*OSS_MCP_ENV, *LAUNCH_BOUND_ENV, ENV_OMP_SESSION, ENV_CONFIG_DIR))
            settings = {ENV_URL: url, ENV_AGENT_ORIGIN: url, ENV_ALLOW_REMOTE: "true",
                        "SHAKERSCAN_API_BASE": url, "SHAKERSCAN_UI_BASE": scan_ui_url(url), **mcp_env}
            if os.environ.get(ENV_CONFIG_DIR):
                settings[ENV_CONFIG_DIR] = str(config_dir().absolute())
            exports = " ".join(f"{key}={shlex.quote(value)}" for key, value in settings.items())
            print(f"launch:    cd {shlex.quote(str(workspace))} && (unset {clean} && export {exports} && {command})")
            return 0
        bounds = "".join(f"{key}={shlex.quote(value)} " for key, value in allowed.items())
        ws_prefix = f"{ENV_WORKSPACE}={shlex.quote(active_tenant)} " if authenticated and active_tenant else ""
        if authenticated:
            print(f"launch:    cd {shlex.quote(str(workspace))} && {ws_prefix}{bounds}{command}")
        else:
            # The kit's `shakerscan api` calls need the engine's address; the MCP registration
            # already carries it.
            print(f"launch:    cd {shlex.quote(str(workspace))} && {ENV_URL}={shlex.quote(url)} {ENV_ALLOW_REMOTE}=true {bounds}{command}")
        return 0
    resolved = shutil.which(agent)
    if not resolved:
        raise ClientError(f"{agent} is not on this PATH")
    env = {**agent_environment(url, token_file, agent, tenant=active_tenant or None), **allowed}
    print(f"starting:  {agent} in {workspace}")
    sys.stdout.flush()
    if sys.platform == "win32":
        return launch_agent_windows(resolved, argv, env, workspace)
    os.chdir(workspace)
    os.execvpe(agent, argv, env)
    return 0  # unreachable


def cmd_api(args: argparse.Namespace) -> int:
    url = apply_connection(args)
    rest = list(args.args) or ["--help"]
    if rest and rest[0] == "--":
        rest = rest[1:]
    timeout_args = ["--timeout", str(args.timeout)] if getattr(args, "timeout", None) is not None else []
    return int(load("_api_cli").main(["--api-url", url, *timeout_args, *rest]))


def cmd_catalog(args: argparse.Namespace) -> int:
    """What the connected instance can do and how an agent drives it (the MCP shakerscan_catalog)."""
    url = apply_connection(args)
    mcp = load("_mcp")
    rest = list(args.args)
    if rest and rest[0] == "--":
        rest = rest[1:]
    return int(helper("_agent_catalog").main(["--api-url", url, *rest], mcp_module=mcp))


def cmd_evidence(args: argparse.Namespace) -> int:
    """``evidence export``: the runtime CLI's export, against the connected instance (any host)."""
    url = apply_connection(args)
    rest = list(args.args) or ["--help"]
    if rest and rest[0] == "--":
        rest = rest[1:]
    timeout_args = ["--timeout", str(args.timeout)] if getattr(args, "timeout", None) is not None else []
    return int(load("_v2_cli").main(["--api-url", url, *timeout_args, "evidence", *rest]))


def scan_ui_url(api_url: str, environ: Mapping[str, str] | None = None) -> str:
    """Recognize a bare local IP, not every reverse proxy listening on 8080.

    Named gateways and path prefixes retain the configured URL. The forwarded
    scan CLI's explicit --ui-url always wins for custom/private proxy layouts.
    """
    saved = profile(environ)
    if saved.get("ui_url") and saved.get("url") and same_origin(saved["url"], api_url):
        return saved["ui_url"]
    parts = urllib.parse.urlsplit(api_url)
    host = parts.hostname or ""
    try:
        address = ipaddress.ip_address(host)
        local = address.is_loopback or any(address in network for network in (
            ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16"), ipaddress.ip_network("fc00::/7"),
        ) if network.version == address.version)
    except ValueError:
        local = host.lower() == "localhost"
    if (parts.scheme == "http" and parts.port == 8080 and local
            and parts.path in {"", "/"} and not parts.query and not parts.fragment
            and parts.username is None):
        if ":" in host:
            host = f"[{host}]"
        return urllib.parse.urlunsplit(("http", f"{host}:3000", "", "", ""))
    return api_url


def cmd_scan(args: argparse.Namespace) -> int:
    url = apply_connection(args)
    rest = list(args.args) or ["--help"]
    if rest and rest[0] == "--":
        rest = rest[1:]
    return int(load("_scan_cli").main(
        ["--api-url", url, "--ui-url", scan_ui_url(url), *rest], prog="shakerscan scan",
    ))


# --- public checks ---------------------------------------------------------------------------

_PUBLIC_DOMAIN = re.compile(
    r"(?=^.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$"
)


_INSTANCE_HOST = re.compile(r"(?=^.{1,253}$)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?)*$")


def _ip_literal(host: str, *, public: bool) -> str | None:
    """The canonical form of an IP literal, or None for a hostname. The hosted service accepts
    only global addresses; a connected instance decides for itself and is sent any address."""
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None
    if public and (not address.is_global or getattr(address, "ipv4_mapped", None)):
        raise ClientError("public checks require a public IP address or DNS hostname")
    return str(address)


def split_public_target(value: str, *, public: bool = True) -> tuple[str, str | None]:
    """Return the canonical hostname or IP address, and the URL path when one was given.

    ``public`` applies the hosted service's rules (public DNS names and global addresses).
    A connected OSS or Enterprise instance applies its own policy, so only syntax is checked."""
    raw = str(value or "").strip()
    if not raw:
        raise ClientError("give a public domain or IP address, for example: shakerscan check example.com")
    path = None
    if "://" in raw:
        parts = urllib.parse.urlsplit(raw)
        try:
            port = parts.port
        except ValueError as exc:
            raise ClientError("public checks accept a domain, IP address or http(s) URL") from exc
        if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username or parts.password or port is not None:
            raise ClientError("public checks accept a domain, IP address or http(s) URL without credentials or a port")
        host = parts.hostname
        if parts.path not in {"", "/"}:
            path = parts.path
    else:
        if any(ch in raw for ch in "/?#@"):
            raise ClientError("public checks accept a domain, IP address or http(s) URL, not a path or credential")
        host = raw
    address = _ip_literal(host, public=public)
    if address:
        return address, path
    host = host.rstrip(".").lower()
    if not public:
        if not _INSTANCE_HOST.fullmatch(host):
            raise ClientError("checks require an IP address or DNS hostname")
        return host, path
    if host in LOOPBACK_HOSTS or not _PUBLIC_DOMAIN.fullmatch(host):
        raise ClientError("public checks require a public IP address or DNS hostname")
    return host, path


def normalize_public_target(value: str) -> str:
    """Return a canonical public hostname or IP address for the hosted posture service."""
    return split_public_target(value)[0]


def public_request_json(path: str, payload: Mapping[str, object], *, timeout: float = 20.0, opener=None):
    """Call the fixed ShakerScan public service without consulting saved/private credentials."""
    if not path.startswith("/v1/"):
        raise ClientError("invalid public-service path")
    body = json.dumps(dict(payload), separators=(",", ":")).encode("utf-8")
    request = urllib.request.Request(
        PUBLIC_API_URL + path,
        data=body,
        method="POST",
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": f"shakerscan-client/{__version__}",
        },
    )
    opener = opener or urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read(262144)
    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            raise ClientError("public ShakerScan rate limit reached; try again later") from exc
        raise ClientError(f"public ShakerScan answered HTTP {exc.code}") from exc
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise ClientError(f"cannot reach {PUBLIC_API_URL}: {getattr(exc, 'reason', exc)}") from exc
    try:
        data = json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise ClientError("public ShakerScan returned invalid JSON") from exc
    if not isinstance(data, dict):
        raise ClientError("public ShakerScan returned an unexpected response")
    return data


# A few observed values that almost always need attention. The service returns facts only;
# these short hints are the client's reading of them and never replace the facts.
def _public_hint(item: Mapping[str, object]) -> str | None:
    result = item.get("result")
    if not isinstance(result, Mapping):
        return None
    ident = item.get("id")
    if ident == "mail.spf":
        return {"+": "SPF +all lets any server send as this domain",
                "?": "SPF ends with neutral ?all, which authorizes nothing",
                "absent": "SPF has no terminal all/redirect policy" if result.get("record_count") == 1 else None}.get(str(result.get("all_qualifier")))
    if ident == "mail.dmarc" and result.get("applied_policy") == "none":
        return "DMARC policy is p=none (monitoring only)"
    if ident == "dns.dnssec" and result.get("local_validation") == "bogus":
        return "DNSSEC validation failed"
    if ident == "tls.handshake":
        days = result.get("certificate_days_remaining")
        if result.get("certificate_verified") is False:
            return "certificate was not verified"
        if isinstance(days, int) and days < 30:
            return f"certificate expires in {days} days"
    return None


# Server-supplied text is written to the terminal through ``_shown`` (the filter the review
# screens of ``shakerscan`` use for Hunt text): C0/C1 controls, DEL and bidirectional
# overrides/isolates become "?" and invisible format characters become visible escapes, so a
# value cannot move the cursor, rewrite a line (``\r``), retitle or clear the window, or reorder
# what is shown. Tabs and newlines are kept only where the text is multi-line.
_TERMINAL_CONTROL = {code: "?" for code in [*range(0x00, 0x09), *range(0x0B, 0x20), *range(0x7F, 0xA0),
                                            *range(0x202A, 0x202F), *range(0x2066, 0x206A)]}
_LINE_CONTROL = {**_TERMINAL_CONTROL, 0x09: " ", 0x0A: "?"}


def _shown(value: object, *, multiline: bool = False) -> str:
    import unicodedata

    text = str(value if value is not None else "").translate(_TERMINAL_CONTROL if multiline else _LINE_CONTROL)
    return "".join(
        ((f"\\u{ord(ch):04x}" if ord(ch) <= 0xFFFF else f"\\U{ord(ch):08x}")
         if unicodedata.category(ch) in {"Cf", "Zl", "Zp"} else ch)
        for ch in text
    )


def _brief(value: object, limit: int = 4) -> str:
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, list):
        items = [_brief(v) for v in value[:limit]]
        more = f" (+{len(value) - limit})" if len(value) > limit else ""
        return ", ".join(items) + more if items else "none"
    if isinstance(value, Mapping):
        return " ".join(f"{_shown(k)}={_brief(v)}" for k, v in value.items() if not isinstance(v, (list, Mapping)))
    return _shown(value, multiline=True).replace("\n", "?")


def _public_facts(item: Mapping[str, object]) -> list[str]:
    """Readable lines for one observation; nested address and connection records get one line each."""
    result = item.get("result")
    ident = item.get("id")
    if not isinstance(result, Mapping):
        return []
    if ident == "ip.network":
        lines = [" ".join(str(part) for part in (a.get("ip"), a.get("asn"), a.get("as_name"), a.get("country_code")) if part)
                 for a in result.get("addresses") or [] if isinstance(a, Mapping)]
        if result.get("reverse_dns"):
            lines.append("reverse DNS: " + _brief(result["reverse_dns"]))
        return lines
    if ident == "http.connections":
        lines = []
        for c in result.get("connections") or []:
            if not isinstance(c, Mapping):
                continue
            cert = c.get("certificate") if isinstance(c.get("certificate"), Mapping) else {}
            parts = [str(c.get("ip")), f"HTTP {c.get('status_code')}", c.get("tls_protocol"), c.get("cipher"),
                     f"cert {cert.get('subject')}" if cert.get("subject") else None,
                     f"expires {cert.get('valid_to')}" if cert.get("valid_to") else None,
                     None if cert.get("ip_address_match") is None else f"lists IP: {_brief(cert['ip_address_match'])}"]
            lines.append(" ".join(str(p) for p in parts if p))
        return lines
    return [f"{key}: {_brief(value)}" for key, value in result.items() if value not in (None, "", [], {})]


def render_public_check(data: Mapping[str, object], target: str,
                        service: str = f"{PUBLIC_API_URL} (no saved ShakerScan credential is sent)") -> str:
    """Plain-text view of the public service's factual observations (schema 2)."""
    lines = [f"ShakerScan Public Check\nTarget: {_shown(data.get('target') or target)}"]
    if isinstance(data.get("checked_at"), str):
        cache = data.get("cache")
        cached = isinstance(cache, Mapping) and cache.get("hit") is True
        lines.append(f"Checked: {_shown(data['checked_at'])}" + (" (cached)" if cached else ""))
    observations = [o for o in data.get("observations") or [] if isinstance(o, Mapping)]
    if not observations:
        lines.append(json.dumps(data, indent=2, sort_keys=True))
        return "\n".join(lines)
    hints = [(_shown(o.get("name") or o.get("id")), h) for o in observations if (h := _public_hint(o))]
    if hints:
        lines.append("\nReview:")
        lines.extend(f"  ! {name}: {hint}" for name, hint in hints)
    missing: list[str] = []
    for group in ("dns", "mail", "http", "tls", "ip"):
        members = [o for o in observations if o.get("group") == group]
        shown = False
        for item in members:
            facts = [_shown(fact) for fact in _public_facts(item)]
            name = _shown(item.get("name") or item.get("id") or "observation")
            if not facts:
                missing.append(name)
                continue
            if not shown:
                lines.append(f"\n{group.upper()}")
                shown = True
            lines.append(f"  {name}")
            lines.extend(f"      {fact[:160]}" for fact in facts[:12])
    if missing:
        lines.append("\nNot observed or not applicable: " + ", ".join(missing))
    for limitation in data.get("limitations") or []:
        if isinstance(limitation, str):
            lines.append(f"Note: {_shown(limitation)}")
    lines.append(f"\nService: {service}")
    return "\n".join(lines)


def instance_check_json(payload: Mapping[str, object], *, timeout: float = 60.0) -> dict:
    """POST /public/check on the connected instance with its saved credential."""
    url = apply_connection(argparse.Namespace(url=None, token_file=None, timeout=timeout))
    api = load("_api_cli")
    try:
        request = api.build_request("POST", "/public/check", json.dumps(dict(payload)), api_url=url, token=api.bearer_token())
        status, text = api.call(request, timeout=timeout)
    except api.ApiCliError as exc:
        raise ClientError(str(exc)) from exc
    if status >= 300:
        raise ClientError(api.render(status, text)[0])
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise ClientError("the instance returned invalid JSON") from exc
    if not isinstance(data, dict):
        raise ClientError("the instance returned an unexpected response")
    return data


def cmd_check(args: argparse.Namespace) -> int:
    """Run a bounded public posture lookup without an engine, account, or saved connection."""
    instance = has_configured_instance()
    target, url_path = split_public_target(args.target, public=not instance)
    path = getattr(args, "path", None) or url_path
    selector = getattr(args, "dkim_selector", None)
    payload: dict[str, object] = {"target": target}
    if path:
        payload["path"] = path
    if selector:
        payload["dkim_selector"] = selector
    if instance:
        # A configured/local ShakerScan instance owns all requests. Never send the target to
        # the public service once the user has chosen a private instance. The instance runs
        # the same check engine and answers in the same schema, so output is identical.
        data = instance_check_json(payload, timeout=float(args.timeout or 60.0))
    else:
        data = public_request_json("/v1/check", payload, timeout=float(args.timeout or 20.0))
    if args.json:
        print(json.dumps(data, indent=2, sort_keys=True))
        return 0
    print(render_public_check(data, target, "the connected ShakerScan instance" if instance else
                              f"{PUBLIC_API_URL} (no saved ShakerScan credential is sent)"))
    return 0


# --- client commands ------------------------------------------------------------------------


def cmd_version(args: argparse.Namespace) -> int:  # noqa: ARG001
    """The client version, and the engine release installed beside it when there is one, so the
    output means the same thing whichever install channel put ``shakerscan`` on the PATH."""
    print(f"shakerscan client {client_version()}")
    engine = engine_version()
    if engine:
        print(f"engine {engine} ({engine_home() / 'scanner.sh'})")
    return 0


def has_configured_instance(environ: Mapping[str, str] | None = None) -> bool:
    """Whether the client has an explicit/saved/private ShakerScan instance to prefer."""
    environ = os.environ if environ is None else environ
    return bool(environ.get(ENV_URL) or profile(environ).get("url") or engine_launcher())


def apply_default_connection(args: argparse.Namespace) -> str:
    """Use the configured/local instance when one exists; otherwise use public ShakerScan.

    Public is a zero-configuration default, never an override. Once an instance is configured,
    normal client commands stay on that instance and do not fall back to public on failure.
    """
    if args.url or has_configured_instance():
        return apply_connection(args)
    os.environ[ENV_URL] = PUBLIC_API_URL
    os.environ[ENV_ALLOW_REMOTE] = "true"
    os.environ.pop(ENV_TOKEN, None)
    os.environ.pop(ENV_TOKEN_FILE, None)
    return PUBLIC_API_URL


def _kit_headers(base_url, body):
    if not os.getenv("SHAKERSCAN_KIT_KEY_FILE"):
        return {}
    from ._kit_identity import start_headers
    return start_headers(base_url, body, kit_sources(), __version__)


def cmd_mcp(args: argparse.Namespace) -> int:
    _apply_omp_session(args)
    origin = os.environ.get(ENV_AGENT_ORIGIN)
    if origin and args.url and not same_origin(args.url, origin):
        raise ClientError("This MCP registration points to another instance. "
                          "Refresh it with shakerscan mcp install for the selected connection.")
    if getattr(args, "remote", None):
        return mcp_remote(args)
    url = apply_default_connection(args)
    if (urllib.parse.urlsplit(url).hostname or "").lower().rstrip(".") == "pub.shakerscan.com":
        os.environ.pop(ENV_TOKEN, None)
        os.environ.pop(ENV_TOKEN_FILE, None)
    mcp = load("_mcp")
    mcp.KIT_HEADERS = _kit_headers
    source = build_source()
    mcp.SERVER_VERSION = f"client-{__version__}" + (f"+{source}" if source else "")
    return int(mcp.main())


def mcp_remote(args: argparse.Namespace) -> int:
    """``mcp --remote ENDPOINT``: a deployment's own MCP server (its discovery document names it), over
    stdio, with the connection's token from its file. Only an https endpoint on the connected origin."""
    from ._mcp_bridge import serve

    url = apply_connection(args)
    endpoint = str(args.remote).strip()
    parts = urllib.parse.urlsplit(endpoint)
    if parts.scheme != "https" or not same_origin(endpoint, url) or parts.username or parts.password:
        raise ClientError(f"--remote {endpoint}: must be an https endpoint on the connected instance ({url})")
    token = os.environ.get(ENV_TOKEN)
    if not token:
        raise ClientError("--remote needs the connection's token: run `shakerscan connect` first, or pass --token-file")
    ws = (os.environ.get(ENV_WORKSPACE) or os.environ.get(ENV_TENANT) or "").strip() or None
    return serve(endpoint, token, sys.stdin.buffer, sys.stdout.buffer, workspace=ws)


HUNT_HELP_NOTE = """\
shakerscan hunt [--url URL] [--token-file FILE] [--timeout SECONDS] <subcommand> ...
  The connection options may come before or after the subcommand; --timeout is the number of
  seconds to wait for each API answer (default 60). `shakerscan hunt budget raise <hunt> --limit
  NAME=N|+N` raises a Hunt's budget (a person's decision). The runtime Hunt CLI's own help follows.
"""


def cmd_hunt(args: argparse.Namespace) -> int:
    url = apply_connection(args)
    rest = list(args.args) or ["--help"]
    if rest and rest[0] == "--":
        rest = rest[1:]
    if rest and rest[0] in ("-h", "--help"):
        sys.stdout.write(HUNT_HELP_NOTE + "\n")
        sys.stdout.flush()
    if rest[:2] == ["budget", "raise"]:
        # A person's decision, in the person's own terminal (decisions.py).
        from .decisions import hunt_budget_raise

        return hunt_budget_raise(rest[2:], url, args.timeout)
    timeout = ["--timeout", str(args.timeout)] if args.timeout is not None else []
    cli = load("_v2_cli")
    cli.KIT_HEADERS = _kit_headers
    return int(cli.main(["--api-url", url, *timeout, "hunt", *rest]))


def cmd_approval(args: argparse.Namespace) -> int:
    """``approve``/``deny``/``knowledge``: the runtime CLI's terminal decisions, against the connected instance.

    Enterprise (a token): the person's step-up at the gateway. An open-source engine (no token):
    a y/N confirmation sent to the engine's decision route."""
    url = apply_connection(args)
    rest = list(args.args)
    if rest and rest[0] == "--":
        rest = rest[1:]
    if args.command == "approve" and "--test" in rest:
        # One touch of the person's key, nothing decided (touchtest.py).
        from .touchtest import approve_test

        return approve_test(rest, url, args.timeout)
    if any(token in ("-h", "--help") for token in rest):
        sys.stdout.write(f"shakerscan {args.command} [--url URL] [--token-file FILE] [--timeout SECONDS] ...\n"
                         "  Against the connected instance unless --url names another. Run it yourself, in your\n"
                         "  own terminal: it asks you (never an agent) for the decision.\n"
                         + ("  shakerscan approve --test: one touch of your security key on an Enterprise\n"
                            "  connection, checked by the gateway; nothing is decided.\n"
                            if args.command == "approve" else "")
                         + "\n")
        sys.stdout.flush()
    timeout = ["--timeout", str(args.timeout)] if args.timeout is not None else []
    return int(load("_v2_cli").main(["--api-url", url, *timeout, args.command, *rest]))


def _with_reason(exc: Exception) -> str:
    """The adapter's error message plus the transport reason it carries (a timeout, a refused
    connection, a certificate failure), so `doctor` says why and not only that."""
    message = str(getattr(exc, "message", None) or exc)
    if getattr(exc, "http_status", None) is not None:
        return message  # the server answered: its reason is already in the message
    reason = getattr(exc, "data", None)
    return _with_certificate_hint(f"{message}: {reason}", reason) if reason else message


def _with_certificate_hint(message: str, reason: object) -> str:
    """``message`` plus how to trust a private CA, when ``reason`` is a refused certificate."""
    return helper("_redirect_hint").with_certificate_hint(message, reason)


def cmd_record(args: argparse.Namespace) -> int:
    """``record``: a recorded browser on a target of the connected instance (``record.py``)."""
    from . import record

    url = apply_connection(args)
    try:
        return record.cmd_record(args, base_url=url, token=os.environ.get(ENV_TOKEN) or None)
    except record.RecordError as exc:
        raise ClientError(str(exc)) from None


def cmd_doctor(args: argparse.Namespace) -> int:
    url = apply_connection(args)
    mcp = load("_mcp")
    allow_remote = os.environ.get(ENV_ALLOW_REMOTE, "").strip().lower() in _TRUE
    token = os.environ.get(ENV_TOKEN, "").strip() or None
    lines = [f"client:   {client_version()}", f"api url:  {url}"]
    if not args.url and not os.environ.get(ENV_URL) is None and profile().get("url") == url:
        lines[-1] = f"api url:  {url} (saved profile in {config_dir()})"
    try:
        base_url = mcp.normalize_api_url(url, allow_remote=allow_remote)
        timeout = float(args.timeout) if args.timeout is not None else float(mcp.DEFAULT_TIMEOUT_SECONDS)
        client = mcp.ArsenalClient(base_url, timeout_seconds=timeout, api_token=token)
    except (TypeError, ValueError) as exc:
        print("\n".join(_shown(line) for line in lines + [f"error:    {exc}"]))
        return 2
    lines.append(
        "token:    set (sent as a bearer token, https only)"
        if token
        else "token:    none (fine for a local engine; an Enterprise gateway needs a service token)"
    )
    # Health and catalogue are separate facts: a reachable tool catalogue does not
    # establish that the engine is healthy, so each failure stands on its own.
    ok = True
    try:
        health = client.request_json("GET", "/health")
        status = health.get("status") if isinstance(health, dict) else None
        lines.append(f"engine:   reachable ({status or 'ok'})")
    except mcp.MCPError as exc:
        lines.append(f"engine:   {_with_reason(exc)}")
        ok = False
    try:
        tools = client.list_tools()
        hunt = sum(1 for tool in tools if str(tool.get("name", "")).startswith("shakerscan_hunt"))
        lines.append(f"mcp:      {len(tools)} tools ({len(tools) - hunt} read-only Arsenal, {hunt} Hunt)")
    except mcp.MCPError as exc:
        lines.append(f"mcp:      {_with_reason(exc)}")
        ok = False
    if token:
        try:
            me = client.request_json("GET", "/_enterprise/me")
            if isinstance(me, Mapping) and isinstance(me.get("active_tenant"), Mapping):
                at = me["active_tenant"]
                ws_name = str(at.get("name") or at.get("slug") or at.get("id") or "default")
                ws_slug = str(at.get("slug") or at.get("id") or "default")
                ws_role = str(at.get("role") or "")
                pinned_tag = " [pinned]" if me.get("pinned_tenant_id") else ""
                role_tag = f", role={ws_role}" if ws_role else ""
                lines.append(f"workspace: {ws_name} ({ws_slug}{role_tag}){pinned_tag}")
        except mcp.MCPError:
            pass
        from .decisions import touch_lines

        lines.extend(touch_lines(client))
    print("\n".join(_shown(line) for line in lines))
    if is_loopback(url) and engine_launcher() is not None:
        # For a local engine, the launcher's own `doctor` (Docker, disk, host checks) is what
        # a curl-installed user expects from this command: hand off after the connection lines.
        sys.stdout.flush()
        return run_engine(["doctor"])
    return 0 if ok else 1


def cmd_targets(args: argparse.Namespace) -> int:
    from .decisions import cmd_targets as run

    return run(args)


def cmd_locations(args: argparse.Namespace) -> int:
    """``locations``: list available execution locations (ShakerScan server + Enterprise Network Agents & pools)."""
    url = apply_connection(args)
    mcp = load("_mcp")
    allow_remote = os.environ.get(ENV_ALLOW_REMOTE, "").strip().lower() in _TRUE
    token = os.environ.get(ENV_TOKEN, "").strip() or None
    try:
        base_url = mcp.normalize_api_url(url, allow_remote=allow_remote)
        timeout = float(args.timeout) if args.timeout is not None else float(mcp.DEFAULT_TIMEOUT_SECONDS)
        client = mcp.ArsenalClient(base_url, timeout_seconds=timeout, api_token=token)
    except (TypeError, ValueError) as exc:
        raise ClientError(str(exc)) from None
    enterprise = True
    try:
        payload = client.request_json("GET", "/_enterprise/execution-locations")
    except mcp.MCPError as exc:
        if exc.http_status in {403, 404, 405}:
            enterprise = False
            payload = {
                "default": "base",
                "locations": [{
                    "id": "base",
                    "kind": "server",
                    "name": "ShakerScan Server",
                    "default": True,
                    "online": True,
                }],
            }
        else:
            raise ClientError(_with_reason(exc)) from None
    locations: list[dict[str, object]] = []
    if isinstance(payload, Mapping):
        if isinstance(payload.get("locations"), list):
            locations = [dict(item) for item in payload["locations"] if isinstance(item, Mapping)]
        else:
            base = payload.get("base")
            if isinstance(base, Mapping):
                locations.append({
                    "id": str(base.get("location") or "base"),
                    "kind": "server",
                    "name": str(base.get("name") or "ShakerScan Server"),
                    "default": True,
                    "online": True,
                    "exit_ip": base.get("exit_ip"),
                })
            for raw_pool in payload.get("pools") or ():
                if not isinstance(raw_pool, Mapping):
                    continue
                slug = str(raw_pool.get("slug") or "")
                loc_id = str(raw_pool.get("location") or (f"pool:{slug}" if slug else ""))
                if not loc_id:
                    continue
                locations.append({
                    "id": loc_id,
                    "kind": "pool",
                    "name": str(raw_pool.get("name") or slug or loc_id),
                    "region": raw_pool.get("region"),
                    "online": raw_pool.get("status") == "active",
                    "exit_ips": list(raw_pool.get("exit_ips") or ()),
                })
            for raw_agent in payload.get("agents") or ():
                if not isinstance(raw_agent, Mapping):
                    continue
                slug = str(raw_agent.get("slug") or "")
                loc_id = str(raw_agent.get("location") or slug)
                if not loc_id:
                    continue
                locations.append({
                    "id": loc_id,
                    "kind": "agent",
                    "name": str(raw_agent.get("name") or slug or loc_id),
                    "region": raw_agent.get("region"),
                    "online": raw_agent.get("status") in {"connected", "active", "online"},
                    "exit_ip": raw_agent.get("exit_ip"),
                })
    if getattr(args, "json", False):
        print(json.dumps({"enterprise": enterprise, "default": "base", "locations": locations}, indent=2, sort_keys=True))
        return 0
    if not locations:
        print("base  ShakerScan Server (default)")
        return 0
    print(f"{'LOCATION':<26} {'KIND':<8} {'STATUS':<10} {'EXIT IP':<18} NAME")
    for item in locations:
        if not isinstance(item, Mapping):
            continue
        loc_id = str(item.get("id") or "")
        kind = str(item.get("kind") or "")
        online = item.get("online")
        status = "online" if online is True else ("offline" if online is False else "ready")
        if item.get("default"):
            status = f"{status}*"
        egress = str(item.get("egress_ip") or item.get("exit_ip") or "")
        if not egress:
            ips = item.get("exit_ips") or item.get("egress_ips")
            if isinstance(ips, list) and ips:
                egress = ",".join(str(ip) for ip in ips[:2])
        name = str(item.get("name") or loc_id)
        if item.get("region"):
            name = f"{name} ({item['region']})"
        print(_shown(f"{loc_id:<26} {kind:<8} {status:<10} {(egress or '-'):<18} {name}"))
    if not enterprise:
        print("\nStandalone engine: runs use the ShakerScan Server (base). Connect to ShakerScan Enterprise to use Network Agents.")
    else:
        print("\n* default (ShakerScan Server). Pass --location <LOCATION> to `shakerscan scan` or `shakerscan hunt start`.")
    return 0


def cmd_workspaces(args: argparse.Namespace) -> int:
    """``workspaces``: list or switch Enterprise workspaces (saved in ~/.config/shakerscan/config.json)."""
    action = str(getattr(args, "action", None) or "list").strip().lower()
    target_ws = str(getattr(args, "name", None) or "").strip()
    if action in ("clear", "reset"):
        save_profile_workspace(None)
        os.environ.pop(ENV_WORKSPACE, None)
        os.environ.pop(ENV_TENANT, None)
        print("workspace: cleared (using the gateway default for your account/token)")
        return 0
    url = apply_connection(args)
    mcp = load("_mcp")
    allow_remote = os.environ.get(ENV_ALLOW_REMOTE, "").strip().lower() in _TRUE
    token = os.environ.get(ENV_TOKEN, "").strip() or None
    try:
        base_url = mcp.normalize_api_url(url, allow_remote=allow_remote)
        timeout = float(args.timeout) if args.timeout is not None else float(mcp.DEFAULT_TIMEOUT_SECONDS)
        client = mcp.ArsenalClient(base_url, timeout_seconds=timeout, api_token=token)
    except (TypeError, ValueError) as exc:
        raise ClientError(str(exc)) from None
    if not token:
        if getattr(args, "json", False):
            print(json.dumps({"enterprise": False, "active_tenant": {"id": "default", "slug": "default", "name": "Default Workspace"}, "tenants": []}, indent=2))
            return 0
        print("Open-source engine: single default workspace (workspaces are an Enterprise feature).")
        return 0
    try:
        payload = client.request_json("GET", "/_enterprise/tenants")
    except mcp.MCPError as exc:
        if exc.http_status == 403 and client.workspace and action in ("list", "use"):
            # Recover gracefully if a previously saved workspace was archived or revoked.
            fallback_client = mcp.ArsenalClient(base_url, timeout_seconds=timeout, api_token=token, workspace="")
            try:
                payload = fallback_client.request_json("GET", "/_enterprise/tenants")
            except mcp.MCPError as fallback_exc:
                raise ClientError(f"failed to load workspaces from {url}: {_with_reason(fallback_exc)}") from None
        elif exc.http_status in {404, 405}:
            if getattr(args, "json", False):
                print(json.dumps({"enterprise": False, "active_tenant": {"id": "default", "slug": "default", "name": "Default Workspace"}, "tenants": []}, indent=2))
                return 0
            print("Open-source engine: single default workspace (workspaces are an Enterprise feature).")
            return 0
        else:
            raise ClientError(f"failed to load workspaces from {url}: {_with_reason(exc)}") from None
    tenants_list = payload.get("tenants") if isinstance(payload, Mapping) else []
    active = payload.get("active_tenant") if isinstance(payload, Mapping) else {}
    if not isinstance(tenants_list, list):
        tenants_list = []
    if not isinstance(active, Mapping):
        active = {}
    if action == "use":
        if not target_ws:
            raise ClientError("usage: shakerscan workspaces use <slug-or-id> (or `shakerscan workspaces clear`)")
        wanted = target_ws.lower()
        chosen = next(
            (
                t
                for t in tenants_list
                if isinstance(t, Mapping)
                and (str(t.get("slug") or "").lower() == wanted or str(t.get("id") or "").lower() == wanted)
            ),
            None,
        )
        if chosen is None:
            names = ", ".join(str(t.get("slug") or t.get("id") or "") for t in tenants_list if isinstance(t, Mapping))
            raise ClientError(
                f"workspace '{target_ws}' is not accessible to this token"
                + (f" (accessible: {names})" if names else "")
            )
        slug_val = str(chosen.get("slug") or chosen.get("id") or "")
        saved_profile = profile()
        if saved_profile.get("url") and not same_origin(saved_profile["url"], url):
            raise ClientError(
                f"saved connection points to {saved_profile['url']}, not {url}; "
                "run `shakerscan connect` for this instance first or pass `--workspace` / `SHAKERSCAN_WORKSPACE` per command"
            )
        if saved_profile.get("url") and not saved_profile.get("token_file") and getattr(args, "token_file", None):
            raise ClientError(
                "saved connection has no token; run `shakerscan connect` with your token before saving a default workspace"
            )
        save_profile_workspace(None if slug_val == "default" else slug_val)
        if getattr(args, "json", False):
            print(json.dumps({"active_tenant": dict(chosen), "saved_workspace": None if slug_val == "default" else slug_val}, indent=2))
            return 0
        print(f"active workspace: {_shown(chosen.get('name', slug_val))} ({_shown(slug_val)}, role={_shown(chosen.get('role', ''))})")
        return 0
    if action == "current":
        if getattr(args, "json", False):
            print(json.dumps({"active_tenant": dict(active), "saved_workspace": profile().get("workspace")}, indent=2))
            return 0
        print(f"{_shown(active.get('name', 'Default Workspace'))} ({_shown(active.get('slug', 'default'))}, role={_shown(active.get('role', ''))})")
        return 0
    if action != "list":
        raise ClientError(f"unknown workspaces action '{action}'; use: list, use <slug>, current, or clear")
    if getattr(args, "json", False):
        print(json.dumps({"enterprise": True, "active_tenant": dict(active), "tenants": tenants_list, "saved_workspace": profile().get("workspace")}, indent=2))
        return 0
    active_id = str(active.get("id") or "")
    print(f"{'SLUG':<24} {'ROLE':<14} {'ID':<22} NAME")
    for item in tenants_list:
        if not isinstance(item, Mapping):
            continue
        tid = str(item.get("id") or "")
        slug_val = str(item.get("slug") or tid)
        mark = "*" if tid == active_id else " "
        role = str(item.get("role") or "")
        name = str(item.get("name") or slug_val)
        print(_shown(f"{mark} {slug_val:<22} {role:<14} {tid:<22} {name}"))
    print("\n* active workspace. Switch with `shakerscan workspaces use <SLUG>` or override per command with `--workspace <SLUG>` (`--tenant <SLUG>` on `agent` commands) / `SHAKERSCAN_WORKSPACE=<SLUG>`.")
    return 0


COMMANDS = {
    "version": cmd_version,
    "targets": cmd_targets,
    "locations": cmd_locations,
    "workspaces": cmd_workspaces,
    "workspace": cmd_workspaces,
    "mcp": cmd_mcp,
    "hunt": cmd_hunt,
    "approve": cmd_approval,
    "deny": cmd_approval,
    "knowledge": cmd_approval,
    "secrets": cmd_approval,
    "credentials": cmd_approval,
    "doctor": cmd_doctor,
    "connect": cmd_connect,
    "disconnect": cmd_disconnect,
    "agent": cmd_agent,
    "api": cmd_api,
    "catalog": cmd_catalog,
    "evidence": cmd_evidence,
    "scan": cmd_scan,
    "check": cmd_check,
    "record": cmd_record,
}

# Commands that forward their arguments to a runtime CLI after the connection options.
FORWARDING_COMMANDS = ("api", "catalog", "scan", "evidence", "hunt", "approve", "deny", "knowledge", "secrets", "credentials")
_CONNECTION_OPTIONS = ("--url", "--token-file", "--timeout", "--workspace", "--tenant")


def split_connection_options(tokens: Sequence[str]) -> tuple[list[str], list[str]]:
    """Split the leading client-owned options from the arguments a forwarding command passes on.

    The first token that is not a connection option (or -h/--help) starts the forwarded part, so
    an option that follows the target, such as the scan CLI's own flags, is always forwarded.
    """
    tokens = list(tokens)
    own: list[str] = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token in ("-h", "--help"):
            own.append(token)
            index += 1
        elif token in _CONNECTION_OPTIONS:
            own.extend(tokens[index:index + 2])
            index += 2
        elif token.split("=", 1)[0] in _CONNECTION_OPTIONS:
            own.append(token)
            index += 1
        else:
            break
    return own, tokens[index:]


def extract_connection_options(tokens: Sequence[str]) -> tuple[list[str], list[str]]:
    """``hunt``: take the client's connection options from anywhere before a ``--``.

    The runtime Hunt CLI has no --url, --token-file or --timeout of its own, so
    `shakerscan hunt get ID --timeout 120` means the client's option. Everything from a ``--``
    on is forwarded untouched."""
    own: list[str] = []
    forwarded: list[str] = []
    tokens = list(tokens)
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token == "--":
            forwarded.extend(tokens[index:])
            break
        if token in _CONNECTION_OPTIONS and index + 1 < len(tokens):
            own.extend(tokens[index:index + 2])
            index += 2
            continue
        if token.split("=", 1)[0] in _CONNECTION_OPTIONS and "=" in token:
            own.append(token)
        else:
            forwarded.append(token)
        index += 1
    return own, forwarded


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shakerscan",
        description="ShakerScan client: the MCP adapter and Hunt CLI for a ShakerScan instance.",
        epilog=(
            "Any other subcommand (start, stop, status, restart, ...) runs the local engine from "
            f"{ENV_HOME} (default ~/.shakerscan) when it is installed: {INSTALL_ONE_LINER}"
        ),
    )
    parser.add_argument("--version", action="version", version=f"shakerscan client {client_version()}")
    commands = parser.add_subparsers(dest="command", metavar="command")

    def connection(sub: argparse.ArgumentParser) -> None:
        sub.add_argument(
            "--url",
            help=(
                f"ShakerScan API origin, e.g. https://scanner.example.com (default: ${ENV_URL}, else "
                f"the saved profile from `shakerscan connect`, else {DEFAULT_API_URL}); an explicit "
                "--url authorizes a remote origin"
            ),
        )
        sub.add_argument(
            "--token-file",
            help=(
                "file holding a service token, sent as a bearer token over https only "
                f"(default: ${ENV_TOKEN_FILE}, else ${ENV_TOKEN}); never printed, never on argv"
            ),
        )
        sub.add_argument("--timeout", type=positive_seconds, help="seconds per API request (default 20)")
        sub.add_argument(
            "--workspace",
            "--tenant",
            dest="tenant",
            metavar="WORKSPACE",
            help=f"Enterprise workspace slug or ID (default: ${ENV_WORKSPACE}, else saved workspace, else gateway default)",
        )

    connect = commands.add_parser(
        "connect",
        help=(
            "save the instance every command then uses: an Enterprise connect link (or address "
            "plus token), or an open-source engine's address with no token; then check it"
        ),
    )
    connect.add_argument(
        "target",
        help=(
            "the connect link; an https instance address, to be prompted for a token; or an "
            "open-source engine's address such as http://192.168.1.50:8080 (as printed by "
            "`shakerscan start --lan`), saved with no token"
        ),
    )
    connect.add_argument(
        "--no-token",
        action="store_true",
        help="the address is an open-source engine without a login (implied for http://)",
    )
    connect.add_argument("--ui-url", help="save a separate browser origin for Scan links, e.g. http://127.0.0.1:13000")
    connect.add_argument("--claude", action="store_true", help="also register `shakerscan mcp` in Claude Code (user scope)")
    connect.add_argument("--token-stdin", action="store_true", help="read the token from standard input instead of a prompt")
    connect.add_argument("--workspace", "--tenant", dest="tenant", metavar="WORKSPACE",
                         help="Enterprise workspace slug or ID to save as default for this connection")
    connect.add_argument("--timeout", type=positive_seconds, help="seconds per request (default 20)")
    commands.add_parser("disconnect", help="forget the saved instance and delete its token file")
    agent = commands.add_parser(
        "agent",
        help=(
            "start Codex, Claude Code, OpenCode, Pi, OMP or Antigravity (agy) in the ShakerScan agent "
            "workspace (shorthand: `shakerscan <agent>`, e.g. `shakerscan opencode`)"
        ),
    )
    agent.add_argument("agent", nargs="?", choices=AGENTS, help="which agent (default: the first one installed)")
    agent.add_argument(
        "--url",
        help=(
            "an open-source engine's API origin, e.g. http://192.168.1.50:8080 as printed by "
            f"`shakerscan start --lan` on the server (default: the saved connection, else ${ENV_URL}); "
            "no token and no per-person identity, so only on a trusted network"
        ),
    )
    agent.add_argument("--target", metavar="TARGET-ID",
                       help="start from this target (its id, as the ShakerScan UI prints it): the agent is told to "
                            "work on it")
    agent.add_argument("--saved-action", metavar="ACTION-ID",
                       help="with --target: start by running this saved action of the target in a Hunt")
    agent.add_argument("--workspace", help="workspace directory (default: ~/.local/share/shakerscan/agent)")
    agent.add_argument("--tenant", metavar="WORKSPACE",
                       help=f"Enterprise workspace slug or ID for this agent session (default: ${ENV_WORKSPACE} or saved workspace)")
    agent.add_argument("--here", action="store_true", help="use the current directory as the workspace")
    agent.add_argument("--no-launch", action="store_true", help="prepare the workspace and print how to start")
    agent.add_argument(
        "--allow", action="append", default=[], metavar="BOUND",
        help=(
            "pre-authorize the agent's Hunts within this bound (repeatable): budget.raise:2x, "
            "credential.use:<targets>, target.authorize:<patterns>, capability:state-changing, "
            "capability:active-testing, login.use:<saved-login-id> (lets the agent sign in with that "
            "saved login when it asks). Enterprise asks for your step-up once, before the agent starts"
        ),
    )
    agent.add_argument("--account", help="Enterprise step-up for --allow: your sign-in name")
    agent.add_argument("--method", choices=("totp", "security_key", "sso"), help="Enterprise step-up method for --allow")
    agent.add_argument("--timeout", type=positive_seconds, help="seconds per request for the --allow step-up (default 60)")
    catalog = commands.add_parser(
        "catalog",
        help="what the instance can do and how an agent drives it: catalog [overview|mcp_tools|cli|rest|hunt|"
             "permissions|person_decisions|arsenal|authentication] [--area A] [--search S] [--json]",
    )
    connection(catalog)
    catalog.add_argument("args", nargs=argparse.REMAINDER, help="the section and its options (`catalog --help`)")
    api = commands.add_parser("api", help="call the instance's API: METHOD PATH [JSON] (the agent kit's one way in)")
    connection(api)
    api.add_argument("args", nargs=argparse.REMAINDER, help="METHOD PATH [JSON]")
    scan = commands.add_parser("scan", help="submit and follow scans on the connected instance (the runtime's scan CLI)")
    connection(scan)
    scan.add_argument(
        "args", nargs=argparse.REMAINDER,
        help="the scan CLI's arguments: TARGET [options]; `shakerscan scan --help` lists them",
    )
    evidence = commands.add_parser(
        "evidence",
        help="export evidence from the connected instance: evidence export [--scan-id ID | --finding-id ID] "
             "[--format manifest|json|zip] [--output FILE]",
    )
    connection(evidence)
    evidence.add_argument("args", nargs=argparse.REMAINDER, help="export and its options (`evidence export --help`)")
    check = commands.add_parser(
        "check",
        help="run a free bounded public posture check via https://pub.shakerscan.com (no engine or account)",
    )
    check.add_argument("target", help="public domain, IP address or http(s) URL, e.g. example.com or 1.1.1.1")
    check.add_argument("--path", help="URL path for the CORS probe (default /); a URL target's path is used when given")
    check.add_argument("--dkim-selector", help="DKIM selector to check, e.g. google or selector1")
    check.add_argument("--json", action="store_true", help="print the public service JSON response")
    check.add_argument("--timeout", type=positive_seconds, help="seconds to wait for the public service (default 20)")
    mcp = commands.add_parser(
        "mcp",
        help="run MCP against the configured/local ShakerScan instance; with none configured, use the public service. "
             "`shakerscan mcp install <agent>` registers it in an agent permanently (also: uninstall, status)",
    )
    connection(mcp)
    mcp.add_argument("--remote", metavar="ENDPOINT",
                     help="serve a deployment's own MCP server (as its /.well-known/shakerscan names it) over stdio, "
                          "with the connection's token from its file; `shakerscan agent` registers it")
    hunt = commands.add_parser(
        "hunt",
        help="scripted Hunt lifecycle: start, get, list, query, call, candidate, verify, finish, cancel, resume",
    )
    connection(hunt)
    hunt.add_argument(
        "args",
        nargs=argparse.REMAINDER,
        help="the hunt subcommand and its options (`shakerscan hunt --help` lists the subcommands)",
    )
    for name, text in (
        ("approve", "allow a Hunt permission request in your own terminal: Enterprise with your TOTP code or "
                    "security key, an open-source engine with a y/N; --all-pending, --watch; --test: one "
                    "touch of your security key, nothing decided"),
        ("deny", "deny a Hunt permission request in your own terminal"),
    ):
        approval = commands.add_parser(name, help=text)
        connection(approval)
        approval.add_argument("args", nargs=argparse.REMAINDER, help="<request-id> | --all-pending [--hunt ID] ...")
    knowledge = commands.add_parser(
        "knowledge",
        help="review proposed changes to target instructions and saved actions in your own terminal, and continue "
             "a target after its latest release: knowledge review [target] [--accept ID | --reject ID], "
             "knowledge continue <target> [--refresh], knowledge release <target> [--label L], "
             "knowledge measures <target>",
    )
    connection(knowledge)
    knowledge.add_argument("args", nargs=argparse.REMAINDER,
                           help="review [target-id] [--accept ID | --reject ID] | show | changes | continue | "
                                "measures | usage | release | releases | dismiss | reopen")
    secrets = commands.add_parser(
        "secrets",
        help="secrets discovered on a target: secrets list <target> (never values), revoke|reactivate|expiry, "
             "grant|ungrant --to <target>, promote, reveal (reveal, grant and promote are yours to decide, in "
             "your own terminal)",
    )
    connection(secrets)
    secrets.add_argument("args", nargs=argparse.REMAINDER,
                         help="list | revoke | reactivate | expiry | grant | ungrant | promote | reveal ...")
    credentials = commands.add_parser(
        "credentials",
        help="manage encrypted target credentials: credentials list [--target URL], create, edit <id> "
             "[--endpoint /login] [--allow-all-capabilities], rotate <id>, share|unshare <id> --target URL, test <id>",
    )
    connection(credentials)
    credentials.add_argument("args", nargs=argparse.REMAINDER,
                             help="list | create | edit | rotate | share | unshare | test ...")
    from .decisions import add_parser as add_targets_parser
    from .record import add_parser as add_record_parser

    add_targets_parser(commands, connection)
    add_record_parser(commands, connection)
    locations = commands.add_parser(
        "locations",
        help="list execution locations (ShakerScan server and any connected Enterprise Network Agents / egress pools with Exit IPs)",
    )
    connection(locations)
    locations.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    for ws_cmd in ("workspaces", "workspace"):
        ws_parser = commands.add_parser(
            ws_cmd,
            help="list or select the active ShakerScan Enterprise workspace: workspaces [list | use <slug> | current | clear]",
        )
        connection(ws_parser)
        ws_parser.add_argument("action", nargs="?", default="list", help="list (default), use, current, or clear")
        ws_parser.add_argument("name", nargs="?", help="workspace slug or ID (with `use`)")
        ws_parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    commands.add_parser(
        "ssh",
        help="discover ~/.ssh/config hosts, open an ssh -L engine tunnel, or run a zero-secret ssh -R loopback relay",
    )
    doctor = commands.add_parser(
        "doctor",
        help=(
            "check the connection: URL rules, token transport, engine reachability, MCP tool catalogue; "
            "for a local engine, then run the launcher's own host checks"
        ),
    )
    connection(doctor)
    commands.add_parser("version", help="print the client version")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "help":
        argv = ["--help"]
    if argv and argv[0] in AGENTS:
        argv = ["agent", *argv]
    if argv and argv[0] not in CLIENT_COMMANDS and not argv[0].startswith("-"):
        if argv[0] == "status" and engine_launcher() is None and profile().get("url"):
            # No engine on this machine but a connected instance: status means the instance.
            return main(["doctor", *argv[1:]])
        return run_engine(argv)
    if argv[:1] == ["ssh"]:
        from . import _ssh_relay

        try:
            return _ssh_relay.main(argv[1:])
        except ClientError as exc:
            sys.stderr.write(f"shakerscan: {_shown(exc, multiline=True)}\n")
            return exc.exit_code
    if argv[:1] == ["mcp"] and len(argv) > 1 and argv[1] in ("install", "uninstall", "status"):
        # Registering the server in an agent (_mcp_install); `shakerscan mcp` alone runs it.
        from . import _mcp_install

        try:
            return _mcp_install.main(argv[1:])
        except ClientError as exc:
            sys.stderr.write(f"shakerscan: {_shown(exc, multiline=True)}\n")
            return exc.exit_code
    parser = build_parser()
    if argv and argv[0] in FORWARDING_COMMANDS:
        # argparse.REMAINDER rejects a forwarded option in first place, so
        # `shakerscan scan --budget-profile fast URL` failed unless `--` came first.
        # Only the leading connection options are the client's; the rest is forwarded as is.
        own, forwarded = split_connection_options(argv[1:])
        if argv[0] in {"api", "catalog", "scan", "evidence", "hunt", "approve", "deny", "knowledge", "secrets", "credentials"}:
            # The runtime CLI's own options and subcommands are what `scan --help` and
            # `hunt --help` should list; the wrapper's usage named none of them.
            if any(token in ("-h", "--help") for token in own):
                own = [token for token in own if token not in ("-h", "--help")]
                forwarded = ["--help", *forwarded]
        if argv[0] in {"scan", "catalog", "evidence", "hunt", "approve", "deny", "knowledge", "secrets", "credentials"}:
            extra, forwarded = extract_connection_options(forwarded)
            own += extra
        args = parser.parse_args([argv[0], *own])
        args.args = forwarded
    else:
        args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0
    try:
        return COMMANDS[args.command](args)
    except ClientError as exc:
        sys.stderr.write(f"shakerscan: {_shown(exc, multiline=True)}\n")
        return exc.exit_code
