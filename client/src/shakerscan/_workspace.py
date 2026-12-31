"""The agent workspace's configuration: merged, never rewritten, never written through a link.

L3: re-running ``shakerscan agent`` rewrote the agents' configuration from scratch and dropped
what the person had added (OpenCode's ``permission`` block with their bash deny-list, Claude Code
``permissions``, other MCP servers). The client now owns only its parts of each file and merges
them into what is there; every other key is kept, and the command says so.

B2: the kit was copied with ``copytree(dirs_exist_ok=True)``, which writes through symbolic
links, so a link planted under ``.claude/`` (an agent can write the workspace) made the client
overwrite, and make executable, a file outside it. Nothing is written while any path the client
writes is a link, or while ``.claude/`` holds one.

What an agent may have written is made visible, not blocked: the security-relevant parts of the
configuration (permissions, plugins, providers, other MCP servers, instructions, hooks) are
fingerprinted at each launch, and the next launch lists exactly what changed in between, hook
command lines included. The fingerprint and the list of files and hook entries the kit wrote live
in the client's own configuration directory, never in the workspace (N1); the kit's own stale
files and hook entries are removed or replaced on a refresh, and the person's files are left
alone. Every write is a new file renamed into place through directories opened without following
links (N2), so neither a symbolic nor a hard link is ever written through.

Codex keeps its MCP servers in its own configuration (``codex mcp add`` replaces only the
``shakerscan`` entry); Pi runs with ``--no-approve`` plus explicit skill/template flags and
reads user-level MCP from ``~/.pi/agent/mcp.json`` (``shakerscan mcp install pi``); OMP writes
its native project config at ``.omp/mcp.json``.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import stat
import tempfile
import uuid
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

OPENCODE_BOOTSTRAP_INSTRUCTION = "skills/opencode-bootstrap.md"
LEGACY_HUNT_SKILL_INSTRUCTION = "skills/hunt/SKILL.md"
HUNT_SKILL_INSTRUCTION = LEGACY_HUNT_SKILL_INSTRUCTION
_DEFAULT_OPENCODE_INSTRUCTIONS = (OPENCODE_BOOTSTRAP_INSTRUCTION, LEGACY_HUNT_SKILL_INSTRUCTION)
_MANAGED_OPENCODE_INSTRUCTIONS = frozenset(_DEFAULT_OPENCODE_INSTRUCTIONS)
OPENCODE_SCHEMA = "https://opencode.ai/config.json"
STATE_SCHEMA = "shakerscan-workspace/v1"
# Paths written for every agent. OMP's native configuration is checked separately when managed.
WRITTEN_PATHS = ("skills", ".claude", "AGENTS.md", ".mcp.json", "opencode.json")
OMP_CONFIG = ".omp/mcp.json"
SCANNED_DIRECTORIES = (".claude", "skills")
_SECRET_PATH = re.compile(r"(api[_-]?key|token|secret|passw|authorization|credential|cookie)", re.IGNORECASE)
_DISPLAY_CHARS = 200


class WorkspaceError(Exception):
    """A workspace the client will not write into; nothing was written."""


# --- the workspace, opened without following links ---------------------------------------------

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
# Directory-relative calls (openat, mkdirat, renameat, unlinkat) make every step of a write
# refuse a link; without them (Windows) the paths are used, after refuse_links.
SAFE_CALLS = bool(_NOFOLLOW and _DIRECTORY and os.open in os.supports_dir_fd
                  and os.mkdir in os.supports_dir_fd and os.unlink in os.supports_dir_fd)


def _parts(relative: str) -> list[str]:
    parts = PurePosixPath(relative).parts
    if not parts or PurePosixPath(relative).is_absolute() or any(part in {"", ".", ".."} for part in parts) \
            or "\\" in relative or PurePosixPath(relative).as_posix() != relative:
        raise WorkspaceError(f"{relative!r} is not a path inside the workspace")
    return list(parts)


def _private_directory(fd: int) -> None:
    """D4: the workspace holds Hunt notes and records; every directory in it is the owner's
    alone (0700), as the workspace itself is. A directory an older client made 0755 is tightened
    when it is next written through; one owned by someone else is left as it is."""
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:
        return
    with contextlib.suppress(OSError):
        status = os.fstat(fd)
        if status.st_uid == geteuid() and status.st_mode & 0o077:
            os.fchmod(fd, status.st_mode & 0o700)


def _private_path(path: Path) -> None:
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:
        return
    status = path.lstat()
    if stat.S_ISDIR(status.st_mode) and status.st_uid == geteuid() and status.st_mode & 0o077:
        os.chmod(path, status.st_mode & 0o700)


class Root:
    """A workspace directory. Every file is written as a new file (a fresh inode, its mode set
    before it is renamed into place), so a hard link at the destination is replaced, never
    written through; every directory on the way is opened with O_NOFOLLOW, so a component
    swapped for a symbolic link after refuse_links is refused, not followed (N2)."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def _directory(self, parts: Sequence[str], *, create: bool) -> int:
        fd = os.open(self.path, os.O_RDONLY | _DIRECTORY)
        try:
            for index, part in enumerate(parts):
                if create:
                    with contextlib.suppress(FileExistsError):
                        os.mkdir(part, 0o700, dir_fd=fd)
                try:
                    child = os.open(part, os.O_RDONLY | _DIRECTORY | _NOFOLLOW, dir_fd=fd)
                except FileNotFoundError:
                    raise
                except OSError as exc:
                    where = "/".join(parts[:index + 1])
                    raise WorkspaceError(
                        f"{self.path / where} is not a plain directory (a symbolic link?); nothing more "
                        "was written there") from exc
                if create:
                    _private_directory(child)
                os.close(fd)
                fd = child
        except BaseException:
            os.close(fd)
            raise
        return fd

    def write(self, relative: str, data: bytes, mode: int = 0o644) -> None:
        parts = _parts(relative)
        if not SAFE_CALLS:
            target = self.path.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            for index in range(1, len(parts)):
                with contextlib.suppress(OSError):
                    _private_path(self.path.joinpath(*parts[:index]))
            fd, name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
                os.chmod(name, mode)
                os.replace(name, target)
            except BaseException:
                Path(name).unlink(missing_ok=True)
                raise
            return
        directory = self._directory(parts[:-1], create=True)
        temporary = f".{parts[-1]}.{uuid.uuid4().hex}.tmp"
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600, dir_fd=directory)
            try:
                view = memoryview(data)
                while view:
                    view = view[os.write(fd, view):]
                os.fchmod(fd, mode)
            finally:
                os.close(fd)
            os.rename(temporary, parts[-1], src_dir_fd=directory, dst_dir_fd=directory)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(temporary, dir_fd=directory)
            raise
        finally:
            os.close(directory)

    def read(self, relative: str, *, replacing_managed: bool = False) -> bytes | None:
        """The file's bytes, None when it is not there; a link is refused, never followed."""
        parts = _parts(relative)
        if not SAFE_CALLS:
            target = self.path.joinpath(*parts)
            if replacing_managed and target.is_file() and target.lstat().st_nlink > 1:
                return None
            return target.read_bytes() if target.is_file() and not target.is_symlink() else None
        try:
            directory = self._directory(parts[:-1], create=False)
        except FileNotFoundError:
            return None
        try:
            fd = os.open(parts[-1], os.O_RDONLY | _NOFOLLOW, dir_fd=directory)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise WorkspaceError(f"{self.path / relative} is not a plain file (a symbolic link?)") from exc
        finally:
            os.close(directory)
        with os.fdopen(fd, "rb") as handle:
            # Never import a linked file's contents into the workspace or its backup.
            # Root.write replaces just the managed name with a fresh inode.
            if replacing_managed and os.fstat(handle.fileno()).st_nlink > 1:
                return None
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise WorkspaceError(f"{self.path / relative} is not a plain file")
            return handle.read()

    def unlink(self, relative: str) -> None:
        parts = _parts(relative)
        if not SAFE_CALLS:
            self.path.joinpath(*parts).unlink()
            return
        directory = self._directory(parts[:-1], create=False)
        try:
            os.unlink(parts[-1], dir_fd=directory)  # removes the name; never follows a link
        finally:
            os.close(directory)

    def rename(self, relative: str, name: str) -> None:
        """Rename ``relative`` to ``name`` in the same directory (the entry itself, not a target)."""
        parts = _parts(relative)
        if not SAFE_CALLS:
            source = self.path.joinpath(*parts)
            os.replace(source, source.with_name(name))
            return
        directory = self._directory(parts[:-1], create=False)
        try:
            os.rename(parts[-1], name, src_dir_fd=directory, dst_dir_fd=directory)
        finally:
            os.close(directory)


# --- links -------------------------------------------------------------------------------------


def refuse_links(workspace: Path) -> None:
    """Refuse, before any write, a workspace where a path the client writes is a symbolic link
    or a hard-linked file (the fail-early check; Root makes each write safe on its own)."""
    links: list[str] = []
    directories: list[str] = []

    def check(path: Path) -> None:
        info = path.lstat()
        if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)):
            raise WorkspaceError(f"Cannot prepare workspace with special file {path}")
        if stat.S_ISLNK(info.st_mode) or stat.S_ISREG(info.st_mode) and info.st_nlink > 1:
            links.append(path.relative_to(workspace).as_posix())

    for name in WRITTEN_PATHS:
        path = workspace / name
        if not path.exists() and not path.is_symlink():
            continue
        check(path)
        if path.is_symlink():
            continue
        if name in {".mcp.json", "opencode.json", "AGENTS.md"} and path.is_dir():
            directories.append(name)
        elif name in SCANNED_DIRECTORIES and path.is_dir():
            for root, folders, files in os.walk(path, followlinks=False):
                for entry in [*folders, *files]:
                    check(Path(root) / entry)
    if links:
        raise WorkspaceError(
            f"{workspace} has symbolic or hard links where shakerscan writes the agent kit: "
            f"{', '.join(sorted(links))}. Writing through them would change files outside the workspace "
            "(an agent can plant such a link). Remove them and run `shakerscan agent` again; nothing was written."
        )
    if directories:
        raise WorkspaceError(
            f"{workspace}: {', '.join(directories)} should be a file but is a directory. Move it away and "
            "run `shakerscan agent` again; nothing was written."
        )


def refuse_omp_links(workspace: Path) -> None:
    """Check only the native paths we own, before reading or rewriting an OMP configuration."""
    config = workspace / OMP_CONFIG
    for path in (config.parent, config):
        try:
            info = path.lstat()
        except FileNotFoundError:
            return
        if stat.S_ISLNK(info.st_mode) or (stat.S_ISREG(info.st_mode) and info.st_nlink > 1):
            raise WorkspaceError(f"Cannot prepare OMP with a symbolic or hard link at {path}")
        if path == config.parent and not stat.S_ISDIR(info.st_mode):
            raise WorkspaceError(f"Cannot prepare OMP: {path} must be a directory")
        if path == config and not stat.S_ISREG(info.st_mode):
            raise WorkspaceError(f"Cannot prepare OMP: {path} must be a plain file")


# --- reading and writing JSON (and OpenCode's JSONC) -------------------------------------------


def _strip_jsonc(text: str) -> str:
    """``text`` without // and /* */ comments and trailing commas; string contents untouched."""
    out: list[str] = []
    pending_comma = False
    index, length = 0, len(text)
    while index < length:
        char = text[index]
        if char == '"':
            end = index + 1
            while end < length and text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            if pending_comma:
                out.append(",")
                pending_comma = False
            out.append(text[index:end + 1])
            index = end + 1
        elif text.startswith("//", index):
            newline = text.find("\n", index)
            index = length if newline < 0 else newline
        elif text.startswith("/*", index):
            close = text.find("*/", index + 2)
            index = length if close < 0 else close + 2
        elif char == ",":
            if pending_comma:
                out.append(",")
            pending_comma = True  # written only if something other than } or ] follows
            index += 1
        elif char.isspace():
            out.append(char)
            index += 1
        else:
            if pending_comma and char not in "}]":
                out.append(",")
            pending_comma = False
            out.append(char)
            index += 1
    if pending_comma:
        out.append(",")
    return "".join(out)


def _parse(text: str) -> tuple[Any, bool]:
    """(value, was JSONC); raises ValueError when it is neither JSON nor JSONC."""
    try:
        return json.loads(text), False
    except ValueError:
        return json.loads(_strip_jsonc(text)), True


def _backup_name(label: str) -> str:
    return f".shakerscan-{label.replace('/', '-')}-{uuid.uuid4().hex[:8]}.bak"


def read_config(root: Root, relative: str, notes: list[str]) -> dict:
    """The JSON object in ``relative`` ({} when there is none). JSONC (comments, trailing commas)
    is read, and its original is kept beside it because the comments cannot be written back; a
    file that is neither is moved aside with the reason, never silently overwritten."""
    raw = root.read(relative)
    if raw is None:
        return {}
    try:
        loaded, jsonc = _parse(raw.decode("utf-8"))
        reason = "" if isinstance(loaded, dict) else "it is JSON but not an object"
    except UnicodeDecodeError:
        loaded, jsonc, reason = None, False, "it is not UTF-8 text"
    except ValueError as exc:
        loaded, jsonc, reason = None, False, f"it is not valid JSON or JSONC ({exc})"
    parent = relative.rpartition("/")[0]
    if reason:
        name = _backup_name(f"unreadable-{relative}")
        root.rename(relative, name)
        notes.append(f"moved:     {relative}: {reason}, so it was moved to {name} and written afresh")
        return {}
    if jsonc:
        name = _backup_name(f"jsonc-{relative}")
        root.write(f"{parent}/{name}" if parent else name, raw, 0o600)
        notes.append(f"note:      {relative} has comments or trailing commas; it is written back as plain JSON "
                     f"without them, and the original is kept as {name}")
    return loaded


def write_config(root: Root, relative: str, config: Mapping) -> None:
    # The native file can contain credentials for other servers. Set the private mode before rename.
    mode = 0o600 if relative == OMP_CONFIG else 0o644
    root.write(relative, (json.dumps(config, indent=2) + "\n").encode("utf-8"), mode)


# --- the client's record of a workspace (outside it) -------------------------------------------


def state_path(state_directory: Path, workspace: Path) -> Path:
    """Where the client keeps what it knows about ``workspace``: under its own configuration
    directory, keyed by the workspace's real path. N1: kept inside the workspace, an agent could
    edit it to have the client delete any file it names, drop the person's hooks as "the kit's",
    or hide its own changes from the next launch's report."""
    key = hashlib.sha256(str(workspace.resolve()).encode("utf-8")).hexdigest()[:32]
    return state_directory / f"{key}.json"


def _valid_state(state: Any, workspace: Path) -> bool:
    if not isinstance(state, dict) or state.get("schema_version") != STATE_SCHEMA:
        return False
    if state.get("workspace") != str(workspace.resolve()):
        return False
    files = state.get("kit_files", {})
    hooks = state.get("kit_hooks", {})
    security = state.get("security", {})
    if not isinstance(files, dict) or not isinstance(hooks, dict) or not isinstance(security, dict):
        return False
    target = (workspace / ".claude").resolve()
    for relative, digest in files.items():
        try:
            _parts(relative)
        except WorkspaceError:
            return False
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            return False
        if not str((target / relative).resolve()).startswith(str(target) + os.sep):
            return False
    if not all(isinstance(groups, list) for groups in hooks.values()):
        return False
    return all(isinstance(item, list) and len(item) == 2 and all(isinstance(part, str) for part in item)
               for item in security.values())


def _prepared_before(workspace: Path) -> bool:
    """Whether the client prepared ``workspace`` before (its MCP registration is there)."""
    for name, key in (("opencode.json", "mcp"), (".mcp.json", "mcpServers")):
        try:
            config, _ = _parse((workspace / name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(config, dict) and isinstance(config.get(key), dict) and "shakerscan" in config[key]:
            return True
    return False


def load_state(path: Path, workspace: Path, notes: list[str]) -> dict:
    """The record of the last launch in ``workspace``; anything unexpected in it (a path that is
    not inside ``.claude/``, a malformed entry) and the whole record is treated as absent. For a
    workspace the client prepared before, a missing or invalid record is said plainly: what
    changed since the last launch cannot be checked this time."""
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        if _prepared_before(workspace):
            notes.append("note:      changes since the last launch could not be checked (record missing: "
                         f"{path}); this launch records the settings for the next one")
        return {}
    except (OSError, ValueError):
        state = None
    if _valid_state(state, workspace):
        return state
    notes.append("note:      changes since the last launch could not be checked (record invalid: "
                 f"{path}); it was ignored, and this launch records the settings for the next one")
    return {}


def save_state(path: Path, workspace: Path, state: Mapping) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps({"schema_version": STATE_SCHEMA, "workspace": str(workspace.resolve()),
                                     **state}, indent=2) + "\n")
        os.replace(name, path)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise


# --- moving to the XDG locations ---------------------------------------------------------------


def _same_record(source: Path, target: Path) -> bool:
    """Whether ``target`` already is ``source``: the same file (a launch stopped between the link
    and the unlink) or, after a copy, the same bytes."""
    try:
        a, b = source.lstat(), target.lstat()
        if not stat.S_ISREG(a.st_mode) or not stat.S_ISREG(b.st_mode):
            return False
        if (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino):
            return True
        return a.st_size == b.st_size and source.read_bytes() == target.read_bytes()
    except OSError:
        return False


def _complete_record(path: Path) -> bool:
    """Whether ``path`` is a plain file holding a whole record (a JSON object), not one a copy
    left empty or cut short."""
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            return False
        return isinstance(json.loads(path.read_bytes()), dict)
    except (OSError, ValueError):
        return False


def _incomplete_record(path: Path) -> bool:
    """Whether ``path`` is a plain file that is not a whole record (empty or cut short)."""
    try:
        return stat.S_ISREG(path.lstat().st_mode) and not _complete_record(path)
    except OSError:
        return False


def _link(source: Path, target: Path) -> None:
    """A hard link to the entry ``source`` itself; it never replaces ``target``."""
    try:
        os.link(source, target, follow_symlinks=False)
    except (NotImplementedError, TypeError):
        os.link(source, target)


def _place_copy(data: bytes, target: Path) -> bool:
    """Put ``data`` at ``target`` without replacing it (False when ``target`` exists). The copy is
    written in full to a temporary file beside ``target`` and then linked into place, so an
    interrupted copy never leaves a partial ``target``. Only on a file system without hard links
    is ``target`` written directly (exclusively); a partial file left that way is replaced by the
    next launch (``_set_incomplete_aside``)."""
    fd, name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            _link(Path(name), target)
            return True
        except FileExistsError:
            return False
        except OSError:
            pass
        try:
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
        except FileExistsError:
            return False
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        return True
    finally:
        Path(name).unlink(missing_ok=True)


def _set_incomplete_aside(target: Path) -> bool:
    """Remove ``target``, a record a copy left incomplete, so a complete one can take its place.
    It is renamed away first and checked again there; a complete record that arrived in between
    is put back and kept (False)."""
    aside = target.with_name(f".{target.name}.{uuid.uuid4().hex}.incomplete")
    try:
        os.rename(target, aside)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    if _incomplete_record(aside):
        aside.unlink(missing_ok=True)
        return True
    if _complete_record(aside):  # written in between: put it back
        with contextlib.suppress(OSError):
            _link(aside, target)
            aside.unlink()
    return False


def _move_exclusive(source: Path, target: Path, *, retry: bool = True) -> str:
    """Move the plain file ``source`` to ``target`` without ever replacing a complete record at
    ``target``: ``moved``, ``exists`` (``target`` was there with other content; it is the one
    used) or ``gone`` (another launch took ``source`` first). A hard link to the new name, then
    the old name removed; where links do not work (another file system), a copy linked into
    place (``_place_copy``). A target that already is the source (a move interrupted between its
    two steps) completes the move; a target that is not a whole record (an interrupted copy) is
    replaced by a source that is."""
    try:
        _link(source, target)
        placed = True
    except FileExistsError:
        placed = False
    except FileNotFoundError:
        return "gone"
    except OSError:
        try:
            placed = _place_copy(source.read_bytes(), target)
        except FileNotFoundError:
            return "gone"
    if not placed and not _same_record(source, target):
        if retry and _complete_record(source) and _incomplete_record(target) and _set_incomplete_aside(target):
            return _move_exclusive(source, target, retry=False)
        return "exists"
    if not stat.S_ISREG(target.lstat().st_mode):  # source was swapped for a link in between
        target.unlink()
        return "gone"
    with contextlib.suppress(FileNotFoundError):
        source.unlink()
    return "moved"


def _rewrite_record(source: Path, target: Path, workspace: Path, notes: list[str]) -> bool:
    """Move one record to ``target``, naming ``workspace``; False when it is not a plain file,
    is gone, or ``target`` already holds a (newer) record."""
    try:
        info = source.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink > 1 or target.exists():
            return False
        state = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(state, dict):
        return False
    state["workspace"] = str(workspace)
    try:
        save_state(target, workspace, {key: value for key, value in state.items()
                                       if key not in {"schema_version", "workspace"}})
    except OSError as exc:
        notes.append(f"note:      the workspace moved, but its record could not be written to {target} "
                     f"({exc.strerror or exc}); changes since the last launch cannot be checked this once")
        return False
    with contextlib.suppress(FileNotFoundError):
        source.unlink()
    return True


SUPERSEDED = "superseded"


def _set_aside(source: Path, aside: Path) -> bool:
    """Keep ``source`` (the entry itself, never a link's target) under ``aside`` without
    replacing anything there: its own name, or that name with a unique suffix when taken."""
    for name in (source.name, f"{source.stem}.{uuid.uuid4().hex[:12]}{source.suffix}"):
        try:
            _link(source, aside / name)
        except FileExistsError:
            continue
        with contextlib.suppress(FileNotFoundError):
            source.unlink()
        return True
    return False


def migrate_records(old: Path, new: Path) -> list[str]:
    """Move the client's workspace records from ``old`` (its configuration directory, where
    0.8.1 kept them) to ``new`` (its state directory). Links and anything that is not a plain
    record file are left where they are, and so is a record that cannot be moved; another launch
    moving the same records at the same time is no error. A record already at ``new`` is the one
    used, whichever is newer (no time is compared), unless it is not a whole record (an
    interrupted copy). The record from ``old`` that it displaced is kept under
    ``old/superseded/``, never replacing a file there, and reported once, when it is set aside."""
    if old.is_symlink() or not old.is_dir():
        return []
    moved, left, superseded = 0, [], []
    try:
        entries = sorted(old.iterdir())
    except FileNotFoundError:
        return []
    for source in entries:
        if source.name == SUPERSEDED:
            continue
        try:
            info = source.lstat()
        except FileNotFoundError:
            continue  # another launch moved it
        if source.suffix != ".json" or not stat.S_ISREG(info.st_mode) or info.st_nlink > 1 and not \
                _same_record(source, new / source.name):
            left.append(source.name)
            continue
        try:
            new.mkdir(parents=True, exist_ok=True, mode=0o700)
            outcome = _move_exclusive(source, new / source.name)
            if outcome == "moved":
                moved += 1
            elif outcome == "exists" and (source.exists() or source.is_symlink()):
                aside = old / SUPERSEDED
                with contextlib.suppress(FileExistsError):
                    aside.mkdir(mode=0o700)
                if aside.is_symlink() or not aside.is_dir() or not _set_aside(source, aside):
                    left.append(source.name)
                    continue
                superseded.append(source.name)
        except FileNotFoundError:
            continue  # another launch moved it
        except OSError:
            left.append(source.name)
    notes = [f"moved:     {moved} workspace record(s) from {old} to {new}"] if moved else []
    if superseded:
        notes.append(f"note:      {len(superseded)} record(s) set aside in {old / SUPERSEDED} "
                     f"({', '.join(superseded[:5])}): {new} already holds a record for the same workspace, "
                     "and that one is used")
    if left:
        notes.append(f"note:      left in {old}: {', '.join(left[:5])} "
                     "(not plain record files, or they could not be moved)")
    elif not superseded:
        with contextlib.suppress(OSError):
            old.rmdir()
    return notes


def adopt_shared_record(shared: Path, records: Path, workspace: Path) -> list[str]:
    """Copy the record of ``workspace`` from ``shared`` (``$XDG_STATE_HOME/shakerscan/workspaces``,
    where an isolated profile kept its records before 2.11, shared with every other profile of the
    session) to this profile's ``records``, when this profile has none for it yet. Copied, never
    moved: another profile may use the same record. Without it, a workspace this profile prepared
    before would have its changes since the last launch go unchecked."""
    source, target = state_path(shared, workspace), state_path(records, workspace)
    try:
        info = source.lstat()
    except OSError:
        return []
    if not stat.S_ISREG(info.st_mode) or target.exists() or target.is_symlink():
        return []
    try:
        state = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not _valid_state(state, workspace):
        return []
    try:
        save_state(target, workspace, {key: value for key, value in state.items()
                                       if key not in {"schema_version", "workspace"}})
    except OSError as exc:
        return [(f"note:      could not copy the record of {workspace} from {shared} to {records} "
                 f"({exc.strerror or exc}); changes since the last launch are not checked this time")]
    return [(f"copied:    the record of {workspace} from {shared} (shared by every profile in this session) "
             f"to this profile's {records}")]


def note_shared_default_workspace(shared: Path, workspace: Path) -> list[str]:
    """Say, on this profile's first launch with its own default workspace, that the default
    workspace it used before 2.11 (``$XDG_DATA_HOME/shakerscan/agent``, shared by every profile of
    the session) is still there and how to keep using it. It is never moved: another profile may
    use it."""
    if workspace.exists() or workspace.is_symlink() or shared.is_symlink() or not shared.is_dir():
        return []
    return [(f"note:      this profile's default agent workspace is now {workspace}; the one it used before, "
             f"shared by every profile under XDG_DATA_HOME, remains at {shared} (nothing was moved). To keep "
             f"using it: shakerscan agent --workspace {shared}")]


def migrate_default_workspace(old: Path, new: Path, records: Path) -> list[str]:
    """Move the default agent workspace from ``old`` (``~/.config/shakerscan/agent``, inside the
    client's configuration, next to its token) to ``new`` (``~/.local/share/shakerscan/agent``),
    once, with its record. The directory entry is renamed, never followed: a link stays where
    it is, and so does a workspace when ``new`` already exists or is on another file system."""
    if not old.exists() and not old.is_symlink():
        return []
    if old.is_symlink() or not old.is_dir():
        return [(f"note:      {old} (the old default workspace) is not a plain directory; it was not moved, "
                 f"and the default workspace is now {new}")]
    if new.exists() or new.is_symlink():
        return [(f"note:      an old default workspace remains at {old}; {new} already exists, so it was not "
                 "moved (remove or merge it yourself)")]
    old_real = old.resolve()
    new.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.rename(old, new)
    except OSError as exc:
        if not old.exists() and not old.is_symlink() and new.is_dir():
            return [f"note:      the default agent workspace was moved to {new} by another launch"]
        return [(f"note:      could not move the old default workspace {old} to {new} ({exc.strerror or exc}); "
                 f"it was left in place, and the default workspace is now {new}")]
    notes: list[str] = []
    moved_record = _rewrite_record(state_path(records, old_real), state_path(records, new.resolve()),
                                   new.resolve(), notes)
    return [f"moved:     the default agent workspace from {old} to {new}"
            + (" (and its record)" if moved_record else ""), *notes]


# --- merging -----------------------------------------------------------------------------------


def _hook_commands(hooks: Any, skip: Mapping[str, Sequence[Any]] | None = None) -> list[str]:
    """``Event: command`` for each hook command, leaving out the groups in ``skip``."""
    lines = []
    for event, groups in (hooks.items() if isinstance(hooks, Mapping) else ()):
        for group in groups if isinstance(groups, list) else ():
            if skip and group in (skip.get(event) or ()):
                continue
            for hook in (group.get("hooks") if isinstance(group, Mapping) else None) or ():
                if isinstance(hook, Mapping) and hook.get("command"):
                    lines.append(f"{event}: {str(hook['command'])[:_DISPLAY_CHARS]}")
    return lines


def merge_opencode_config(existing: Mapping, server: Mapping,
                          extra: Mapping[str, Mapping] | None = None) -> tuple[dict, list[str]]:
    """OpenCode's ``opencode.json``: the client owns ``mcp.shakerscan`` (and the deployment's own
    servers in ``extra``), the Hunt skill in ``instructions`` and a missing ``$schema``; everything
    else is kept. Returns (config, kept)."""
    extra = dict(extra or {})
    config = dict(existing)
    kept = [str(key) for key in config if key not in {"$schema", "instructions", "mcp"}]
    config.setdefault("$schema", OPENCODE_SCHEMA)
    instructions = config.get("instructions")
    if isinstance(instructions, str):
        instructions = [instructions]
    if isinstance(instructions, list):
        deduped: list[Any] = []
        for item in instructions:
            if item not in deduped:
                deduped.append(item)
        if any(not (isinstance(item, str) and item in _MANAGED_OPENCODE_INSTRUCTIONS) for item in deduped):
            kept.append("instructions")
        extras = [item for item in deduped if not (isinstance(item, str) and item in _MANAGED_OPENCODE_INSTRUCTIONS)]
        config["instructions"] = [*_DEFAULT_OPENCODE_INSTRUCTIONS, *extras]
    else:
        # OpenCode loads AGENTS.md on its own; preload both the platform capability router and the
        # Hunt operating skill so Hunts never lose verification/sweep discipline.
        config["instructions"] = list(_DEFAULT_OPENCODE_INSTRUCTIONS)
    servers = config.get("mcp") if isinstance(config.get("mcp"), Mapping) else {}
    others = [str(name) for name in servers if name != "shakerscan" and name not in extra]
    if others:
        kept.append("MCP servers " + ", ".join(others))
    config["mcp"] = {**servers, "shakerscan": dict(server), **{name: dict(value) for name, value in extra.items()}}
    return config, kept


def merge_mcp_json(existing: Mapping, server: Mapping,
                   extra: Mapping[str, Mapping] | None = None) -> tuple[dict, list[str]]:
    """Claude Code's ``.mcp.json``: the client owns ``mcpServers.shakerscan`` (and the deployment's
    own servers in ``extra``) only."""
    extra = dict(extra or {})
    config = dict(existing)
    kept = [str(key) for key in config if key != "mcpServers"]
    servers = config.get("mcpServers") if isinstance(config.get("mcpServers"), Mapping) else {}
    others = [str(name) for name in servers if name != "shakerscan" and name not in extra]
    if others:
        kept.append("MCP servers " + ", ".join(others))
    config["mcpServers"] = {**servers, "shakerscan": dict(server), **{name: dict(value) for name, value in extra.items()}}
    return config, kept


def merge_claude_settings(existing: Mapping, kit: Mapping,
                          previous_kit_hooks: Mapping[str, Sequence[Any]] | None = None) -> tuple[dict, list[str]]:
    """Claude Code's ``.claude/settings.json``: the kit's hook entries replace the ones the kit
    wrote last time (``previous_kit_hooks``) and are added where missing; the person's
    permissions, their own hooks and every other key are kept."""
    config = dict(existing)
    kept = [str(key) for key in config if key != "hooks"]
    hooks = dict(config["hooks"]) if isinstance(config.get("hooks"), Mapping) else {}
    kit_hooks = kit.get("hooks") if isinstance(kit.get("hooks"), Mapping) else {}
    previous = previous_kit_hooks or {}
    for event in list(hooks):
        if isinstance(hooks[event], list):
            hooks[event] = [group for group in hooks[event] if group not in (previous.get(event) or ())]
    theirs = _hook_commands(hooks, kit_hooks)
    if theirs:
        kept.append("hooks (" + "; ".join(theirs) + ")")
    for event, groups in kit_hooks.items():
        current = list(hooks.get(event) or []) if isinstance(hooks.get(event), list) else []
        current += [group for group in groups if group not in current]
        hooks[event] = current
    config["hooks"] = {event: groups for event, groups in hooks.items() if groups != []}
    for key, value in kit.items():
        if key != "hooks":
            config.setdefault(key, value)
    return config, kept


def kept_note(label: str, kept: Sequence[str], managed: str) -> str | None:
    if not kept:
        return None
    return f"kept:      {label}: kept your {', '.join(kept)}; the client updates only {managed}"


# --- the kit's .claude directory ----------------------------------------------------------------


def _mode(source: Path, relative: str) -> int:
    mode = source.stat().st_mode & 0o777
    return mode | 0o111 if relative.startswith("hooks/") and relative.endswith(".sh") else mode


def refresh_guides(root: Root, source: Path, guide: bytes, state: Mapping, *,
                   notes: list[str] | None = None) -> dict[str, str]:
    """Refresh owned paths, preserving differing legacy kit files before migration."""
    previous = state.get("managed_guides", {})
    if not isinstance(previous, dict):
        previous = {}
    files = {"AGENTS.md": (guide, 0o644)}
    for path in sorted(source.rglob("*")):
        if path.is_file():
            name = "skills/" + path.relative_to(source).as_posix()
            files[name] = (path.read_bytes(), _mode(path, name))
    legacy = False
    backups = {}
    manifest = {}
    for name, (data, _) in files.items():
        existing = root.read(name, replacing_managed=name in previous)
        if name == "AGENTS.md" and "managed_guides" not in state and existing:
            legacy = existing.startswith((
                b"# Connected ShakerScan instance\n\nThis workspace was prepared by `shakerscan agent`",
                b"# Remote ShakerScan engine\n\nThis workspace was prepared by `shakerscan agent --url`",
            )) and _prepared_before(root.path)
        if existing is not None and hashlib.sha256(existing).hexdigest() != previous.get(name):
            if legacy:
                if existing != data:
                    backups[name] = existing
            elif existing == data:
                continue
            else:
                raise WorkspaceError(f"Preserved unmanaged or edited {name}. Choose an empty "
                                     "workspace with --workspace or move the file before retrying.")
        manifest[name] = hashlib.sha256(data).hexdigest()
    if backups:
        folder = f".shakerscan-guide-backup-{uuid.uuid4().hex}"
        for name, data in backups.items():
            root.write(f"{folder}/{name}", data, 0o600)
        if notes is not None:
            notes.append(f"preserved: previous guide files in {folder}/")
    for name, (data, mode) in files.items():
        if name in manifest:
            root.write(name, data, mode)
    for name, digest in previous.items():
        if isinstance(name, str) and name.startswith("skills/") and name not in files:
            existing = root.read(name)
            if existing is not None and hashlib.sha256(existing).hexdigest() == digest:
                root.unlink(name)
    return manifest


def refresh_agy_skills(
    root: Root,
    source: Path,
    state: Mapping,
    *,
    notes: list[str] | None = None,
) -> dict[str, str]:
    """Mirror canonical skills into ``.agents/skills/`` for Antigravity CLI without clobbering user files.

    Tracks files written by ShakerScan in workspace state. Any pre-existing unmanaged or locally
    edited file is preserved and reported via ``notes``; obsolete files previously written by the
    kit are removed only when unchanged.
    """
    previous = state.get("managed_agy_skills", {})
    if not isinstance(previous, Mapping):
        previous = {}
    files: dict[str, tuple[bytes, int]] = {}
    for skill_md in sorted(source.glob("*/SKILL.md")):
        skill_dir = skill_md.parent
        skill_name = skill_dir.name
        for path in sorted(skill_dir.rglob("*")):
            if path.is_file():
                rel = f".agents/skills/{skill_name}/{path.relative_to(skill_dir).as_posix()}"
                mode = 0o755 if path.suffix == ".sh" else 0o644
                files[rel] = (path.read_bytes(), mode)
    manifest: dict[str, str] = {}
    kept: list[str] = []
    for rel, (data, mode) in files.items():
        existing = root.read(rel, replacing_managed=rel in previous)
        if existing is not None and hashlib.sha256(existing).hexdigest() != previous.get(rel):
            if existing != data:
                kept.append(rel)
            continue
        root.write(rel, data, mode)
        manifest[rel] = hashlib.sha256(data).hexdigest()
    for rel, digest in previous.items():
        if isinstance(rel, str) and rel.startswith(".agents/skills/") and rel not in files:
            existing = root.read(rel)
            if existing is not None and hashlib.sha256(existing).hexdigest() == digest:
                root.unlink(rel)
    if kept and notes is not None:
        shown = ", ".join(kept[:5]) + (f" and {len(kept) - 5} more" if len(kept) > 5 else "")
        notes.append(f"kept:      .agents/skills/: preserved {len(kept)} existing/edited file(s) ({shown})")
    return manifest


def install_tree(root: Root, source: Path, prefix: str) -> None:
    """Write every file of ``source`` under ``prefix`` as new files (no link followed)."""
    for path in sorted(source.rglob("*")):
        if path.is_file():
            relative = path.relative_to(source).as_posix()
            root.write(f"{prefix}/{relative}", path.read_bytes(), _mode(path, relative))


def refresh_claude_dir(source: Path, root: Root, notes: list[str], previous: Mapping) -> dict:
    """Write the kit's ``.claude`` into the workspace.

    The kit's files are refreshed; kit files a previous refresh wrote that the kit no longer ships
    are removed when unchanged (kept and named when the person changed them); files that were
    never the kit's stay. ``settings.json`` is merged. Returns what the kit wrote, for the state
    the client keeps outside the workspace."""
    target = root.path / ".claude"
    # A source checkout can also contain local settings and whole nested checkouts.
    # Never manage these as kit files, even if a previous build recorded them.
    def local_only(relative: str) -> bool:
        return relative in {"settings.local.json", "RESUME.md"} or relative.startswith(("worktrees/", "projects/"))

    kit_files = {
        path.relative_to(source).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for child in sorted(source.iterdir()) if child.name not in {"settings.json", "worktrees", "projects"}
        for path in (sorted(child.rglob("*")) if child.is_dir() else [child])
        if path.is_file() and not local_only(path.relative_to(source).as_posix())
    }
    written_before = previous.get("kit_files") if isinstance(previous.get("kit_files"), Mapping) else {}
    removed, modified = [], []
    for relative, digest in written_before.items():
        if relative in kit_files or local_only(relative):
            continue
        content = root.read(f".claude/{relative}")
        if content is None:
            continue
        if hashlib.sha256(content).hexdigest() == digest:
            root.unlink(f".claude/{relative}")
            removed.append(relative)
        else:
            modified.append(relative)
    settings = target / "settings.json"
    theirs = sorted(
        path.relative_to(target).as_posix()
        for child in (sorted(target.iterdir()) if target.is_dir() else ())
        if child.name not in {"worktrees", "projects"}
        for path in (sorted(child.rglob("*")) if child.is_dir() else [child])
        if path.is_file() and path != settings
        and path.relative_to(target).as_posix() not in kit_files
        and path.relative_to(target).as_posix() not in written_before
    )
    existing = read_config(root, ".claude/settings.json", notes)
    for relative in kit_files:
        root.write(f".claude/{relative}", (source / relative).read_bytes(), _mode(source / relative, relative))
    kit = json.loads((source / "settings.json").read_text(encoding="utf-8")) if (source / "settings.json").is_file() else {}
    previous_hooks = previous.get("kit_hooks") if isinstance(previous.get("kit_hooks"), Mapping) else None
    merged, kept = merge_claude_settings(existing, kit, previous_hooks)
    if merged:
        write_config(root, ".claude/settings.json", merged)
    local = read_config(root, ".claude/settings.local.json", [])
    local_hooks = _hook_commands(local.get("hooks"))
    note = kept_note(".claude/settings.json", kept, "the kit's hooks")
    if note:
        notes.append(note)
    if removed:
        notes.append(f"removed:   .claude/: {len(removed)} file(s) the kit no longer ships ({', '.join(removed[:5])})")
    if modified:
        notes.append(f"kept:      .claude/: {', '.join(modified[:5])}: no longer part of the kit, kept because you changed it")
    if theirs:
        shown = ", ".join(theirs[:5]) + (f" and {len(theirs) - 5} more" if len(theirs) > 5 else "")
        notes.append(f"kept:      .claude/: {len(theirs)} file(s) of yours ({shown})")
    if local_hooks:
        notes.append("kept:      .claude/settings.local.json hooks (" + "; ".join(local_hooks) + ")")
    return {"kit_files": kit_files, "kit_hooks": kit.get("hooks") if isinstance(kit.get("hooks"), Mapping) else {}}


# --- the security fingerprint -------------------------------------------------------------------


def security_view(configs: Mapping[str, Mapping]) -> dict[str, Any]:
    """The parts of the agents' configuration that change what an agent may do."""
    opencode = configs.get("opencode.json") or {}
    instructions = opencode.get("instructions")
    instructions = [instructions] if isinstance(instructions, str) else instructions
    servers = opencode.get("mcp") if isinstance(opencode.get("mcp"), Mapping) else {}
    claude_servers = (configs.get(".mcp.json") or {}).get("mcpServers")
    claude_servers = claude_servers if isinstance(claude_servers, Mapping) else {}
    omp_servers = (configs.get(OMP_CONFIG) or {}).get("mcpServers")
    omp_servers = omp_servers if isinstance(omp_servers, Mapping) else {}
    view: dict[str, Any] = {
        "opencode.json": {
            "permission": opencode.get("permission"), "plugin": opencode.get("plugin"),
            "provider": opencode.get("provider"),
            "mcp": {name: value for name, value in servers.items() if name != "shakerscan"},
            "instructions": [item for item in instructions or () if item not in _MANAGED_OPENCODE_INSTRUCTIONS]
            if isinstance(instructions, list) else instructions,
        },
        ".mcp.json": {"mcpServers": {name: value for name, value in claude_servers.items() if name != "shakerscan"}},
        OMP_CONFIG: {"mcpServers": {name: value for name, value in omp_servers.items() if name != "shakerscan"}},
    }
    for label in (".claude/settings.json", ".claude/settings.local.json"):
        settings = configs.get(label) or {}
        # Hooks by their command line (the value is the tool matcher), so a list shifting by one
        # entry does not read as every hook changing.
        hooks = {}
        for event, groups in (settings.get("hooks") or {}).items() if isinstance(settings.get("hooks"), Mapping) else ():
            for group in groups if isinstance(groups, list) else ():
                matcher = str(group.get("matcher") or "*") if isinstance(group, Mapping) else "*"
                for line in _hook_commands({event: [group]}):
                    hooks[line] = f"matcher {matcher}"
        view[label] = {"permissions": settings.get("permissions"), "hook": hooks}
    return view


def _flatten(value: Any, path: str, out: dict[str, Any]) -> None:
    if isinstance(value, Mapping) and value:
        for key, item in value.items():
            _flatten(item, f"{path}.{key}", out)
    elif isinstance(value, list) and value and path.split(".")[-1] != "command":
        for index, item in enumerate(value):
            _flatten(item, f"{path}[{index}]", out)
    elif value is not None and value != {} and value != []:
        out[path] = value


def fingerprint(view: Mapping[str, Any]) -> dict[str, list[str]]:
    """``path -> [sha256 of the value, the value as shown]``; secrets are never shown or stored."""
    flat: dict[str, Any] = {}
    for label, parts in view.items():
        _flatten(parts, label, flat)
    prints = {}
    for path, value in flat.items():
        encoded = json.dumps(value, sort_keys=True)
        # An OMP server can put credentials in any argument, URL, custom header or environment
        # variable. Keep the changed setting's path and digest, never its display value.
        hidden = path.startswith(OMP_CONFIG + ".") or _SECRET_PATH.search(path)
        shown = "(hidden)" if hidden else encoded[:_DISPLAY_CHARS]
        prints[path] = [hashlib.sha256(encoded.encode("utf-8")).hexdigest(), shown]
    return prints


def changes(before: Mapping[str, Sequence[str]], now: Mapping[str, Sequence[str]]) -> list[str]:
    """What differs between two fingerprints, one line per setting."""
    lines = []
    for path in sorted(set(before) | set(now)):
        if path not in now:
            lines.append(f"removed {path}")
        elif path not in before:
            lines.append(f"added {path} = {now[path][1]}")
        elif before[path][0] != now[path][0]:
            lines.append(f"changed {path} = {now[path][1]}")
    return lines


CONFIGS = ("opencode.json", ".mcp.json", ".claude/settings.json", ".claude/settings.local.json")


def quiet_configs(root: Root, *, omp_mcp: bool = False) -> dict[str, dict]:
    """The configs as they are, for a fingerprint; nothing moved, nothing noted."""
    configs = {}
    paths = (*CONFIGS, OMP_CONFIG) if omp_mcp else CONFIGS
    for relative in paths:
        try:
            raw = root.read(relative)
            value, _ = _parse(raw.decode("utf-8")) if raw is not None else ({}, False)
        except (OSError, ValueError, WorkspaceError):
            value = {}
        configs[relative] = value if isinstance(value, dict) else {}
    return configs
