"""Suite-wide fixtures."""

from __future__ import annotations

import contextlib
import os
import socket
import sys
from pathlib import Path

import pytest


async def _resolver_unavailable(_hostname):
    raise socket.gaierror(socket.EAI_AGAIN, "name resolution is not available to unit tests")


@pytest.fixture(autouse=True)
def _hermetic_target_resolution(monkeypatch):
    """Keep target-name DNS lookups off the network.

    Scan submission and target creation ask DNS whether the target name has an address record
    (``api/target_resolution.py``), so the www/apex twin can be used when it does not. Unit tests
    must not depend on the machine's resolver, so here the resolver reports a fault -- the
    outcome that, by contract, changes nothing. Tests of that behaviour install their own
    fixture resolver over this one.
    """
    for name, module in list(sys.modules.items()):
        if name.rsplit(".", 1)[-1] == "target_resolution" and hasattr(module, "system_lookup"):
            monkeypatch.setattr(module, "system_lookup", _resolver_unavailable)
            if hasattr(module, "system_answer"):
                monkeypatch.setattr(module, "system_answer", _resolver_unavailable)


# --- egress-guard name resolution from a fixture table ------------------------------------------

def _egress_guard_modules() -> list:
    """Both import spellings of the API egress guard (``egress_guard`` with ``api/`` on the path,
    ``api.egress_guard`` from the repository root): each is its own module object."""
    import importlib
    import importlib.util

    modules = []
    for name in ("egress_guard", "api.egress_guard"):
        if name in sys.modules:
            modules.append(sys.modules[name])
            continue
        if name.startswith("api."):
            # Import the package spelling only when ``api`` is the package: with ``api/`` first
            # on sys.path, ``import api`` would load api/api.py and shadow the package for the
            # rest of the session.
            loaded = sys.modules.get("api")
            spec = None if loaded is not None else importlib.util.find_spec("api")
            is_package = (getattr(loaded, "__path__", None) is not None if loaded is not None
                          else spec is not None and spec.submodule_search_locations is not None)
            if not is_package:
                continue
        try:
            modules.append(importlib.import_module(name))
        except ImportError:
            continue
    return modules


@pytest.fixture
def egress_dns(monkeypatch):
    """Answer the egress guard's DNS lookups from a table the test fills (name -> addresses).

    API-side probes refuse a name that does not resolve, and unit tests must not depend on the
    machine's resolver, so a test that sends a provider call to a fixture host (for example
    ``provider.example``) names the address it should resolve to. A name missing from the table
    does not resolve. Production has no equivalent switch: this replaces the resolver function.
    """
    table: dict[str, list[str]] = {}

    def lookup(host, port):
        addresses = table.get(str(host).lower().rstrip("."))
        if not addresses:
            raise socket.gaierror(socket.EAI_NONAME, "name is not in the test's egress_dns table")
        return [
            (socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM, 6, "",
             (address, port))
            for address in addresses
        ]

    for module in _egress_guard_modules():
        monkeypatch.setattr(module, "_getaddrinfo", lookup)
    return table


@pytest.fixture
def egress_admits_loopback_test_servers(monkeypatch):
    """Let API-side probes reach loopback, for tests whose fixture servers listen on 127.0.0.1.

    Loopback is one of this deployment's own addresses and production never admits it; this
    replaces the guard's decision for loopback addresses only, in this test.
    """
    for module in _egress_guard_modules():
        original = module.address_block_reason

        def decide(address, *, lab, allow_private, _original=original):
            if address.is_loopback:
                return None
            return _original(address, lab=lab, allow_private=allow_private)

        monkeypatch.setattr(module, "address_block_reason", decide)


# --- the client's files stay out of the real home ------------------------------------------------

# Read once, before any test can move HOME: the home the guard below protects.
REAL_HOME = Path(os.path.expanduser("~"))
_CLIENT_HOME_DIRECTORIES = (".config/shakerscan", ".local/state/shakerscan", ".local/share/shakerscan")


def client_home_snapshot(home: Path | None = None) -> dict[str, tuple[int, int]]:
    """Every entry under the (real) home's ShakerScan client directories, with mtime and size."""
    seen: dict[str, tuple[int, int]] = {}
    for relative in _CLIENT_HOME_DIRECTORIES:
        root = (home or REAL_HOME) / relative
        if root.is_symlink() or not root.is_dir():
            continue
        for directory, folders, files in os.walk(root):
            for name in [*folders, *files]:
                with contextlib.suppress(OSError):
                    info = (Path(directory) / name).lstat()
                    seen[str(Path(directory) / name)] = (info.st_mtime_ns, info.st_size)
    return seen


@pytest.fixture(autouse=True)
def _hermetic_client_home(monkeypatch, tmp_path_factory):
    """Every test gets its own client configuration, state and data directories, so nothing a
    test runs (the client, scanner.sh, an installer) writes into the developer's home. A test
    once wrote five workspace records into a developer's ~/.local/state/shakerscan. Tests of
    the directory rules themselves change these variables with their own monkeypatch."""
    base = tmp_path_factory.mktemp("client-home")
    monkeypatch.setenv("SHAKERSCAN_CONFIG_DIR", str(base / "config"))
    monkeypatch.setenv("XDG_STATE_HOME", str(base / "state"))
    monkeypatch.setenv("XDG_DATA_HOME", str(base / "data"))
    for name in ("SHAKERSCAN_STATE_DIR", "SHAKERSCAN_DATA_DIR"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True, scope="session")
def _real_home_guard():
    """Fail the run if any test wrote under the real home's ShakerScan client directories
    (checked once for the whole session; running the real client meanwhile also trips it)."""
    before = client_home_snapshot()
    yield
    after = client_home_snapshot()
    changed = sorted(path for path in set(before) | set(after) if before.get(path) != after.get(path))
    assert not changed, f"tests wrote under the real home: {changed[:10]}"
