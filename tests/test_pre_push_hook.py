"""The local pre-push gate checks the pushed commits, and installing it keeps existing hooks."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOOK = ROOT / ".githooks" / "pre-push"
INSTALLER = ROOT / "scripts" / "install_git_hooks.sh"
CHECK_SCRIPTS = (
    "generate_capability_inventory.py", "generate_install_manifest.py",
    "generate_scan_contract.py", "generate_hunt_contract.py",
    "check_installed_import_closure.py", "check_module_size.py",
    "check_documentation_policy.py", "check_surface_dispositions.py",
    "check_scan_target_transport.py",
)
# Every stand-in check passes only when the checked tree's state.txt says "good".
STUB = "import pathlib, sys\nsys.exit(0 if pathlib.Path('state.txt').read_text().strip() == 'good' else 1)\n"
ZERO = "0" * 40


def _git(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


def _repo(tmp_path: Path, state: str) -> Path:
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / ".githooks").mkdir()
    shutil.copy2(HOOK, repo / ".githooks" / "pre-push")
    shutil.copy2(INSTALLER, repo / "scripts" / "install_git_hooks.sh")
    for name in CHECK_SCRIPTS:
        (repo / "scripts" / name).write_text(STUB)
    for name in ("test_mcp_agent_catalog.py", "test_install_manifest.py"):
        (repo / "tests" / name).write_text(
            "import pathlib\n\ndef test_budget():\n"
            "    assert pathlib.Path('state.txt').read_text().strip() == 'good'\n")
    (repo / "state.txt").write_text(f"{state}\n")
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    _git(repo, "config", "user.email", "ci@example.test")
    _git(repo, "config", "user.name", "CI")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "base")
    return repo


def _push(repo: Path, *shas: str) -> subprocess.CompletedProcess[str]:
    lines = "".join(f"refs/heads/main {sha} refs/heads/main {ZERO}\n" for sha in shas)
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(PYTHON=sys.executable, TMPDIR=str(repo.parent))
    return subprocess.run(
        ["bash", ".githooks/pre-push", "origin", "https://example.test/repo.git"],
        cwd=repo, input=lines, capture_output=True, text=True, env=env, timeout=120,
    )


def test_a_broken_commit_fails_even_when_the_working_tree_is_fixed(tmp_path: Path):
    repo = _repo(tmp_path, "bad")
    head = _git(repo, "rev-parse", "HEAD")
    (repo / "state.txt").write_text("good\n")  # uncommitted: not what is being pushed
    result = _push(repo, head)
    assert result.returncode != 0, result.stdout + result.stderr
    assert "temporary worktree" in result.stdout
    assert _git(repo, "worktree", "list").count("\n") == 0  # the temporary worktree is removed


def test_a_good_commit_passes_even_when_the_working_tree_is_broken(tmp_path: Path):
    repo = _repo(tmp_path, "good")
    head = _git(repo, "rev-parse", "HEAD")
    (repo / "state.txt").write_text("bad\n")
    result = _push(repo, head)
    assert result.returncode == 0, result.stdout + result.stderr


def test_a_pushed_commit_other_than_head_is_the_one_checked(tmp_path: Path):
    repo = _repo(tmp_path, "good")
    good = _git(repo, "rev-parse", "HEAD")
    (repo / "state.txt").write_text("bad\n")
    _git(repo, "commit", "-qam", "break")
    bad = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "-q", good)
    assert _push(repo, bad).returncode != 0
    _git(repo, "checkout", "-q", bad)
    assert _push(repo, good).returncode == 0
    # The clean checkout itself is checked in place.
    assert _push(repo, bad).returncode != 0
    # Deleting a ref pushes nothing to check.
    assert _push(repo, ZERO).returncode == 0


def _install(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    return subprocess.run(["bash", "scripts/install_git_hooks.sh", *args], cwd=repo,
                          capture_output=True, text=True, env=env, timeout=30)


def test_installing_keeps_an_existing_hooks_path_unless_forced(tmp_path: Path):
    repo = _repo(tmp_path, "good")
    _git(repo, "config", "core.hooksPath", "my-hooks")
    result = _install(repo)
    assert result.returncode == 1
    assert "my-hooks" in result.stderr and "--force" in result.stderr
    assert _git(repo, "config", "core.hooksPath") == "my-hooks"
    forced = _install(repo, "--force")
    assert forced.returncode == 0, forced.stderr
    assert "warning" in forced.stderr
    assert _git(repo, "config", "core.hooksPath") == ".githooks"
    assert _install(repo).returncode == 0  # rerunning is a no-op


def test_installing_keeps_active_default_hooks_unless_forced(tmp_path: Path):
    repo = _repo(tmp_path, "good")
    hook = repo / ".git" / "hooks" / "pre-commit"
    hook.write_text("#!/bin/sh\nexit 0\n")
    hook.chmod(0o755)
    result = _install(repo)
    assert result.returncode == 1
    assert "pre-commit" in result.stderr
    assert subprocess.run(["git", "-C", str(repo), "config", "--get", "core.hooksPath"],
                          capture_output=True).returncode == 1
    assert _install(repo, "--force").returncode == 0
    assert _git(repo, "config", "core.hooksPath") == ".githooks"


def test_installing_into_a_checkout_with_only_sample_hooks_needs_no_force(tmp_path: Path):
    repo = _repo(tmp_path, "good")
    for hook in (repo / ".git" / "hooks").iterdir():
        if not hook.name.endswith(".sample"):
            hook.unlink()
    result = _install(repo)
    assert result.returncode == 0, result.stderr
    assert _git(repo, "config", "core.hooksPath") == ".githooks"
